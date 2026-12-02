import json

import httpx
import pytest

from deedbook_sdk import AsyncAuditClient, AuditClient, disable, enable


@pytest.fixture(autouse=True)
def _reset_global_state():
    enable()
    yield
    enable()


def test_emit_never_raises_on_invalid_data():
    client = AuditClient("http://localhost:8000", "my-token", app_name="testapp")
    # Ne doit jamais lever d'exception
    client.emit(None)
    client.emit("not a dict")
    client.emit({})


def test_emit_never_raises_on_network_failure():
    # URL sur un port inaccessible
    client = AuditClient("http://127.0.0.1:59999", "my-token", app_name="testapp")
    client.emit({"action": "login", "result": {"status": "success"}})
    # flush ne doit jamais lever
    client.flush()


def test_disable_feature():
    client = AuditClient("http://localhost:8000", "my-token", app_name="testapp")
    assert not client.is_disabled
    client.disable()
    assert client.is_disabled
    client.emit({"action": "login", "result": {"status": "success"}})
    assert client.pending_count == 0


def test_global_disable():
    client = AuditClient("http://localhost:8000", "my-token", app_name="testapp")
    disable()
    assert client.is_disabled


def test_emit_and_flush_sends_batch_to_engine():
    recorded_requests = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        recorded_requests.append(request)
        return httpx.Response(202, json={"batch_id": "b1", "received_count": 1})

    transport = httpx.MockTransport(mock_handler)
    http_client = httpx.Client(transport=transport)

    client = AuditClient(
        "http://engine.local:8000",
        "secret-token-123",
        app_name="monapp",
        http_client=http_client,
    )

    client.emit(
        {
            "action": "create",
            "actor": {"type": "human", "end_user": "alice"},
            "resource": {"type": "record", "name": "users", "id": "1"},
            "result": {"status": "success"},
            "change": {"before": None, "after": {"name": "Alice"}},
        }
    )

    client.flush()

    assert len(recorded_requests) == 1
    req = recorded_requests[0]
    assert req.method == "POST"
    assert req.url == "http://engine.local:8000/v1/events"
    assert req.headers["Authorization"] == "Bearer secret-token-123"

    body = json.loads(req.content.decode("utf-8"))
    assert body["app"] == "monapp"
    assert body["schema_version"] == "1.0"
    assert "batch_id" in body
    assert len(body["events"]) == 1

    ev = body["events"][0]
    assert ev["action"] == "create"
    assert ev["origin"]["app"] == "monapp"
    assert "event_id" in ev
    assert "occurred_at" in ev
    assert "idempotency_key" in ev


@pytest.mark.parametrize("status_code", [400, 401, 403, 422])
def test_permanent_4xx_purges_buffer_and_recovers_for_next_202(status_code, caplog):
    calls = 0
    drops: list[tuple[int, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(status_code, json={"error": "rejected"})
        return httpx.Response(202, json={"batch_id": "b2", "received_count": 1})

    client = AuditClient(
        "http://engine.local:8000",
        "token",
        app_name="monapp",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        on_drop=lambda evs, reason: drops.append((len(evs), reason)),
    )

    with caplog.at_level("ERROR", logger="deedbook_sdk"):
        client.emit({"action": "create", "result": {"status": "success"}})
        client.flush()

    assert client.pending_count == 0
    assert client.dropped_events == 1
    assert drops == [(1, f"http_{status_code}")]
    assert f"http_{status_code}" in caplog.text

    # L'envoi suivant ne doit pas être bloqué par l'événement rejeté précédent
    client.emit({"action": "create", "result": {"status": "success"}})
    client.flush()
    assert client.pending_count == 0
    assert calls == 2


@pytest.mark.parametrize("status_code", [408, 429, 500, 503])
def test_transient_errors_keep_events_in_buffer_and_retry_succeeds(status_code):
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(status_code, json={"error": "transient"})
        return httpx.Response(202, json={"batch_id": "b", "received_count": 1})

    client = AuditClient(
        "http://engine.local:8000",
        "token",
        app_name="monapp",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    client.emit({"action": "create", "result": {"status": "success"}})
    client.flush()

    assert client.pending_count == 1
    assert client.dropped_events == 0

    client.flush()
    assert client.pending_count == 0
    assert client.dropped_events == 0
    assert calls == 2


def test_413_splits_batch_before_dropping():
    batch_sizes: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        n = len(body["events"])
        batch_sizes.append(n)
        if n > 2:
            return httpx.Response(413, json={"error": "batch_too_large"})
        return httpx.Response(202, json={"batch_id": "b", "received_count": n})

    client = AuditClient(
        "http://engine.local:8000",
        "token",
        app_name="monapp",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    for _ in range(4):
        client.emit({"action": "create", "result": {"status": "success"}})
    client.flush()

    assert batch_sizes == [4, 2, 2]
    assert client.pending_count == 0
    assert client.dropped_events == 0


def test_buffer_overflow_drops_oldest_and_is_thread_safe():
    import threading

    drops: list[int] = []
    client = AuditClient(
        "http://127.0.0.1:59999",
        "token",
        app_name="monapp",
        max_buffer_events=5,
        batch_max_events=100,
        on_drop=lambda evs, _reason: drops.append(len(evs)),
    )

    def worker(n: int) -> None:
        for i in range(n):
            client.emit({"action": "create", "seq": i, "result": {"status": "success"}})

    threads = [threading.Thread(target=worker, args=(10,)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert client.pending_count == 5
    assert client.dropped_events == 35
    assert sum(drops) == 35


def test_buffer_overflow_drops_oldest_events_first():
    dropped_seqs: list[int] = []
    client = AuditClient(
        "http://127.0.0.1:59999",
        "token",
        app_name="monapp",
        max_buffer_events=3,
        batch_max_events=100,
        on_drop=lambda evs, _reason: dropped_seqs.extend(e["seq"] for e in evs),
    )
    for i in range(5):
        client.emit({"action": "create", "seq": i, "result": {"status": "success"}})

    assert dropped_seqs == [0, 1]
    assert client.pending_count == 3


def test_413_partial_split_does_not_resend_completed_half():
    sent_seqs: list[list[int]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seqs = [e["seq"] for e in body["events"]]
        sent_seqs.append(seqs)
        if len(seqs) > 2:
            return httpx.Response(413, json={"error": "batch_too_large"})
        if seqs == [2, 3] and sent_seqs.count([2, 3]) == 1:
            return httpx.Response(503, json={"error": "unavailable"})
        return httpx.Response(202, json={"batch_id": "b", "received_count": len(seqs)})

    client = AuditClient(
        "http://engine.local:8000",
        "token",
        app_name="monapp",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    for i in range(4):
        client.emit({"action": "create", "seq": i, "result": {"status": "success"}})

    client.flush()
    assert client.pending_count == 2

    client.flush()
    assert client.pending_count == 0
    assert sent_seqs == [[0, 1, 2, 3], [0, 1], [2, 3], [2, 3]]


def test_async_client_emit_flush_4xx_413_and_retry():
    import asyncio

    async def run() -> None:
        calls: list[int] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            n = len(body["events"])
            calls.append(n)
            if len(calls) == 1:
                return httpx.Response(422, json={"error": "validation_failed"})
            if len(calls) == 2:
                return httpx.Response(503, json={"error": "unavailable"})
            return httpx.Response(202, json={"batch_id": "b", "received_count": n})

        async with AsyncAuditClient(
            "http://engine.local:8000",
            "token",
            app_name="monapp",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        ) as client:
            await client.emit({"action": "create", "result": {"status": "success"}})
            await client.flush()
            assert client.dropped_events == 1
            assert client.pending_count == 0

            await client.emit({"action": "create", "result": {"status": "success"}})
            await client.flush()
            assert client.pending_count == 1

        assert calls == [1, 1, 1]

    asyncio.run(run())
