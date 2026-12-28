"""Jetons de lecture par application : isolement et moindre privilège."""

import datetime as dt
import io
import logging
import uuid
from contextlib import redirect_stdout
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

from deedbook.admin import add_project, issue_read_token, revoke_read_token
from deedbook.api.app import create_app


@pytest.fixture
def client():
    return TestClient(create_app())


def _token_from(output: str, label: str) -> str:
    line = [row for row in output.splitlines() if label in row][-1]
    return line.split(":", 1)[1].strip()


def _register(app_name: str) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert add_project(app_name) == 0
    return _token_from(buf.getvalue(), "Jeton d'ingestion")


def _issue_read(app_name: str) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert issue_read_token(app_name) == 0
    return _token_from(buf.getvalue(), "Jeton de lecture")


def _event(app_name: str, correlation_id: str) -> dict:
    return {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "idempotency_key": f"k_{uuid.uuid4().hex[:8]}",
        "occurred_at": dt.datetime.now(dt.UTC).isoformat(),
        "actor": {"type": "human", "end_user": "alice", "role": "editor"},
        "origin": {"app": app_name},
        "action": "create",
        "result": {"status": "success"},
        "correlation_id": correlation_id,
    }


def _ingest(client: TestClient, app_name: str, token: str, event: dict) -> None:
    batch = {
        "schema_version": "1.0",
        "batch_id": str(uuid.uuid4()),
        "app": app_name,
        "sent_at": dt.datetime.now(dt.UTC).isoformat(),
        "events": [event],
    }
    res = client.post("/v1/events", json=batch, headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 202


def test_invalid_read_token_name_rejected_before_database():
    assert issue_read_token("Nom Invalide") == 1
    assert revoke_read_token("-mauvais") == 1


def test_token_without_dbr_prefix_does_not_open_database(client):
    with patch("deedbook.api.routes.connect_read") as connect:
        denied = client.get("/v1/events", headers={"Authorization": "Bearer dbk_ingest_token"})
    assert denied.status_code == 401
    assert denied.json()["detail"] == "Jeton de lecture invalide ou révoqué"
    connect.assert_not_called()


def test_read_token_is_scoped_and_ingest_token_cannot_read(client, caplog):
    suffix = uuid.uuid4().hex[:8]
    app_a = f"read_a_{suffix}"
    app_b = f"read_b_{suffix}"
    correlation = f"corr_{suffix}"

    ingest_a = _register(app_a)
    ingest_b = _register(app_b)
    read_a = _issue_read(app_a)
    event_a = _event(app_a, correlation)
    event_b = _event(app_b, correlation)
    _ingest(client, app_a, ingest_a, event_a)
    _ingest(client, app_b, ingest_b, event_b)

    with caplog.at_level(logging.WARNING, logger="deedbook.api.routes"):
        denied = client.get("/v1/events", headers={"Authorization": f"Bearer {ingest_a}"})
    assert denied.status_code == 401
    assert denied.json()["error"] == "unauthorized"
    assert ingest_a not in caplog.text

    own = client.get("/v1/events", headers={"Authorization": f"Bearer {read_a}"})
    assert own.status_code == 200
    body = own.json()
    assert body["total"] == 1
    assert body["events"][0]["event_id"] == event_a["event_id"]

    shared = client.get(
        f"/v1/events?correlation_id={correlation}",
        headers={"Authorization": f"Bearer {read_a}"},
    )
    assert shared.status_code == 200
    assert {ev["origin"]["app"] for ev in shared.json()["events"]} == {app_a}

    cross = client.get(f"/v1/events?app={app_b}", headers={"Authorization": f"Bearer {read_a}"})
    assert cross.status_code == 403
    assert cross.json()["error"] == "forbidden"

    hidden = client.get(
        f"/v1/events/{event_b['event_id']}",
        headers={"Authorization": f"Bearer {read_a}"},
    )
    assert hidden.status_code == 404
    assert hidden.json()["error"] == "not_found"

    visible = client.get(
        f"/v1/events/{event_a['event_id']}",
        headers={"Authorization": f"Bearer {read_a}"},
    )
    assert visible.status_code == 200
    assert visible.json()["event_id"] == event_a["event_id"]

    forged = _event(app_a, correlation)
    write = client.post(
        "/v1/events",
        json={
            "schema_version": "1.0",
            "batch_id": str(uuid.uuid4()),
            "app": app_a,
            "events": [forged],
        },
        headers={"Authorization": f"Bearer {read_a}"},
    )
    assert write.status_code == 401


def test_admin_token_still_reads_across_apps(client):
    from deedbook.config import get_settings

    suffix = uuid.uuid4().hex[:8]
    app_a = f"adm_a_{suffix}"
    app_b = f"adm_b_{suffix}"
    correlation = f"adm_{suffix}"
    event_a = _event(app_a, correlation)
    event_b = _event(app_b, correlation)
    _ingest(client, app_a, _register(app_a), event_a)
    _ingest(client, app_b, _register(app_b), event_b)

    admin = get_settings().admin_token.get_secret_value()
    res = client.get(
        f"/v1/events?correlation_id={correlation}",
        headers={"Authorization": f"Bearer {admin}"},
    )
    assert res.status_code == 200
    assert {ev["origin"]["app"] for ev in res.json()["events"]} == {app_a, app_b}


def test_read_token_rotation_and_revoke(client):
    app_name = f"rot_{uuid.uuid4().hex[:8]}"
    ingest = _register(app_name)
    first = _issue_read(app_name)
    event = _event(app_name, f"c_{app_name}")
    _ingest(client, app_name, ingest, event)

    second = _issue_read(app_name)
    assert first != second
    stale = client.get("/v1/events", headers={"Authorization": f"Bearer {first}"})
    assert stale.status_code == 401
    fresh = client.get("/v1/events", headers={"Authorization": f"Bearer {second}"})
    assert fresh.status_code == 200

    assert revoke_read_token(app_name) == 0
    revoked = client.get("/v1/events", headers={"Authorization": f"Bearer {second}"})
    assert revoked.status_code == 401

    again = _event(app_name, f"c2_{app_name}")
    _ingest(client, app_name, ingest, again)


def test_disabled_app_read_token_is_rejected(client):
    from deedbook.admin import connect, database_url

    app_name = f"off_{uuid.uuid4().hex[:8]}"
    _register(app_name)
    token = _issue_read(app_name)
    with connect(database_url()) as conn:
        conn.execute("UPDATE deedbook.apps SET active = false WHERE name = %s", (app_name,))

    res = client.get("/v1/events", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401
    assert res.json()["detail"] == "Jeton de lecture invalide ou révoqué"


def test_reactivation_revokes_read_token_but_active_rotation_keeps_it(client):
    from deedbook.admin import connect, database_url

    app_name = f"re_{uuid.uuid4().hex[:8]}"
    _register(app_name)
    read_token = _issue_read(app_name)
    event = _event(app_name, f"c_{app_name}")
    _ingest(client, app_name, _register(app_name), event)

    kept = client.get("/v1/events", headers={"Authorization": f"Bearer {read_token}"})
    assert kept.status_code == 200

    with connect(database_url()) as conn:
        conn.execute("UPDATE deedbook.apps SET active = false WHERE name = %s", (app_name,))

    _register(app_name)
    with connect(database_url()) as conn:
        stored = conn.execute(
            "SELECT active, read_token_hash FROM deedbook.apps WHERE name = %s",
            (app_name,),
        ).fetchone()
    assert stored[0] is True
    assert stored[1] is None

    revoked = client.get("/v1/events", headers={"Authorization": f"Bearer {read_token}"})
    assert revoked.status_code == 401
