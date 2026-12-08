"""Tests pour verify_chain avec reprise depuis checkpoint."""

from __future__ import annotations

from unittest.mock import MagicMock

from deedbook.chain import compute_event_hash, verify_chain


def _cursor(rows: list, fetchone_result=None) -> MagicMock:
    cur = MagicMock()
    cur.fetchall.return_value = rows
    cur.fetchone.return_value = fetchone_result
    return cur


def _conn_two_queries(event_rows: list, batch_rows: list | None = None) -> MagicMock:
    """Connexion mock retournant des curseurs differents pour les deux requetes de verify_chain."""
    conn = MagicMock()
    conn.execute.side_effect = [
        _cursor(event_rows),
        _cursor(batch_rows or []),
    ]
    return conn


def test_verify_chain_sans_checkpoint_part_de_genesis():
    """Sans checkpoint, verify_chain démarre à seq=1 et prev=GENESIS."""
    conn = _conn_two_queries([])
    report = verify_chain(conn)
    assert report.is_valid
    assert report.events_verified == 0


def test_verify_chain_avec_from_seq_et_from_hash():
    """verify_chain accepte from_seq et from_hash pour reprendre après purge."""
    conn = _conn_two_queries([])
    report = verify_chain(conn, from_seq=10, from_hash="a" * 64)
    assert report.is_valid
    assert report.events_verified == 0


def test_verify_chain_checkpoint_modifie_point_de_depart():
    """Avec from_seq=5, from_hash=H5, le premier événement attendu est seq=6 avec prev=H5."""
    prev_hash = "b" * 64
    seq = 6

    ev_data = {
        "schema_version": "1.0",
        "event_id": "evt-6",
        "idempotency_key": None,
        "occurred_at": "2024-01-01T00:00:00+00:00",
        "actor_end_user": None,
        "actor_type": None,
        "actor_role": None,
        "service_account": None,
        "app": "test",
        "untrusted_app": None,
        "component": None,
        "ip": None,
        "session_id": None,
        "request_id": None,
        "correlation_id": None,
        "action": "read",
        "resource_type": None,
        "resource_name": None,
        "resource_id": None,
        "result_status": "ok",
        "result_code": None,
        "result_message": None,
        "change_before": None,
        "change_after": None,
    }
    good_hash = compute_event_hash(ev_data, prev_hash, seq)

    row = (
        seq,
        prev_hash,
        good_hash,
        "evt-6",
        "1.0",
        None,
        "2024-01-01T00:00:00+00:00",
        None,
        None,
        None,
        None,
        "test",
        None,
        None,
        None,
        None,
        None,
        None,
        "read",
        None,
        None,
        None,
        "ok",
        None,
        None,
        None,
        None,
    )

    conn = _conn_two_queries([row])
    report = verify_chain(conn, from_seq=5, from_hash=prev_hash)

    assert report.is_valid, report.errors
    assert report.events_verified == 1


def test_verify_chain_checkpoint_detecte_rupture():
    """Si from_seq=5 mais le premier event est seq=7, rupture de sequence detectee."""
    row = (
        7,
        "b" * 64,
        "c" * 64,
        "evt-7",
        "1.0",
        None,
        "2024-01-01T00:00:00+00:00",
        None,
        None,
        None,
        None,
        "test",
        None,
        None,
        None,
        None,
        None,
        None,
        "read",
        None,
        None,
        None,
        "ok",
        None,
        None,
        None,
        None,
    )

    conn = _conn_two_queries([row])
    report = verify_chain(conn, from_seq=5, from_hash="b" * 64)

    assert not report.is_valid
    assert any("séquence" in e for e in report.errors)


def test_verify_chain_rejette_lot_non_vide_sans_signature():
    """Un lot non vide sans signature doit échouer si une clé est configurée"""
    import base64
    import secrets

    from deedbook.chain import GENESIS_HASH

    ev_data = {
        "schema_version": "1.0",
        "event_id": "evt-1",
        "idempotency_key": "k-1",
        "occurred_at": "2026-01-01T00:00:00+00:00",
        "actor_end_user": None,
        "actor_type": "human",
        "actor_role": None,
        "service_account": None,
        "app": "test",
        "untrusted_app": False,
        "component": None,
        "ip": None,
        "session_id": None,
        "request_id": None,
        "correlation_id": None,
        "action": "read",
        "resource_type": None,
        "resource_name": None,
        "resource_id": None,
        "result_status": "ok",
        "result_code": None,
        "result_message": None,
        "change_before": None,
        "change_after": None,
    }
    ev_hash = compute_event_hash(ev_data, GENESIS_HASH, 1)
    event_row = (
        1,
        GENESIS_HASH,
        ev_hash,
        "evt-1",
        "1.0",
        "k-1",
        "2026-01-01T00:00:00+00:00",
        None,
        "human",
        None,
        None,
        "test",
        False,
        None,
        None,
        None,
        None,
        None,
        "read",
        None,
        None,
        None,
        "ok",
        None,
        None,
        None,
        None,
    )
    batch_row = ("batch-1", "test", "1.0", 1, None, None, 1, 1, ev_hash, ev_hash, 1)
    key = base64.b64encode(secrets.token_bytes(32)).decode()

    conn = _conn_two_queries([event_row], [batch_row])
    report = verify_chain(conn, signing_key_b64=key)

    assert not report.is_valid
    assert any("Signature absente" in e for e in report.errors)


def test_compute_event_hash_normalizes_utc_and_jsonb_numbers():
    """Le hash doit être identique avant et après normalisation UTC et jsonb"""
    import datetime as dt

    from deedbook.api.schemas import AuditBatch
    from deedbook.chain import GENESIS_HASH

    plus2 = dt.timezone(dt.timedelta(hours=2))
    dt_plus2 = dt.datetime(2026, 12, 1, 12, 0, 0, tzinfo=plus2)
    dt_utc = dt.datetime(2026, 12, 1, 10, 0, 0, tzinfo=dt.UTC)

    base = {
        "schema_version": "1.0",
        "event_id": "evt-norm",
        "idempotency_key": "k-norm",
        "actor_type": "human",
        "app": "test",
        "untrusted_app": False,
        "action": "update",
        "result_status": "success",
    }
    h_in = compute_event_hash(
        {**base, "occurred_at": dt_plus2, "change_after": {"n": 1e16, "big": 1e23, "z": -0.0}},
        GENESIS_HASH,
        1,
    )
    h_pg = compute_event_hash(
        {
            **base,
            "occurred_at": dt_utc,
            "change_after": {"n": 10000000000000000, "big": 100000000000000000000000, "z": 0.0},
        },
        GENESIS_HASH,
        1,
    )
    assert h_in == h_pg

    now_plus2 = dt.datetime.now(plus2).isoformat()
    batch = AuditBatch.model_validate(
        {
            "batch_id": "00000000-0000-0000-0000-000000000001",
            "app": "test",
            "schema_version": "1.0",
            "events": [
                {
                    "event_id": "00000000-0000-0000-0000-000000000002",
                    "idempotency_key": "k-norm-1234",
                    "occurred_at": now_plus2,
                    "actor": {"type": "human", "end_user": "a@b.com"},
                    "origin": {"app": "test", "component": "api"},
                    "action": "read",
                    "result": {"status": "success"},
                }
            ],
        }
    )
    assert batch.events[0].occurred_at.utcoffset() == dt.timedelta(0)
