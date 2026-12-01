"""Banc d'essai reproductible pour les scénarios de fiabilité Deedbook.

Garde-fou : refuse de s'exécuter si la base cible n'est pas locale ou ne se termine
pas par `_lab` ou `deedbook` afin d'éviter toute écriture sur une base tierce.
"""

from __future__ import annotations

import datetime as dt
import os
import uuid
from urllib.parse import urlparse

import httpx
import psycopg


def _assert_safe_dsn(dsn: str) -> None:
    parsed = urlparse(dsn)
    host = (parsed.hostname or "").lower()
    dbname = parsed.path.lstrip("/").lower()
    if host not in {"localhost", "127.0.0.1", "::1"}:
        raise SystemExit(f"Refus : hôte non local ({host})")
    if not (dbname.endswith("_lab") or dbname == "deedbook"):
        raise SystemExit(f"Refus : nom de base non autorisé pour le lab ({dbname})")


def make_batch(app: str, count: int = 1, prefix: str = "bench") -> dict:
    """Construit un lot d'événements conforme au schéma v1.0."""
    now = dt.datetime.now(dt.UTC).isoformat()
    events = [
        {
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "idempotency_key": f"{prefix}_{i}_{uuid.uuid4().hex[:12]}",
            "occurred_at": now,
            "origin": {"app": app},
            "action": "create",
            "actor": {"type": "human", "end_user": "bench@example.com"},
            "resource": {"type": "record", "id": f"{prefix}_{i}", "name": "bench_items"},
            "result": {"status": "success"},
            "change": {"after": {"seq": i}},
        }
        for i in range(count)
    ]
    return {
        "schema_version": "1.0",
        "batch_id": str(uuid.uuid4()),
        "app": app,
        "sent_at": now,
        "events": events,
    }


def check_auth_strict(engine_url: str, token: str, app_name: str, dsn: str) -> None:
    """Vérifie le rejet strict 401/403 et l'absence d'écriture en base."""
    with psycopg.connect(dsn) as conn:
        before = conn.execute("SELECT COUNT(*) FROM deedbook.audit_events").fetchone()[0]

    r_401 = httpx.post(
        f"{engine_url}/v1/events",
        json=make_batch(app_name, 1, "sc11_401"),
        headers={"Authorization": "Bearer dbk_invalid_token_check"},
        timeout=5.0,
    )
    r_403 = httpx.post(
        f"{engine_url}/v1/events",
        json=make_batch("other-unregistered-app", 1, "sc11_403"),
        headers={"Authorization": f"Bearer {token}"},
        timeout=5.0,
    )
    with psycopg.connect(dsn) as conn:
        after = conn.execute("SELECT COUNT(*) FROM deedbook.audit_events").fetchone()[0]

    if r_401.status_code != 401:
        raise RuntimeError(f"Attendu 401, reçu {r_401.status_code}")
    if r_403.status_code != 403:
        raise RuntimeError(f"Attendu 403, reçu {r_403.status_code}")
    if before != after:
        raise RuntimeError(f"Écriture inattendue : {before} -> {after}")
    print(f"SC11 OK : 401/403 stricts, count={after}")


def main() -> None:
    engine_url = os.environ.get("DEEDBOOK_ENGINE_URL", "http://localhost:8000").rstrip("/")
    dsn = os.environ["DEEDBOOK_DATABASE_URL"]
    token = os.environ["DEEDBOOK_API_TOKEN"]
    app_name = os.environ.get("DEEDBOOK_APP_NAME", "conduit")

    _assert_safe_dsn(dsn)
    check_auth_strict(engine_url, token, app_name, dsn)


if __name__ == "__main__":
    main()
