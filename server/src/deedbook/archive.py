"""Archivage scellé des événements expirés selon la politique de rétention."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from deedbook.chain import _public_key_from_b64

if TYPE_CHECKING:
    import psycopg

logger = logging.getLogger(__name__)

_SELECT_EVENTS = """
    SELECT
        event_id, schema_version, idempotency_key,
        occurred_at, received_at, batch_id,
        app, untrusted_app,
        actor_end_user, actor_type, actor_role, service_account,
        component, ip, session_id, request_id, correlation_id,
        action, resource_type, resource_name, resource_id,
        result_status, result_code, result_message,
        change_before, change_after,
        integrity_seq, event_hash, prev_hash
    FROM deedbook.audit_events
    WHERE occurred_at < %s
      AND integrity_seq IS NOT NULL
      AND integrity_seq < COALESCE(
          (SELECT MIN(integrity_seq) FROM deedbook.audit_events
           WHERE occurred_at >= %s AND integrity_seq IS NOT NULL),
          9223372036854775807
      )
    ORDER BY integrity_seq
"""

_INSERT_CHECKPOINT = """
    INSERT INTO deedbook.archive_checkpoints
        (archived_before, event_count, last_seq, last_hash, archive_path, archive_sha256, signature)
    VALUES (%s, %s, %s, %s, %s, %s, %s)
"""

_SELECT_CHECKPOINT = """
    SELECT event_count, last_seq FROM deedbook.archive_checkpoints
    WHERE archived_before = %s AND last_seq > 0
    ORDER BY last_seq DESC
    LIMIT 1
"""

_SELECT_ARCHIVE_CURSOR = """
    SELECT integrity_seq, event_hash
    FROM deedbook.audit_events
    WHERE occurred_at < %s
      AND integrity_seq IS NOT NULL
      AND integrity_seq < COALESCE(
          (SELECT MIN(integrity_seq) FROM deedbook.audit_events
           WHERE occurred_at >= %s AND integrity_seq IS NOT NULL),
          9223372036854775807
      )
    ORDER BY integrity_seq DESC
    LIMIT 1
"""

_SELECT_LATEST_CHECKPOINT = """
    SELECT archived_before, event_count, last_seq, last_hash, archive_sha256, signature
    FROM deedbook.archive_checkpoints
    WHERE last_seq > 0
    ORDER BY last_seq DESC
    LIMIT 1
"""

_DISABLE_IMMUTABLE_TRIGGER = (
    "ALTER TABLE deedbook.audit_events DISABLE TRIGGER audit_events_immutable"
)
_ENABLE_IMMUTABLE_TRIGGER = (
    "ALTER TABLE deedbook.audit_events ENABLE TRIGGER audit_events_immutable"
)

_DELETE_EVENTS = """
    DELETE FROM deedbook.audit_events
    WHERE integrity_seq <= %s
"""


def _serialize(value: object) -> object:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    return value


def _checkpoint_signing_payload(
    archived_before: date | str,
    event_count: int,
    last_seq: int,
    last_hash: str,
    archive_sha256: str,
) -> bytes:
    before_str = (
        archived_before.isoformat()
        if hasattr(archived_before, "isoformat")
        else str(archived_before)
    )
    return (
        f"deedbook:checkpoint:v1:{before_str}:{event_count}:{last_seq}:{last_hash}:{archive_sha256}"
    ).encode()


def _verify_checkpoint_signature(
    archived_before: date | str,
    event_count: int,
    last_seq: int,
    last_hash: str,
    archive_sha256: str,
    signature: bytes | memoryview,
    keys_b64: list[str],
) -> bool:
    payload = _checkpoint_signing_payload(
        archived_before, event_count, last_seq, last_hash, archive_sha256
    )
    sig_bytes = bytes(signature)
    for key_b64 in keys_b64:
        try:
            pub = _public_key_from_b64(key_b64)
            pub.verify(sig_bytes, payload)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def _checkpoint_signing_payload(
    archived_before: date | str,
    event_count: int,
    last_seq: int,
    last_hash: str,
    archive_sha256: str,
) -> bytes:
    before_str = (
        archived_before.isoformat()
        if hasattr(archived_before, "isoformat")
        else str(archived_before)
    )
    return (
        f"deedbook:checkpoint:v1:{before_str}:{event_count}:{last_seq}:{last_hash}:{archive_sha256}"
    ).encode()


def _verify_checkpoint_signature(
    archived_before: date | str,
    event_count: int,
    last_seq: int,
    last_hash: str,
    archive_sha256: str,
    signature: bytes | memoryview,
    keys_b64: list[str],
) -> bool:
    payload = _checkpoint_signing_payload(
        archived_before, event_count, last_seq, last_hash, archive_sha256
    )
    sig_bytes = bytes(signature)
    for key_b64 in keys_b64:
        try:
            pub = _public_key_from_b64(key_b64)
            pub.verify(sig_bytes, payload)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def archive_before(
    conn: psycopg.Connection,
    before: date,
    signing_key_b64: str,
    output_path: Path,
) -> int:
    """Exporte les événements antérieurs à `before` dans une archive JSON signée.

    Seul le préfixe contigu par `integrity_seq` est exporté pour éviter toute rupture de chaîne
    si un événement ancien arrive en retard. Retourne 0 si aucun événement n'est éligible.
    """
    cutoff = datetime(before.year, before.month, before.day, tzinfo=UTC)
    cursor = conn.execute(_SELECT_EVENTS, (cutoff, cutoff))
    rows = cursor.fetchall()

    if not rows:
        return 0

    col_names = [desc[0] for desc in cursor.description]
    events = [
        {col: _serialize(val) for col, val in zip(col_names, row, strict=True)} for row in rows
    ]

    payload = {
        "archived_at": datetime.now(UTC).isoformat(),
        "before": before.isoformat(),
        "event_count": len(events),
        "events": events,
    }

    message = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    seed = base64.b64decode(signing_key_b64)
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    signature = base64.b64encode(private_key.sign(message)).decode()

    archive = {**payload, "signature_ed25519": signature}
    output_path.write_text(json.dumps(archive, indent=2, ensure_ascii=False))

    logger.info("archivage : %d événements -> %s", len(events), output_path)
    return len(events)


def latest_checkpoint_cursor(conn: psycopg.Connection, before: date) -> tuple[int, str]:
    """Retourne (last_seq, last_hash) du dernier événement contigu antérieur à `before`"""
    cutoff = datetime(before.year, before.month, before.day, tzinfo=UTC)
    row = conn.execute(_SELECT_ARCHIVE_CURSOR, (cutoff, cutoff)).fetchone()
    if row is None or row[0] is None or row[1] is None:
        return 0, ""
    return int(row[0]), str(row[1])


def get_latest_checkpoint(
    conn: psycopg.Connection,
    *,
    signing_key_b64: str | None = None,
    previous_keys_b64: list[str] | None = None,
) -> tuple[int, str] | None:
    """Retourne (last_seq, last_hash) du dernier checkpoint d'archivage s'il est valide.

    Quand une clé de vérification est fournie, exige une signature Ed25519 valide ;
    lève ValueError si un checkpoint est présent sans signature ou avec signature invalide.
    """
    row = conn.execute(_SELECT_LATEST_CHECKPOINT).fetchone()
    if row is None:
        return None
    if len(row) == 2:
        if row[0] is None or row[1] is None:
            return None
        return int(row[0]), str(row[1])

    archived_before, event_count, last_seq, last_hash, archive_sha256, signature = row
    if last_seq is None or last_hash is None:
        return None

    ordered_keys = [k for k in [signing_key_b64, *(previous_keys_b64 or [])] if k]
    if ordered_keys:
        if not signature or not archive_sha256:
            raise ValueError("Signature de checkpoint d'archivage absente")
        if not _verify_checkpoint_signature(
            archived_before,
            int(event_count),
            int(last_seq),
            str(last_hash),
            str(archive_sha256),
            signature,
            ordered_keys,
        ):
            raise ValueError("Signature de checkpoint d'archivage invalide")

    return int(last_seq), str(last_hash)


def save_checkpoint(
    conn: psycopg.Connection,
    archived_before: date,
    event_count: int,
    last_seq: int,
    last_hash: str,
    archive_path: str,
    *,
    signing_key_b64: str | None = None,
    archive_sha256: str | None = None,
) -> None:
    """Enregistre un checkpoint d'archivage signé dans archive_checkpoints."""
    digest = archive_sha256
    if digest is None:
        path = Path(archive_path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""

    sig_bytes: bytes | None = None
    if signing_key_b64:
        payload = _checkpoint_signing_payload(
            archived_before, event_count, last_seq, last_hash, digest
        )
        seed = base64.b64decode(signing_key_b64)
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        sig_bytes = private_key.sign(payload)

    conn.execute(
        _INSERT_CHECKPOINT,
        (archived_before, event_count, last_seq, last_hash, archive_path, digest, sig_bytes),
    )
    logger.info("checkpoint : archived_before=%s count=%d", archived_before, event_count)


def purge_archived(conn: psycopg.Connection, before: date) -> int:
    """Supprime exactement les événements couverts par le checkpoint pour `before`.

    Lève ValueError si aucun checkpoint n'existe ou si le nombre supprimé diffère de
    `event_count` (la transaction est alors annulée).
    """
    row = conn.execute(_SELECT_CHECKPOINT, (before,)).fetchone()
    if row is None:
        raise ValueError(f"aucun checkpoint d'archivage pour la date {before}")

    expected_count, last_seq = int(row[0]), int(row[1])
    with conn.transaction():
        conn.execute(_DISABLE_IMMUTABLE_TRIGGER)
        try:
            cursor = conn.execute(_DELETE_EVENTS, (last_seq,))
            count: int = cursor.rowcount
            if count != expected_count:
                raise ValueError(
                    f"purge annulée : {count} lignes supprimées != event_count={expected_count}"
                )
        finally:
            conn.execute(_ENABLE_IMMUTABLE_TRIGGER)
    logger.info("purge : %d événements supprimés (before=%s, last_seq=%d)", count, before, last_seq)
    return count
