"""Chaînage cryptographique SHA-256, signature Ed25519 des lots et vérification."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import math
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_HASH = "0" * 64

# Clés canoniques normalisées pour le hachage d'un événement (spec v1.0)
CANONICAL_KEYS = (
    "schema_version",
    "event_id",
    "idempotency_key",
    "occurred_at",
    "actor_end_user",
    "actor_type",
    "actor_role",
    "service_account",
    "app",
    "untrusted_app",
    "component",
    "ip",
    "session_id",
    "request_id",
    "correlation_id",
    "action",
    "resource_type",
    "resource_name",
    "resource_id",
    "result_status",
    "result_code",
    "result_message",
    "change_before",
    "change_after",
)


def _normalize_json_value(obj: Any) -> Any:
    """Aligne les flottants sur la normalisation PostgreSQL jsonb (-0.0, notation 1e+16)"""
    if isinstance(obj, dict):
        return {k: _normalize_json_value(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_json_value(v) for v in obj]
    if isinstance(obj, float) and not isinstance(obj, bool):
        if obj == 0.0:
            return 0.0
        serialized = json.dumps(obj)
        if math.isfinite(obj) and obj.is_integer() and "e+" in serialized:
            return int(Decimal(serialized))
    return obj


def compute_event_hash(event_data: dict[str, Any], prev_hash: str, seq: int) -> str:
    """Calcule l'empreinte SHA-256 canonique d'un événement liée à l'empreinte précédente."""
    canonical: dict[str, Any] = {}
    for key in CANONICAL_KEYS:
        val = event_data.get(key)
        # Normalisation UTC des horodatages et alignement jsonb des nombres
        if hasattr(val, "isoformat"):
            if getattr(val, "tzinfo", None) is not None:
                val = val.astimezone(dt.UTC)
            val = val.isoformat()
        elif key == "occurred_at" and isinstance(val, str):
            parsed = dt.datetime.fromisoformat(val)
            if parsed.tzinfo is not None:
                val = parsed.astimezone(dt.UTC).isoformat()
        elif key in ("change_before", "change_after") and val is not None:
            val = _normalize_json_value(val)
        canonical[key] = val

    canonical_json = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    hasher = hashlib.sha256()
    hasher.update(f"{prev_hash}:{seq}:".encode())
    hasher.update(canonical_json.encode("utf-8"))
    return hasher.hexdigest()


def _batch_signing_payload(meta: dict[str, Any]) -> bytes:
    return (
        f"deedbook:batch:v1:{meta['batch_id']}:{meta['app']}:{meta['schema_version']}:"
        f"{meta['event_count']}:{meta['first_seq']}:{meta['last_seq']}:"
        f"{meta['first_hash']}:{meta['last_hash']}"
    ).encode()


def _public_key_from_b64(key_b64: str) -> Ed25519PublicKey:
    """Charge une clé publique Ed25519 depuis une graine privée ou `pub:<base64>`."""
    if key_b64.startswith("pub:"):
        raw_pub = base64.b64decode(key_b64.removeprefix("pub:"))
        return Ed25519PublicKey.from_public_bytes(raw_pub)
    raw = base64.b64decode(key_b64)
    priv = Ed25519PrivateKey.from_private_bytes(raw)
    return priv.public_key()


def compute_key_id(signing_key_b64: str) -> str:
    """Calcule l'empreinte stable (16 car. hex) de la clé publique Ed25519."""
    pub = _public_key_from_b64(signing_key_b64)
    pub_bytes = pub.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(pub_bytes).hexdigest()[:16]


def sign_batch(meta: dict[str, Any], signing_key_b64: str) -> bytes:
    """Signe les métadonnées d'un lot avec la clé privée Ed25519 (32 octets)."""
    raw_seed = base64.b64decode(signing_key_b64)
    priv_key = Ed25519PrivateKey.from_private_bytes(raw_seed)
    payload = _batch_signing_payload(meta)
    return priv_key.sign(payload)


def verify_batch_signature(meta: dict[str, Any], signature: bytes, signing_key_b64: str) -> bool:
    """Vérifie la signature Ed25519 d'un lot d'audit."""
    try:
        pub_key = _public_key_from_b64(signing_key_b64)
        pub_key.verify(signature, _batch_signing_payload(meta))
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False


@dataclass
class VerifyReport:
    """Rapport d'audit et de vérification d'intégrité de la chaîne."""

    is_valid: bool = True
    events_verified: int = 0
    batches_verified: int = 0
    errors: list[str] = field(default_factory=list)


def verify_chain(
    conn: psycopg.Connection,
    signing_key_b64: str | None = None,
    from_seq: int | None = None,
    from_hash: str | None = None,
    previous_keys_b64: list[str] | None = None,
) -> VerifyReport:
    """Parcourt le journal d'audit et vérifie la chaîne SHA-256 et les signatures Ed25519.

    Si `from_seq` et `from_hash` sont fournis, la vérification reprend depuis ce point
    (utile après une purge conditionnée par un checkpoint d'archivage).
    """
    report = VerifyReport()

    # 1. Vérification séquentielle des événements
    if from_seq is not None:
        cursor = conn.execute(
            """
            SELECT
                integrity_seq, prev_hash, event_hash, event_id, schema_version, idempotency_key,
                occurred_at, actor_end_user, actor_type, actor_role, service_account,
                app, untrusted_app, component, ip, session_id, request_id, correlation_id,
                action, resource_type, resource_name, resource_id,
                result_status, result_code, result_message, change_before, change_after
            FROM deedbook.audit_events
            WHERE integrity_seq IS NOT NULL AND integrity_seq > %s
            ORDER BY integrity_seq ASC
            """,
            (from_seq,),
        )
    else:
        cursor = conn.execute(
            """
            SELECT
                integrity_seq, prev_hash, event_hash, event_id, schema_version, idempotency_key,
                occurred_at, actor_end_user, actor_type, actor_role, service_account,
                app, untrusted_app, component, ip, session_id, request_id, correlation_id,
                action, resource_type, resource_name, resource_id,
                result_status, result_code, result_message, change_before, change_after
            FROM deedbook.audit_events
            WHERE integrity_seq IS NOT NULL
            ORDER BY integrity_seq ASC
            """
        )
    rows = cursor.fetchall()
    expected_seq = (from_seq + 1) if from_seq is not None else 1
    expected_prev = from_hash if from_hash is not None else GENESIS_HASH

    for row in rows:
        seq = row[0]
        stored_prev = row[1]
        stored_hash = row[2]

        ev_dict = {
            "schema_version": row[4],
            "event_id": str(row[3]),
            "idempotency_key": row[5],
            "occurred_at": row[6].isoformat() if hasattr(row[6], "isoformat") else row[6],
            "actor_end_user": row[7],
            "actor_type": row[8],
            "actor_role": row[9],
            "service_account": row[10],
            "app": row[11],
            "untrusted_app": row[12],
            "component": row[13],
            "ip": row[14],
            "session_id": row[15],
            "request_id": row[16],
            "correlation_id": row[17],
            "action": row[18],
            "resource_type": row[19],
            "resource_name": row[20],
            "resource_id": row[21],
            "result_status": row[22],
            "result_code": row[23],
            "result_message": row[24],
            "change_before": row[25],
            "change_after": row[26],
        }

        if seq != expected_seq:
            report.is_valid = False
            report.errors.append(
                f"Rupture de séquence: attendu {expected_seq}, trouvé {seq} (event_id={row[3]})"
            )

        if stored_prev != expected_prev:
            report.is_valid = False
            exp_short = (expected_prev or "<null>")[:12]
            got_short = (stored_prev or "<null>")[:12]
            report.errors.append(
                f"Rupture de prev_hash à seq={seq}: attendu {exp_short}, trouvé {got_short}"
            )

        calculated_hash = compute_event_hash(ev_dict, stored_prev, seq)
        if calculated_hash != stored_hash:
            report.is_valid = False
            calc_short = (calculated_hash or "<null>")[:12]
            stor_short = (stored_hash or "<null>")[:12]
            report.errors.append(
                f"Altération du hash à seq={seq} (event_id={row[3]}): "
                f"recalculé {calc_short} != stocké {stor_short}"
            )

        expected_prev = stored_hash
        expected_seq = seq + 1
        report.events_verified += 1

    # 2. Vérification des lots
    keyring: dict[str, str] = {}
    ordered_keys: list[str] = []
    for k in [signing_key_b64, *(previous_keys_b64 or [])]:
        if k:
            ordered_keys.append(k)
            keyring[compute_key_id(k)] = k

    batches_query = """
        SELECT b.batch_id, b.app, b.schema_version, b.event_count, b.signature, b.key_id,
               min(e.integrity_seq), max(e.integrity_seq),
               (SELECT event_hash FROM deedbook.audit_events
                WHERE integrity_seq = min(e.integrity_seq)),
               (SELECT event_hash FROM deedbook.audit_events
                WHERE integrity_seq = max(e.integrity_seq)),
               count(e.event_id)
        FROM deedbook.audit_batches b
        LEFT JOIN deedbook.audit_events e ON b.batch_id = e.batch_id
        GROUP BY b.batch_id, b.app, b.schema_version, b.event_count, b.signature, b.key_id
    """
    if from_seq is not None:
        batches_query += """
        HAVING min(e.integrity_seq) > %s
        ORDER BY min(e.integrity_seq) ASC NULLS LAST
        """
        batches_cursor = conn.execute(batches_query, (from_seq,))
    else:
        batches_query += " ORDER BY min(e.integrity_seq) ASC NULLS LAST"
        batches_cursor = conn.execute(batches_query)
    for b_row in batches_cursor.fetchall():
        (
            b_id,
            app,
            s_ver,
            count,
            sig,
            key_id,
            first_seq,
            last_seq,
            first_hash,
            last_hash,
            actual_count,
        ) = b_row
        report.batches_verified += 1

        if count != actual_count:
            report.is_valid = False
            report.errors.append(
                f"Incohérence du lot {b_id}: event_count={count} != événements réels={actual_count}"
            )

        # Un lot non vide doit être signé : sans ce contrôle, effacer la signature
        # suffit à réécrire la chaîne sans posséder la clé privée
        if ordered_keys and not sig and actual_count > 0:
            report.is_valid = False
            report.errors.append(f"Signature absente pour le lot {b_id}")

        if ordered_keys and sig and first_seq is not None:
            meta = {
                "batch_id": str(b_id),
                "app": app,
                "schema_version": s_ver,
                "event_count": count,
                "first_seq": first_seq,
                "last_seq": last_seq,
                "first_hash": first_hash,
                "last_hash": last_hash,
            }
            sig_bytes = bytes(sig)
            if key_id is not None:
                matched_key = keyring.get(key_id)
                if not matched_key or not verify_batch_signature(meta, sig_bytes, matched_key):
                    report.is_valid = False
                    report.errors.append(f"Signature invalide pour le lot {b_id}")
            else:
                # Compatibilité arrière : les lots antérieurs sans key_id sont vérifiés
                # contre la clé courante ou les clés historiques fournies.
                if not any(verify_batch_signature(meta, sig_bytes, k) for k in ordered_keys):
                    report.is_valid = False
                    report.errors.append(f"Signature invalide pour le lot {b_id}")

    return report
