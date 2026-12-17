"""Moteur d'analyse pgAudit et de réconciliation des écritures orphelines (ATK-05)."""

from __future__ import annotations

import csv
import io
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import psycopg

logger = logging.getLogger(__name__)

_CORRELATION_RE = re.compile(
    r"(?:/\*\s*correlation_id\s*[:=]\s*([^\s\*]+)\s*\*/|"
    r"--\s*correlation_id\s*[:=]\s*([^\s]+)|"
    r"set_config\s*\(\s*['\"](?:app|deedbook)\.correlation_id['\"]\s*,\s*['\"]([^'\"]+)['\"])",
    re.IGNORECASE,
)

_WRITE_CLASSES = frozenset({"WRITE", "DDL", "ROLE"})
_WRITE_COMMANDS = frozenset(
    {"INSERT", "UPDATE", "DELETE", "TRUNCATE", "DROP", "ALTER", "CREATE", "GRANT", "REVOKE"}
)
_SENSITIVE_MISC_RE = re.compile(
    r"\b(?:session_replication_role|set\s+role|reset\s+role)\b",
    re.IGNORECASE,
)
_ACTION_COMMAND_MAP: dict[str, frozenset[str]] = {
    "create": frozenset({"INSERT"}),
    "insert": frozenset({"INSERT"}),
    "update": frozenset({"UPDATE"}),
    "modify": frozenset({"UPDATE"}),
    "delete": frozenset({"DELETE"}),
    "remove": frozenset({"DELETE"}),
    "truncate": frozenset({"TRUNCATE"}),
    "drop": frozenset({"DROP"}),
    "alter": frozenset({"ALTER"}),
    "grant": frozenset({"GRANT"}),
    "revoke": frozenset({"REVOKE"}),
}


def _table_matches(object_name: str, resource_name: str | None) -> bool:
    obj = object_name.strip().lower()
    if not obj:
        return True
    if not resource_name:
        return False
    res = resource_name.strip().lower()
    if obj == res:
        return True
    if "." in obj and "." not in res:
        return obj.rsplit(".", 1)[1] == res
    return False


def _action_matches(action: str | None, command: str) -> bool:
    if not action:
        return False
    allowed = _ACTION_COMMAND_MAP.get(action.strip().lower())
    if allowed is None:
        return False
    return command.upper() in allowed


@dataclass
class PgAuditEntry:
    """Entrée extraite d'une ligne de journalisation pgAudit."""

    statement_id: int
    substatement_id: int
    audit_class: str
    command: str
    object_type: str
    object_name: str
    statement: str
    correlation_id: str | None = None


@dataclass
class OrphanWrite:
    """Écriture base de données détectée sans justification applicative."""

    entry: PgAuditEntry
    reason: str


@dataclass
class ReconciliationReport:
    """Bilan du rapprochement entre journaux pgAudit et événements deedbook."""

    total_entries: int = 0
    writes_analyzed: int = 0
    matched_events: int = 0
    orphans: list[OrphanWrite] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return len(self.orphans) == 0


def _extract_correlation_id(statement: str) -> str | None:
    match = _CORRELATION_RE.search(statement)
    if not match:
        return None
    for group in match.groups():
        if group:
            return group.strip()
    return None


def parse_pgaudit_line(line: str) -> PgAuditEntry | None:
    """Analyse une ligne de log PostgreSQL et extrait l'enregistrement pgAudit si présent."""
    marker = "AUDIT: "
    idx = line.find(marker)
    if idx == -1:
        return None

    csv_data = line[idx + len(marker) :].strip()
    reader = csv.reader(io.StringIO(csv_data))
    try:
        fields = next(reader)
    except (StopIteration, csv.Error):
        return None

    if len(fields) < 8:
        return None

    try:
        stmt_id = int(fields[1])
        substmt_id = int(fields[2])
    except ValueError:
        return None

    audit_class = fields[3].strip().upper()
    command = fields[4].strip().upper()
    object_type = fields[5].strip().upper()
    object_name = fields[6].strip()
    statement = fields[7].strip()

    correlation_id = _extract_correlation_id(statement)

    return PgAuditEntry(
        statement_id=stmt_id,
        substatement_id=substmt_id,
        audit_class=audit_class,
        command=command,
        object_type=object_type,
        object_name=object_name,
        statement=statement,
        correlation_id=correlation_id,
    )


def parse_pgaudit_log(content: str) -> list[PgAuditEntry]:
    """Extrait tous les événements pgAudit d'un flux de logs textuel."""
    entries: list[PgAuditEntry] = []
    for line in content.splitlines():
        entry = parse_pgaudit_line(line)
        if entry is not None:
            entries.append(entry)
    return entries


def reconcile_pgaudit(
    conn: psycopg.Connection,
    entries: list[PgAuditEntry],
) -> ReconciliationReport:
    """Rapproche les écritures pgAudit avec les événements journalisés dans deedbook."""
    report = ReconciliationReport(total_entries=len(entries))
    used_event_ids: set[str] = set()

    for entry in entries:
        is_sensitive_misc = entry.audit_class == "MISC" and bool(
            _SENSITIVE_MISC_RE.search(entry.statement)
        )
        is_write = (
            entry.audit_class in _WRITE_CLASSES
            or entry.command in _WRITE_COMMANDS
            or is_sensitive_misc
        )
        if not is_write:
            continue

        report.writes_analyzed += 1

        if is_sensitive_misc:
            report.orphans.append(
                OrphanWrite(
                    entry=entry,
                    reason="Changement de session/rôle sensible détecté dans pgAudit",
                )
            )
            continue

        if not entry.correlation_id:
            report.orphans.append(
                OrphanWrite(
                    entry=entry,
                    reason="Aucun correlation_id dans la requête SQL",
                )
            )
            continue

        rows = conn.execute(
            """
            SELECT event_id, resource_name, action
            FROM deedbook.audit_events
            WHERE correlation_id = %s
            ORDER BY occurred_at ASC
            """,
            (entry.correlation_id,),
        ).fetchall()

        if not rows:
            report.orphans.append(
                OrphanWrite(
                    entry=entry,
                    reason=f"correlation_id '{entry.correlation_id}' introuvable dans audit_events",
                )
            )
            continue

        matched_id: str | None = None
        mismatch_reason = f"correlation_id '{entry.correlation_id}' déjà consommé ou incompatible"
        for row in rows:
            ev_id = str(row[0])
            res_name = row[1] if len(row) > 1 else None
            ev_action = row[2] if len(row) > 2 else None
            if ev_id in used_event_ids:
                continue
            if not _table_matches(entry.object_name, res_name):
                mismatch_reason = f"Cible SQL '{entry.object_name}' != resource_name '{res_name}'"
                continue
            if not _action_matches(ev_action, entry.command):
                mismatch_reason = (
                    f"Commande SQL '{entry.command}' incompatible avec action '{ev_action}'"
                )
                continue
            matched_id = ev_id
            break

        if matched_id is None:
            report.orphans.append(OrphanWrite(entry=entry, reason=mismatch_reason))
        else:
            used_event_ids.add(matched_id)
            report.matched_events += 1

    return report
