"""CLI deedbook : init, doctor, verify, anchor, archive, serve, project add."""

from __future__ import annotations

import argparse
import sys


def cmd_init(_args: argparse.Namespace) -> int:
    from deedbook.admin import init

    return init()


def cmd_doctor(_args: argparse.Namespace) -> int:
    from deedbook.admin import doctor

    return doctor()


def cmd_archive(args: argparse.Namespace) -> int:
    import json
    from datetime import date
    from pathlib import Path

    from deedbook.admin import connect, database_url
    from deedbook.archive import archive_before, save_checkpoint
    from deedbook.config import get_settings

    try:
        before = date.fromisoformat(args.before)
    except ValueError:
        print(f"archive : date invalide '{args.before}' (format attendu : YYYY-MM-DD)")
        return 1

    output = Path(args.output)
    settings = get_settings()
    signing_key = settings.signing_key.get_secret_value() if settings.signing_key else ""

    with connect(database_url()) as conn:
        count = archive_before(conn, before=before, signing_key_b64=signing_key, output_path=output)
        if count == 0:
            print(f"archive : aucun événement antérieur à {before}")
            return 0
        archived_data = json.loads(output.read_text())
        last_ev = archived_data["events"][-1]
        last_seq = int(last_ev["integrity_seq"])
        last_hash = str(last_ev["event_hash"])
        save_checkpoint(
            conn,
            archived_before=before,
            event_count=count,
            last_seq=last_seq,
            last_hash=last_hash,
            archive_path=str(output.resolve()),
            signing_key_b64=signing_key,
        )

    print(f"archive : {count} événements -> {output}")
    return 0


def cmd_purge(args: argparse.Namespace) -> int:
    from datetime import date

    from deedbook.admin import connect, database_url
    from deedbook.archive import purge_archived

    try:
        before = date.fromisoformat(args.before)
    except ValueError:
        print(f"purge : date invalide '{args.before}' (format attendu : YYYY-MM-DD)")
        return 1

    with connect(database_url()) as conn:
        try:
            count = purge_archived(conn, before=before)
        except ValueError as exc:
            print(f"purge : {exc}")
            return 1

    print(f"purge : {count} événements supprimés (before={before})")
    return 0


def cmd_reconcile(args: argparse.Namespace) -> int:
    import sys
    from pathlib import Path

    from deedbook.admin import connect, database_url
    from deedbook.reconcile import parse_pgaudit_log, reconcile_pgaudit

    if args.log == "-":
        content = sys.stdin.read()
    else:
        log_path = Path(args.log)
        if not log_path.exists():
            print(f"reconcile : fichier introuvable '{args.log}'")
            return 1
        content = log_path.read_text()

    entries = parse_pgaudit_log(content)
    with connect(database_url()) as conn:
        report = reconcile_pgaudit(conn, entries)

    print(f"Entrées analysées  : {report.total_entries}")
    print(f"Écritures détectées: {report.writes_analyzed}")
    print(f"Événements validés : {report.matched_events}")

    if report.is_clean:
        print("reconcile : aucune écriture orpheline détectée (intégrité validée)")
        return 0

    print(f"reconcile : ALERTE - {len(report.orphans)} écritures orphelines détectées :")
    for o in report.orphans:
        print(f"  - [{o.entry.command}] {o.entry.object_name} : {o.reason}")
    return 1


def cmd_anchor(_args: argparse.Namespace) -> int:
    from deedbook.admin import connect, database_url
    from deedbook.anchor import publish_anchor
    from deedbook.config import get_settings

    settings = get_settings()
    if not settings.anchor_url:
        print("anchor : anchor_url non configurée (DEEDBOOK_ANCHOR_URL), rien à faire")
        return 0

    signing_key = settings.signing_key.get_secret_value() if settings.signing_key else ""
    with connect(database_url()) as conn:
        publish_anchor(conn, anchor_url=settings.anchor_url, signing_key_b64=signing_key)
    print(f"anchor : empreinte publiée vers {settings.anchor_url}")
    return 0


def cmd_verify(_args: argparse.Namespace) -> int:
    from deedbook.admin import connect, database_url
    from deedbook.archive import get_latest_checkpoint
    from deedbook.chain import verify_chain
    from deedbook.config import get_settings

    settings = get_settings()
    signing_key = settings.signing_key.get_secret_value() if settings.signing_key else None
    prev_raw = (
        settings.previous_signing_keys.get_secret_value() if settings.previous_signing_keys else ""
    )
    previous_keys = [k.strip() for k in prev_raw.split(",") if k.strip()]

    with connect(database_url()) as conn:
        try:
            checkpoint = get_latest_checkpoint(
                conn,
                signing_key_b64=signing_key,
                previous_keys_b64=previous_keys,
            )
        except ValueError as exc:
            print(f"verify : ÉCHEC D'INTÉGRITÉ - {exc}")
            return 1
        min_row = conn.execute(
            "SELECT MIN(integrity_seq) FROM deedbook.audit_events WHERE integrity_seq IS NOT NULL"
        ).fetchone()
        min_seq = min_row[0] if min_row else None
        if checkpoint and (min_seq is None or min_seq > checkpoint[0]):
            from_seq, from_hash = checkpoint
            print(f"Reprise depuis checkpoint : seq={from_seq} hash={from_hash[:12]}...")
        else:
            from_seq, from_hash = None, None
        report = verify_chain(
            conn,
            signing_key_b64=signing_key,
            from_seq=from_seq,
            from_hash=from_hash,
            previous_keys_b64=previous_keys,
        )

    print(f"Événements vérifiés : {report.events_verified}")
    print(f"Lots vérifiés       : {report.batches_verified}")
    if report.is_valid:
        print("verify : intégrité de la chaîne validée (aucune altération)")
        return 0

    print("verify : ÉCHEC D'INTÉGRITÉ - altérations détectées :")
    for err in report.errors:
        print(f"  - {err}")
    return 1


def cmd_project_add(args: argparse.Namespace) -> int:
    from deedbook.admin import add_project

    return add_project(args.name)


def cmd_project_read_token(args: argparse.Namespace) -> int:
    from deedbook.admin import issue_read_token

    return issue_read_token(args.name)


def cmd_project_read_token_revoke(args: argparse.Namespace) -> int:
    from deedbook.admin import revoke_read_token

    return revoke_read_token(args.name)


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from deedbook.config import get_settings

    settings = get_settings()
    host = args.host or "127.0.0.1"
    port = args.port or settings.port
    uvicorn.run("deedbook.api:create_app", factory=True, host=host, port=port, reload=args.reload)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="deedbook", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Applique migrations, crée rôles et clés").set_defaults(
        func=cmd_init
    )
    sub.add_parser("doctor", help="Vérifie la configuration et l'environnement").set_defaults(
        func=cmd_doctor
    )
    sub.add_parser("verify", help="Vérifie la chaîne d'intégrité du journal").set_defaults(
        func=cmd_verify
    )
    sub.add_parser(
        "anchor", help="Publie l'empreinte courante vers le serveur d'ancrage"
    ).set_defaults(func=cmd_anchor)

    arc = sub.add_parser("archive", help="Archive les événements expirés dans un fichier signé")
    arc.add_argument("--before", required=True, help="Date limite ISO 8601 (YYYY-MM-DD)")
    arc.add_argument("--output", default="deedbook-archive.json", help="Fichier de sortie")
    arc.set_defaults(func=cmd_archive)

    purge = sub.add_parser("purge", help="Supprime les événements archivés (checkpoint requis)")
    purge.add_argument("--before", required=True, help="Date limite ISO 8601 (YYYY-MM-DD)")
    purge.set_defaults(func=cmd_purge)

    rec = sub.add_parser(
        "reconcile",
        help="Rapproche les journaux pgAudit et détecte les écritures orphelines",
    )
    rec.add_argument(
        "--log",
        required=True,
        help="Fichier de logs PostgreSQL pgAudit (ou '-' pour stdin)",
    )
    rec.set_defaults(func=cmd_reconcile)

    serve = sub.add_parser("serve", help="Démarre le serveur API FastAPI")
    serve.add_argument("--host", default=None, help="Hôte d'écoute (défaut: 127.0.0.1)")
    serve.add_argument(
        "--port", type=int, default=None, help="Port d'écoute (défaut: DEEDBOOK_PORT ou 8000)"
    )
    serve.add_argument("--reload", action="store_true", help="Rechargement automatique")
    serve.set_defaults(func=cmd_serve)

    project = sub.add_parser("project", help="Gestion des projets audités")
    project_sub = project.add_subparsers(dest="project_command", required=True)
    add = project_sub.add_parser("add", help="Enregistre un projet à auditer")
    add.add_argument("name")
    add.set_defaults(func=cmd_project_add)

    read_token = project_sub.add_parser(
        "read-token", help="Émet ou fait tourner le jeton de lecture d'un projet"
    )
    read_token.add_argument("name")
    read_token.set_defaults(func=cmd_project_read_token)

    read_revoke = project_sub.add_parser(
        "revoke-read-token", help="Révoque le jeton de lecture d'un projet"
    )
    read_revoke.add_argument("name")
    read_revoke.set_defaults(func=cmd_project_read_token_revoke)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
