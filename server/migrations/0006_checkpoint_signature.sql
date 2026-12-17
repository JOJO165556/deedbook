-- Migration 0006 : Signature Ed25519 et empreinte SHA-256 des checkpoints d'archivage

ALTER TABLE deedbook.archive_checkpoints
    ADD COLUMN IF NOT EXISTS signature bytea,
    ADD COLUMN IF NOT EXISTS archive_sha256 text;
