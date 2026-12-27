-- Jetons de lecture par application (préfixe dbr_), distincts du jeton d'ingestion.
-- NULL : l'application n'a pas de droit de lecture. Le hash est du SHA-256 hexadécimal.

ALTER TABLE deedbook.apps
    ADD COLUMN IF NOT EXISTS read_token_hash text;

CREATE UNIQUE INDEX IF NOT EXISTS apps_read_token_hash_uidx
    ON deedbook.apps (read_token_hash)
    WHERE read_token_hash IS NOT NULL;
