-- Identifiant de clé Ed25519 sur les lots pour la rotation sans rupture de vérification
ALTER TABLE deedbook.audit_batches
    ADD COLUMN IF NOT EXISTS key_id text;
