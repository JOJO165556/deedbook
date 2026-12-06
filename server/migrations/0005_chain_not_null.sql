-- Contrainte garantissant qu'aucun événement ne soit inséré sans chaînage complet
ALTER TABLE deedbook.audit_events
    DROP CONSTRAINT IF EXISTS audit_events_chain_not_null,
    ADD CONSTRAINT audit_events_chain_not_null CHECK (
        integrity_seq IS NOT NULL
        AND event_hash IS NOT NULL
        AND prev_hash IS NOT NULL
    ) NOT VALID;
