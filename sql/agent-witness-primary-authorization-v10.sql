-- Existing independent witness ledger only, AFTER agent-witness-primary-settlement.
BEGIN;
ALTER TABLE witness_lifecycle_uses ADD COLUMN primary_authorization_sha256 text,
 ADD CONSTRAINT witness_primary_authorization_scope CHECK(primary_authorization_sha256 IS NULL OR (primary_settlement_required AND primary_stage_started AND primary_authorization_sha256 ~ '^[a-f0-9]{64}$'));
COMMIT;
