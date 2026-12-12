-- V8: extend the SAME witness ledger. Run after agent-witness-terminal.sql.
BEGIN;
ALTER TABLE witness_lifecycle_uses DROP CONSTRAINT witness_lifecycle_uses_operation_kind_check;
ALTER TABLE witness_lifecycle_uses ADD CONSTRAINT witness_lifecycle_uses_operation_kind_check CHECK(operation_kind IN ('V3','TRANSFER_PUBLICATION','TRANSFER_WRITE','TRANSFER_DISCOVERY'));
ALTER TABLE witness_lifecycle_uses DROP CONSTRAINT witness_pending_terminal_kind;
ALTER TABLE witness_lifecycle_uses ADD COLUMN primary_settlement_required boolean NOT NULL DEFAULT false, ADD COLUMN primary_stage_started boolean NOT NULL DEFAULT false, ADD CONSTRAINT witness_primary_stage_scope CHECK(NOT primary_stage_started OR primary_settlement_required);
ALTER TABLE witness_lifecycle_uses ADD CONSTRAINT witness_pending_terminal_kind CHECK(
 (operation_kind='V3' AND pending_terminal IS NULL AND NOT primary_settlement_required) OR
 (operation_kind IN ('TRANSFER_PUBLICATION','TRANSFER_WRITE') AND ((state='CONSUMED')=(pending_terminal IS NOT NULL))) OR
 (operation_kind='TRANSFER_DISCOVERY' AND state IN ('PENDING','TERMINAL') AND pending_terminal IS NULL AND NOT primary_settlement_required));
-- Multiple independently fenced writes of one job can share a delegation
-- generation. Preserve V3 resource generation uniqueness, request/claim
-- uniqueness and the existing active-resource exclusion.
DO $nx$
DECLARE n text;
BEGIN
 SELECT conname INTO STRICT n FROM pg_constraint WHERE conrelid='witness_lifecycle_uses'::regclass AND contype='u' AND pg_get_constraintdef(oid)='UNIQUE (authority_id, device_id, installation_lineage_id, resource_id, generation)';
 EXECUTE format('ALTER TABLE witness_lifecycle_uses DROP CONSTRAINT %I',n);
END $nx$;
CREATE UNIQUE INDEX witness_v3_resource_generation ON witness_lifecycle_uses(authority_id,device_id,installation_lineage_id,resource_id,generation) WHERE operation_kind='V3';
COMMIT;
