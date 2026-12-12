-- Explicit extension of the existing off-host witness; no new ledger.
BEGIN;
ALTER TABLE witness_lifecycle_uses
 ADD COLUMN operation_kind text NOT NULL DEFAULT 'V3' CHECK(operation_kind IN ('V3','TRANSFER_PUBLICATION')),
 ADD COLUMN pending_terminal jsonb,
 ADD CONSTRAINT witness_pending_terminal_kind CHECK(
 (operation_kind='V3' AND pending_terminal IS NULL) OR
 (operation_kind='TRANSFER_PUBLICATION' AND ((state='CONSUMED')=(pending_terminal IS NOT NULL))));
COMMIT;
