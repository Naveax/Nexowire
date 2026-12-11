-- Explicit migration on the EXISTING independently operated witness PG only.
-- Never run on the protected Agent/Hub or restore-together database.
BEGIN;
CREATE TABLE witness_lifecycle (
 authority_id uuid PRIMARY KEY, store_id uuid NOT NULL UNIQUE,
 owner_account_id uuid NOT NULL, owner_epoch bigint NOT NULL CHECK(owner_epoch>0),
 directory_head text NOT NULL CHECK(directory_head ~ '^[0-9a-f]{64}$'),
 sequence bigint NOT NULL CHECK(sequence>=0), head text NOT NULL CHECK(head ~ '^[0-9a-f]{64}$'),
 state text NOT NULL CHECK(state IN ('COMMITTED','PENDING','FROZEN')),
 transition_sha256 text NOT NULL CHECK(transition_sha256 ~ '^[0-9a-f]{64}$'),
 transition jsonb, max_seen_ms bigint NOT NULL DEFAULT 0 CHECK(max_seen_ms>=0)
);
CREATE TABLE witness_lifecycle_uses (
 authority_id uuid NOT NULL REFERENCES witness_lifecycle(authority_id),
 lease_id uuid NOT NULL, device_id uuid NOT NULL REFERENCES witness_devices(device_id),
 installation_lineage_id uuid NOT NULL, resource_id uuid NOT NULL,
 generation bigint NOT NULL CHECK(generation>0),
 transaction_sha256 text NOT NULL CHECK(transaction_sha256 ~ '^[0-9a-f]{64}$'),
 authorization_id uuid NOT NULL, request_id uuid NOT NULL, attempt_id uuid NOT NULL,
 original_transition jsonb NOT NULL,
 state text NOT NULL CHECK(state IN ('PENDING','CONSUMED','TERMINAL')),
 terminal_transition jsonb,
 PRIMARY KEY(authority_id,lease_id),
 UNIQUE(authority_id,transaction_sha256), UNIQUE(authority_id,authorization_id),
 UNIQUE(authority_id,request_id), UNIQUE(authority_id,attempt_id),
 UNIQUE(authority_id,device_id,installation_lineage_id,resource_id,generation),
 CHECK((state='TERMINAL')=(terminal_transition IS NOT NULL))
);
CREATE UNIQUE INDEX witness_lifecycle_active_resource ON witness_lifecycle_uses(authority_id,device_id,installation_lineage_id,resource_id) WHERE state<>'TERMINAL';
REVOKE ALL ON witness_lifecycle,witness_lifecycle_uses FROM PUBLIC;
-- No automatic enrollment, reinitialization, thaw, delete, or retry.
COMMIT;
