-- Extend the SAME explicitly provisioned external witness. Existing NWJOB6
-- signed codec and task generation; no new key, route, auto enrollment or thaw.
BEGIN;
CREATE TABLE witness_scheduled_v6_uses (
 authority_id uuid NOT NULL REFERENCES witness_lifecycle(authority_id),
 attempt_id uuid NOT NULL,device_id uuid NOT NULL REFERENCES witness_devices(device_id),
 installation_id uuid NOT NULL,task_key text NOT NULL CHECK(task_key IN ('nexowire prelogin agent','nexowire native agent')),
 fence_generation bigint NOT NULL CHECK(fence_generation>0),boot_epoch uuid NOT NULL,
 binding_sha256 text NOT NULL CHECK(binding_sha256 ~ '^[0-9a-f]{64}$'),
 forward_sha256 text NOT NULL CHECK(forward_sha256 ~ '^[0-9a-f]{64}$'),
 forward_consumed_at_ms bigint NOT NULL CHECK(forward_consumed_at_ms>0),
 forward_expires_at_ms bigint NOT NULL CHECK(forward_expires_at_ms>forward_consumed_at_ms AND forward_expires_at_ms-forward_consumed_at_ms<=300000),
 reservation_sha256 text NOT NULL CHECK(reservation_sha256 ~ '^[0-9a-f]{64}$'),
 forward_evidence_sha256 text NOT NULL CHECK(forward_evidence_sha256 ~ '^[0-9a-f]{64}$'),
 forward_sequence bigint NOT NULL CHECK(forward_sequence>0),delegation_generation bigint NOT NULL CHECK(delegation_generation>0),
 state text NOT NULL CHECK(state IN ('FORWARD_CONSUMED','RELEASE_CONSUMED','TERMINAL')),
 release_sha256 text CHECK(release_sha256 ~ '^[0-9a-f]{64}$'),assignment_sha256 text CHECK(assignment_sha256 ~ '^[0-9a-f]{64}$'),
 release_consumed_at_ms bigint,release_evidence_sha256 text CHECK(release_evidence_sha256 ~ '^[0-9a-f]{64}$'),release_sequence bigint,
 terminal_outcome text CHECK(terminal_outcome IN ('APPLIED','NO_EFFECT')),
 terminal_evidence_sha256 text CHECK(terminal_evidence_sha256 ~ '^[0-9a-f]{64}$'),terminal_sequence bigint,
 PRIMARY KEY(authority_id,attempt_id),
 UNIQUE(authority_id,device_id,installation_id,task_key,fence_generation),
 UNIQUE(authority_id,forward_sha256),UNIQUE(authority_id,release_sha256),UNIQUE(authority_id,reservation_sha256),
 CHECK((release_sha256 IS NULL AND assignment_sha256 IS NULL AND release_consumed_at_ms IS NULL AND release_evidence_sha256 IS NULL AND release_sequence IS NULL)
 OR (release_sha256 IS NOT NULL AND assignment_sha256 IS NOT NULL AND release_consumed_at_ms IS NOT NULL AND release_sequence IS NOT NULL AND release_consumed_at_ms>=forward_consumed_at_ms AND release_consumed_at_ms<forward_expires_at_ms AND release_evidence_sha256 IS NOT NULL AND release_sequence>forward_sequence)),
 CHECK((state='FORWARD_CONSUMED' AND release_sha256 IS NULL) OR (state='RELEASE_CONSUMED' AND release_sha256 IS NOT NULL) OR state='TERMINAL'),
 CHECK((state='TERMINAL' AND terminal_outcome IS NOT NULL AND terminal_evidence_sha256 IS NOT NULL AND terminal_sequence IS NOT NULL AND terminal_sequence>COALESCE(release_sequence,forward_sequence) AND (terminal_outcome<>'APPLIED' OR release_sha256 IS NOT NULL))
 OR (state<>'TERMINAL' AND terminal_outcome IS NULL AND terminal_evidence_sha256 IS NULL AND terminal_sequence IS NULL))
);
CREATE UNIQUE INDEX witness_scheduled_active_authority ON witness_scheduled_v6_uses(authority_id) WHERE state<>'TERMINAL';
REVOKE ALL ON witness_scheduled_v6_uses FROM PUBLIC;
COMMIT;
