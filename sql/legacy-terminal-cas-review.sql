-- REVIEW ONLY. Apply AFTER exact V3 review SQL, only on a disposable cluster.
-- Existing lifecycle anchor + existing rows; no new ledger, grant or effect ACK.
-- The reconciler must authenticate a NEW mutation-specific operator decision,
-- permanent original native fence, both transfer endpoints, frozen external
-- witness + durable pending/append/readback. STATUS_ONLY proof is insufficient.
-- This SQL is a staging primitive, not an external witness verifier. No runtime
-- login/EXECUTE grant is installed. Fixture grants are disposable only.
BEGIN;
ALTER TABLE helper_selection.leases ADD COLUMN legacy_terminal jsonb;
ALTER TABLE core_dispatch.claims ADD COLUMN legacy_terminal jsonb;
ALTER TABLE transfer_authority.claims ADD COLUMN legacy_terminal jsonb;

-- A separate SECURITY INVOKER guard retains the actual DML caller identity.
-- The pre-existing shared writer trigger is SECURITY DEFINER and cannot use
-- current_user to distinguish the protected function from ordinary raw DML.
CREATE FUNCTION helper_selection.guard_legacy_terminal_origin() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE old_row jsonb; new_row jsonb; expected_state text;
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.legacy_terminal IS NOT NULL THEN RAISE EXCEPTION 'LEGACY_TERMINAL_DIRECT_WRITE_DENIED'; END IF;
  RETURN NEW;
 END IF;
 IF OLD.legacy_terminal IS NOT NULL THEN RAISE EXCEPTION 'LEGACY_TERMINAL_HISTORY_IMMUTABLE'; END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 IF NEW.legacy_terminal IS NULL THEN RETURN NEW; END IF;
 IF current_user<>'nx_lifecycle_sql_owner' OR NOT pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER')
    OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER') THEN RAISE EXCEPTION 'LEGACY_TERMINAL_DIRECT_WRITE_DENIED'; END IF;
 old_row:=to_jsonb(OLD)-ARRAY['state','legacy_terminal','legacy_authority_id','legacy_device_id'];
 new_row:=to_jsonb(NEW)-ARRAY['state','legacy_terminal','legacy_authority_id','legacy_device_id'];
 IF old_row IS DISTINCT FROM new_row THEN RAISE EXCEPTION 'LEGACY_TERMINAL_IDENTITY_REWRITE_DENIED'; END IF;
 IF TG_TABLE_SCHEMA='helper_selection' THEN
  IF OLD.kind NOT IN ('RUNTIME','DEPLOYMENT') OR OLD.state NOT IN ('ACTIVE','COMMITTED') THEN RAISE EXCEPTION 'LEGACY_TERMINAL_STATE_DENIED'; END IF;
  expected_state:='RELEASED';
 ELSIF TG_TABLE_SCHEMA='core_dispatch' THEN
  IF OLD.state NOT IN ('RESERVED','COMMITTED') THEN RAISE EXCEPTION 'LEGACY_TERMINAL_STATE_DENIED'; END IF;
  expected_state:='RELEASED';
 ELSE
  IF OLD.state NOT IN ('ACTIVE','UNKNOWN','SETTLED','SEALED') THEN RAISE EXCEPTION 'LEGACY_TERMINAL_STATE_DENIED'; END IF;
  expected_state:=NEW.legacy_terminal->>'outcome';
 END IF;
 IF NEW.state IS DISTINCT FROM expected_state OR NEW.legacy_terminal->>'outcome' NOT IN ('APPLIED','NO_EFFECT')
    OR NEW.legacy_terminal->>'outcome' IS NULL THEN RAISE EXCEPTION 'LEGACY_TERMINAL_STATE_DENIED'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION helper_selection.guard_legacy_terminal_origin() FROM PUBLIC;
CREATE TRIGGER a_legacy_terminal_origin BEFORE INSERT OR UPDATE OR DELETE ON helper_selection.leases FOR EACH ROW EXECUTE FUNCTION helper_selection.guard_legacy_terminal_origin();
CREATE TRIGGER a_legacy_terminal_origin BEFORE INSERT OR UPDATE OR DELETE ON core_dispatch.claims FOR EACH ROW EXECUTE FUNCTION helper_selection.guard_legacy_terminal_origin();
CREATE TRIGGER a_legacy_terminal_origin BEFORE INSERT OR UPDATE OR DELETE ON transfer_authority.claims FOR EACH ROW EXECUTE FUNCTION helper_selection.guard_legacy_terminal_origin();

CREATE OR REPLACE FUNCTION helper_selection.guard_lifecycle_admission() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE a uuid; anchored uuid;
BEGIN
 a:=NEW.authority_id;
 SELECT lifecycle_store_id INTO anchored FROM core_dispatch.authorities WHERE authority_id=a FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'LIFECYCLE_AUTHORITY_MISSING'; END IF;
 IF NEW.kind='RECOVERY' OR (TG_OP='UPDATE' AND OLD.kind='RECOVERY') THEN
  IF current_user<>'nx_lifecycle_sql_owner' OR anchored IS NULL THEN RAISE EXCEPTION 'LIFECYCLE_DIRECT_WRITE_DENIED'; END IF;
 ELSE
  -- Only the origin guard above may admit an exact terminal-only row change.
  IF TG_OP='UPDATE' AND anchored IS NOT NULL AND OLD.legacy_terminal IS NULL AND NEW.legacy_terminal IS NOT NULL
     AND current_user='nx_lifecycle_sql_owner' THEN RETURN NEW; END IF;
  IF current_user='nx_lifecycle_sql_owner' THEN RAISE EXCEPTION 'LIFECYCLE_LEGACY_ROLE_DENIED'; END IF;
  -- No legacy writer has implemented witness participation yet. Existing
  -- unanchored authorities retain behavior; anchored ones deliberately freeze.
  IF anchored IS NOT NULL THEN RAISE EXCEPTION 'LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION helper_selection.guard_unintegrated_writer() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE old_a uuid; new_a uuid; aid uuid; anchored uuid;
BEGIN
 IF TG_TABLE_SCHEMA='transfer_authority' AND TG_TABLE_NAME='claims' THEN
  IF TG_OP<>'INSERT' THEN SELECT authority_id INTO STRICT old_a FROM transfer_authority.jobs WHERE id=OLD.job_id; END IF;
  IF TG_OP<>'DELETE' THEN SELECT authority_id INTO STRICT new_a FROM transfer_authority.jobs WHERE id=NEW.job_id; END IF;
 ELSE
  IF TG_OP<>'INSERT' THEN old_a:=OLD.authority_id; END IF;
  IF TG_OP<>'DELETE' THEN new_a:=NEW.authority_id; END IF;
 END IF;
 IF TG_OP='UPDATE' AND old_a IS DISTINCT FROM new_a THEN RAISE EXCEPTION 'LIFECYCLE_WRITER_IDENTITY_REWRITE_DENIED'; END IF;
 aid:=COALESCE(old_a,new_a);
 SELECT lifecycle_store_id INTO anchored FROM core_dispatch.authorities WHERE authority_id=aid FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED'; END IF;
 IF anchored IS NOT NULL THEN
  -- Origin trigger is INVOKER on these two exact tables; it rejects all
  -- direct metadata writes before this SECURITY DEFINER trigger can allow.
  IF TG_OP='UPDATE' AND TG_TABLE_NAME='claims' AND TG_TABLE_SCHEMA IN ('core_dispatch','transfer_authority') THEN
   IF OLD.legacy_terminal IS NULL AND NEW.legacy_terminal IS NOT NULL THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;

-- Restricted original/status read under the same anchor lock. No direct
-- table SELECT grant to the reconcile service, no caller-supplied SQL.
CREATE FUNCTION helper_selection.read_legacy_terminal_record(aid uuid, k text, rid uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a core_dispatch.authorities%ROWTYPE; actual text; actual_job text; st text; devices jsonb; terminal jsonb;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER') OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER') THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ROLE_DENIED'; END IF;
 SELECT * INTO a FROM core_dispatch.authorities WHERE authority_id=aid FOR UPDATE;
 IF NOT FOUND OR a.lifecycle_store_id IS NULL THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ANCHOR_CAS_FAILED'; END IF;
 IF k='HELPER_LEASE' THEN
  SELECT row_to_json(l)::text,l.state,jsonb_build_array(l.device_id),l.legacy_terminal INTO actual,st,devices,terminal FROM helper_selection.leases l WHERE l.authority_id=aid AND l.id=rid AND l.kind IN ('RUNTIME','DEPLOYMENT') FOR UPDATE;
 ELSIF k='CORE_CLAIM' THEN
  SELECT row_to_json(c)::text,c.state,jsonb_build_array(c.device_id),c.legacy_terminal INTO actual,st,devices,terminal FROM core_dispatch.claims c WHERE c.authority_id=aid AND c.request_id=rid FOR UPDATE;
 ELSIF k='TRANSFER_CLAIM' THEN
  SELECT row_to_json(c)::text,row_to_json(j)::text,c.state,jsonb_build_array(j.source_device_id,j.target_device_id),c.legacy_terminal INTO actual,actual_job,st,devices,terminal FROM transfer_authority.claims c JOIN transfer_authority.jobs j ON j.id=c.job_id WHERE j.authority_id=aid AND c.request_id=rid FOR UPDATE OF c;
 ELSE RAISE EXCEPTION 'LEGACY_TERMINAL_SHAPE_DENIED'; END IF;
 IF NOT FOUND OR actual IS NULL OR octet_length(actual)>32768 OR octet_length(actual_job)>32768 THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ROW_CAS_FAILED'; END IF;
 RETURN jsonb_build_object('authorityId',aid,'storeId',a.lifecycle_store_id,'head',jsonb_build_object('sequence',a.lifecycle_sequence::text,'hash',a.lifecycle_head),'kind',k,'rowId',rid,'original',actual,'originalJob',actual_job,'state',st,'devices',devices,'terminal',terminal);
END $$;
ALTER FUNCTION helper_selection.read_legacy_terminal_record(uuid,text,uuid) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.read_legacy_terminal_record(uuid,text,uuid) FROM PUBLIC,nx_lifecycle_consume,nx_lifecycle_reconcile;

-- Hash codec: fixed ordered ASCII fields; every field is validated, so delimiter
-- ambiguity is impossible. The same V3 anchor advances by exactly one.
-- Original text is PostgreSQL row_to_json::text, not rounded JSON numbers.
CREATE FUNCTION helper_selection.stage_legacy_terminal(t jsonb, original text, original_job text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a core_dispatch.authorities%ROWTYPE; aid uuid; sid uuid; rid uuid; k text;
        actual text; actual_job text; old_state text; prior bigint; next_hash text; changed integer;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER') OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER') THEN
  RAISE EXCEPTION 'LEGACY_TERMINAL_ROLE_DENIED'; END IF;
 IF t IS NULL OR jsonb_typeof(t)<>'object' OR NOT (t ?& ARRAY['authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','previousSequence','previousHash','nextHash','outcome','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'])
 OR (SELECT count(*) FROM jsonb_object_keys(t))<>16
 OR EXISTS(SELECT 1 FROM jsonb_each(t) x WHERE jsonb_typeof(x.value)<>'string')
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['authorityId','storeId','rowId','ownerAccountId']) AS f(k) WHERE t->>f.k !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['originalSha256','jobSha256','previousHash','nextHash','evidenceSha256','directoryHead','frozenWitnessSha256']) AS f(k) WHERE t->>f.k !~ '^[0-9a-f]{64}$')
 OR t->>'previousSequence' !~ '^(0|[1-9][0-9]{0,18})$' OR t->>'ownerEpoch' !~ '^[1-9][0-9]{0,18}$'
 OR t->>'kind' NOT IN ('HELPER_LEASE','CORE_CLAIM','TRANSFER_CLAIM') OR t->>'outcome' NOT IN ('APPLIED','NO_EFFECT')
 OR t->>'originalState' NOT IN ('ACTIVE','COMMITTED','RESERVED','UNKNOWN','SETTLED','SEALED')
 OR original IS NULL OR octet_length(original)>32768
 OR (original_job IS NOT NULL AND octet_length(original_job)>32768)
 THEN RAISE EXCEPTION 'LEGACY_TERMINAL_SHAPE_DENIED'; END IF;
 aid:=(t->>'authorityId')::uuid; sid:=(t->>'storeId')::uuid; rid:=(t->>'rowId')::uuid; k:=t->>'kind'; prior:=(t->>'previousSequence')::bigint;
 IF prior=9223372036854775807 OR (t->>'ownerEpoch')::bigint<1 THEN RAISE EXCEPTION 'LEGACY_TERMINAL_SEQUENCE_DENIED'; END IF;
 IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM t->>'originalSha256'
 OR (k='TRANSFER_CLAIM' AND (original_job IS NULL OR encode(sha256(convert_to(original_job,'UTF8')),'hex') IS DISTINCT FROM t->>'jobSha256'))
 OR (k<>'TRANSFER_CLAIM' AND (original_job IS NOT NULL OR t->>'jobSha256'<>repeat('0',64))) THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ORIGINAL_DIGEST_DENIED'; END IF;
 next_hash:=encode(sha256(convert_to(concat_ws('|','nexowire.lifecycle.legacy-terminal.v1',t->>'authorityId',t->>'storeId',k,t->>'rowId',t->>'originalSha256',t->>'jobSha256',t->>'originalState',t->>'previousSequence',t->>'previousHash',(prior+1)::text,t->>'outcome',t->>'evidenceSha256',t->>'ownerAccountId',t->>'ownerEpoch',t->>'directoryHead',t->>'frozenWitnessSha256'),'UTF8')),'hex');
 IF next_hash IS DISTINCT FROM t->>'nextHash' OR next_hash=t->>'previousHash' THEN RAISE EXCEPTION 'LEGACY_TERMINAL_HEAD_DIGEST_DENIED'; END IF;
 SELECT * INTO a FROM core_dispatch.authorities WHERE authority_id=aid FOR UPDATE;
 IF NOT FOUND OR a.lifecycle_store_id IS DISTINCT FROM sid OR a.lifecycle_sequence IS DISTINCT FROM prior OR a.lifecycle_head IS DISTINCT FROM t->>'previousHash' THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ANCHOR_CAS_FAILED'; END IF;
 -- No owner/epoch filter on the historical row: current operator authorization
 -- is external and the immutable original may belong to a previous owner.
 IF k='HELPER_LEASE' THEN
  SELECT row_to_json(l)::text,l.state INTO actual,old_state FROM helper_selection.leases l WHERE l.authority_id=aid AND l.id=rid AND l.kind IN ('RUNTIME','DEPLOYMENT') AND l.legacy_terminal IS NULL AND l.state IN ('ACTIVE','COMMITTED') FOR UPDATE;
 ELSIF k='CORE_CLAIM' THEN
  SELECT row_to_json(c)::text,c.state INTO actual,old_state FROM core_dispatch.claims c WHERE c.authority_id=aid AND c.request_id=rid AND c.legacy_terminal IS NULL AND c.state IN ('RESERVED','COMMITTED') FOR UPDATE;
 ELSE
  SELECT row_to_json(c)::text,row_to_json(j)::text,c.state INTO actual,actual_job,old_state FROM transfer_authority.claims c JOIN transfer_authority.jobs j ON j.id=c.job_id WHERE j.authority_id=aid AND c.request_id=rid AND c.legacy_terminal IS NULL AND c.state IN ('ACTIVE','UNKNOWN','SETTLED','SEALED') FOR UPDATE OF c;
 END IF;
 IF NOT FOUND OR actual IS DISTINCT FROM original OR actual_job IS DISTINCT FROM original_job OR old_state IS DISTINCT FROM t->>'originalState' THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ROW_CAS_FAILED'; END IF;
 IF k='HELPER_LEASE' THEN
  UPDATE helper_selection.leases SET state='RELEASED',legacy_terminal=t WHERE authority_id=aid AND id=rid AND legacy_terminal IS NULL;
 ELSIF k='CORE_CLAIM' THEN
  UPDATE core_dispatch.claims SET state='RELEASED',legacy_terminal=t WHERE authority_id=aid AND request_id=rid AND legacy_terminal IS NULL;
 ELSE
  UPDATE transfer_authority.claims SET state=t->>'outcome',legacy_terminal=t WHERE request_id=rid AND legacy_terminal IS NULL;
  -- Intentionally retain job, pending_id, offset, receipt, epoch and lease.
  -- APPLIED/NO_EFFECT alone cannot reconstruct publication/progress. Any
  -- residual pending pointer still blocks both endpoint drain and recovery.
 END IF;
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>1 THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ROW_CAS_FAILED'; END IF;
 UPDATE core_dispatch.authorities SET lifecycle_sequence=prior+1,lifecycle_head=next_hash WHERE authority_id=aid AND lifecycle_store_id=sid AND lifecycle_sequence=prior AND lifecycle_head=t->>'previousHash';
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>1 THEN RAISE EXCEPTION 'LEGACY_TERMINAL_ANCHOR_CAS_FAILED'; END IF;
 RETURN next_hash;
END $$;
ALTER FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text) FROM PUBLIC,nx_lifecycle_consume,nx_lifecycle_reconcile;
GRANT UPDATE(legacy_terminal) ON helper_selection.leases TO nx_lifecycle_sql_owner;
GRANT UPDATE(state,legacy_terminal) ON core_dispatch.claims,transfer_authority.claims TO nx_lifecycle_sql_owner;
-- Abort if unexpected default ACL or membership grants reach this new stage.
DO $$
DECLARE r record;
BEGIN
 IF EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles p ON p.oid=m.roleid WHERE p.rolname='nx_lifecycle_sql_owner') THEN RAISE EXCEPTION 'LEGACY_TERMINAL_OWNER_MEMBERSHIP_DENIED'; END IF;
 FOR r IN SELECT oid FROM pg_roles WHERE NOT rolsuper AND rolname<>'nx_lifecycle_sql_owner' LOOP
  IF has_function_privilege(r.oid,'helper_selection.stage_legacy_terminal(jsonb,text,text)','EXECUTE') OR has_function_privilege(r.oid,'helper_selection.read_legacy_terminal_record(uuid,text,uuid)','EXECUTE') THEN RAISE EXCEPTION 'LEGACY_TERMINAL_UNEXPECTED_EXECUTE'; END IF;
 END LOOP;
END $$;
-- No execution grant here. Only after independent provider/role/custody review
-- may operator provision a dedicated reconcile login. No generic UPDATE grant.
COMMIT;
