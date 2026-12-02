-- REVIEW ONLY: same V3 anchor and existing job/claim. No runtime grant.
-- Install AFTER legacy-terminal-cas-review.sql on an isolated review cluster.
-- Authentication and durable provider prepare/append are service prerequisites.
BEGIN;
CREATE OR REPLACE FUNCTION transfer_authority.guard_job_history() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'TRANSFER_JOB_HISTORY_DELETE_DENIED'; END IF;
 -- Exception is only for the dedicated anchored pending-job stage. The
 -- separately installed INVOKER writer guard checks the full mutation.
 IF current_user='nx_lifecycle_sql_owner' AND OLD.state='CANCELLED'
    AND NEW.state='CANCELLED' AND OLD.pending_id IS NOT NULL AND NEW.pending_id IS NULL
    AND pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER')
    AND NOT pg_has_role(session_user,'nx_lifecycle_consume','MEMBER') THEN RETURN NEW; END IF;
 IF (NEW.id,NEW.authority_id,NEW.owner_id,NEW.project_id,NEW.source_device_id,NEW.target_device_id,NEW.target_path_key,NEW.binding)
    IS DISTINCT FROM
    (OLD.id,OLD.authority_id,OLD.owner_id,OLD.project_id,OLD.source_device_id,OLD.target_device_id,OLD.target_path_key,OLD.binding)
 OR NEW.epoch<OLD.epoch OR NEW.confirmed_offset<OLD.confirmed_offset
 OR (NEW.epoch=OLD.epoch AND NEW.lease_hash<>OLD.lease_hash)
 OR (OLD.stage_created AND NOT NEW.stage_created)
 OR (OLD.state<>'ACTIVE' AND NEW IS DISTINCT FROM OLD)
 OR (OLD.final_receipt IS NOT NULL AND NEW.final_receipt IS DISTINCT FROM OLD.final_receipt)
 OR (OLD.final_commit IS NOT NULL AND NEW.final_commit IS DISTINCT FROM OLD.final_commit)
 THEN RAISE EXCEPTION 'TRANSFER_JOB_HISTORY_REWRITE_DENIED'; END IF;
 RETURN NEW;
END;
$$;

-- Ordinary INSERT/DELETE and ordinary UPDATE retain the original definer
-- fence. Only the non-login SQL owner, reached via the exact stage function,
-- can take the narrow UPDATE branch. No caller-supplied bypass flag.
DROP TRIGGER lifecycle_unintegrated_writer ON transfer_authority.jobs;
CREATE TRIGGER lifecycle_unintegrated_writer BEFORE INSERT OR DELETE ON transfer_authority.jobs
 FOR EACH ROW EXECUTE FUNCTION helper_selection.guard_unintegrated_writer();
CREATE TRIGGER lifecycle_unintegrated_writer_update BEFORE UPDATE ON transfer_authority.jobs
 FOR EACH ROW WHEN (current_user <> 'nx_lifecycle_sql_owner')
 EXECUTE FUNCTION helper_selection.guard_unintegrated_writer();

CREATE FUNCTION transfer_authority.guard_pending_job_update() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE a uuid; c transfer_authority.claims%ROWTYPE;
BEGIN
 IF current_user<>'nx_lifecycle_sql_owner'
 OR NOT pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER') THEN RAISE EXCEPTION 'PENDING_JOB_ROLE_DENIED'; END IF;
 SELECT lifecycle_store_id INTO a FROM core_dispatch.authorities WHERE authority_id=OLD.authority_id FOR UPDATE;
 IF NOT FOUND OR a IS NULL OR OLD.pending_id IS NULL OR NEW.pending_id IS NOT NULL
 OR OLD.state NOT IN ('ACTIVE','CANCELLED')
 OR (to_jsonb(NEW)-ARRAY['pending_id','confirmed_offset','stage_created','state','final_receipt','final_commit'])
    IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['pending_id','confirmed_offset','stage_created','state','final_receipt','final_commit'])
 OR NEW.confirmed_offset<OLD.confirmed_offset OR (OLD.stage_created AND NOT NEW.stage_created)
 OR (OLD.state='CANCELLED' AND NEW.state<>'CANCELLED')
 OR OLD.final_receipt IS NOT NULL OR OLD.final_commit IS NOT NULL
 THEN RAISE EXCEPTION 'PENDING_JOB_UPDATE_DENIED'; END IF;
 SELECT * INTO c FROM transfer_authority.claims WHERE request_id=OLD.pending_id AND job_id=OLD.id FOR UPDATE;
 IF NOT FOUND OR c.legacy_terminal IS NULL OR c.state NOT IN ('APPLIED','NO_EFFECT')
 OR c.state IS DISTINCT FROM c.legacy_terminal->>'outcome'
 THEN RAISE EXCEPTION 'PENDING_JOB_CLAIM_DENIED'; END IF;
 IF c.state='NO_EFFECT' THEN
  IF (NEW.confirmed_offset,NEW.stage_created,NEW.state,NEW.final_receipt,NEW.final_commit)
     IS DISTINCT FROM (OLD.confirmed_offset,OLD.stage_created,OLD.state,OLD.final_receipt,OLD.final_commit)
  THEN RAISE EXCEPTION 'PENDING_JOB_NO_EFFECT_DIVERGED'; END IF;
 ELSIF c.intent->>'kind'='write' THEN
  IF NEW.confirmed_offset IS DISTINCT FROM (c.intent->>'offset')::bigint+(c.intent->>'length')::bigint
  OR NEW.stage_created IS DISTINCT FROM true OR NEW.state IS DISTINCT FROM OLD.state
  OR NEW.final_receipt IS NOT NULL OR NEW.final_commit IS NOT NULL THEN RAISE EXCEPTION 'PENDING_JOB_WRITE_DIVERGED'; END IF;
 ELSIF c.intent->>'kind'='publish' THEN
  IF OLD.state<>'ACTIVE' OR NEW.state<>'COMPLETE' OR NEW.confirmed_offset IS DISTINCT FROM OLD.confirmed_offset
  OR NEW.stage_created IS DISTINCT FROM OLD.stage_created OR NEW.final_receipt IS NULL OR NEW.final_commit IS NULL
  THEN RAISE EXCEPTION 'PENDING_JOB_PUBLICATION_DIVERGED'; END IF;
 ELSE RAISE EXCEPTION 'PENDING_JOB_INTENT_DENIED'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION transfer_authority.guard_pending_job_update() FROM PUBLIC;
CREATE TRIGGER lifecycle_pending_job_update BEFORE UPDATE ON transfer_authority.jobs
 FOR EACH ROW WHEN (current_user = 'nx_lifecycle_sql_owner')
 EXECUTE FUNCTION transfer_authority.guard_pending_job_update();

-- Read the exact pair even after pending is cleared, for frozen readback.
CREATE FUNCTION helper_selection.read_pending_transfer_job(aid uuid,jid uuid,rid uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a core_dispatch.authorities%ROWTYPE; j transfer_authority.jobs%ROWTYPE; c transfer_authority.claims%ROWTYPE;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER') OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER')
 THEN RAISE EXCEPTION 'PENDING_JOB_ROLE_DENIED'; END IF;
 SELECT * INTO a FROM core_dispatch.authorities WHERE authority_id=aid FOR UPDATE;
 IF NOT FOUND OR a.lifecycle_store_id IS NULL THEN RAISE EXCEPTION 'PENDING_JOB_ANCHOR_DENIED'; END IF;
 SELECT * INTO j FROM transfer_authority.jobs WHERE authority_id=aid AND id=jid FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'PENDING_JOB_ROW_DENIED'; END IF;
 SELECT * INTO c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid FOR UPDATE;
 IF NOT FOUND OR octet_length(row_to_json(j)::text)>32768 OR octet_length(row_to_json(c)::text)>32768
 THEN RAISE EXCEPTION 'PENDING_JOB_ROW_DENIED'; END IF;
 RETURN jsonb_build_object('authorityId',aid,'storeId',a.lifecycle_store_id,
  'head',jsonb_build_object('sequence',a.lifecycle_sequence::text,'hash',a.lifecycle_head),
  'job',row_to_json(j)::text,'claim',row_to_json(c)::text,'devices',jsonb_build_array(j.source_device_id,j.target_device_id));
END $$;
ALTER FUNCTION helper_selection.read_pending_transfer_job(uuid,uuid,uuid) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.read_pending_transfer_job(uuid,uuid,uuid) FROM PUBLIC,nx_lifecycle_consume,nx_lifecycle_reconcile;

CREATE FUNCTION helper_selection.stage_pending_transfer_job(t jsonb,original_job text,original_claim text,plan_text text)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a core_dispatch.authorities%ROWTYPE; j transfer_authority.jobs%ROWTYPE; c transfer_authority.claims%ROWTYPE;
 aid uuid; jid uuid; rid uuid; sid uuid; prior bigint; next_hash text; p jsonb; b jsonb; plan jsonb; r jsonb; cm jsonb;
 off bigint; len bigint; sz bigint; changed integer; term jsonb; outcome text;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER') OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER')
 THEN RAISE EXCEPTION 'PENDING_JOB_ROLE_DENIED'; END IF;
 IF t IS NULL OR jsonb_typeof(t)<>'object' OR NOT(t ?& ARRAY['authorityId','storeId','jobId','requestId','jobSha256','claimSha256','terminalHead','planSha256','previousSequence','previousHash','nextHash','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'])
 OR (SELECT count(*) FROM jsonb_object_keys(t))<>16 OR EXISTS(SELECT 1 FROM jsonb_each(t) x WHERE jsonb_typeof(x.value)<>'string')
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['authorityId','storeId','jobId','requestId','ownerAccountId']) f(k) WHERE t->>f.k !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['jobSha256','claimSha256','terminalHead','planSha256','previousHash','nextHash','evidenceSha256','directoryHead','frozenWitnessSha256']) f(k) WHERE t->>f.k !~ '^[0-9a-f]{64}$')
 OR t->>'previousSequence' !~ '^(0|[1-9][0-9]{0,18})$' OR t->>'ownerEpoch' !~ '^[1-9][0-9]{0,18}$'
 OR original_job IS NULL OR original_claim IS NULL OR plan_text IS NULL
 OR greatest(octet_length(original_job),octet_length(original_claim),octet_length(plan_text))>32768
 THEN RAISE EXCEPTION 'PENDING_JOB_SHAPE_DENIED'; END IF;
 aid:=(t->>'authorityId')::uuid; sid:=(t->>'storeId')::uuid; jid:=(t->>'jobId')::uuid; rid:=(t->>'requestId')::uuid; prior:=(t->>'previousSequence')::bigint;
 IF prior=9223372036854775807 OR (t->>'ownerEpoch')::bigint<1 THEN RAISE EXCEPTION 'PENDING_JOB_SEQUENCE_DENIED'; END IF;
 IF encode(sha256(convert_to(original_job,'UTF8')),'hex') IS DISTINCT FROM t->>'jobSha256'
 OR encode(sha256(convert_to(original_claim,'UTF8')),'hex') IS DISTINCT FROM t->>'claimSha256'
 OR encode(sha256(convert_to(plan_text,'UTF8')),'hex') IS DISTINCT FROM t->>'planSha256'
 THEN RAISE EXCEPTION 'PENDING_JOB_DIGEST_DENIED'; END IF;
 next_hash:=encode(sha256(convert_to(concat_ws('|','nexowire.lifecycle.transfer-pending-job.v1',
 t->>'authorityId',t->>'storeId',t->>'jobId',t->>'requestId',t->>'jobSha256',t->>'claimSha256',t->>'terminalHead',t->>'planSha256',
 t->>'previousSequence',t->>'previousHash',(prior+1)::text,t->>'evidenceSha256',t->>'ownerAccountId',t->>'ownerEpoch',t->>'directoryHead',t->>'frozenWitnessSha256'),'UTF8')),'hex');
 IF next_hash IS DISTINCT FROM t->>'nextHash' OR next_hash=t->>'previousHash' THEN RAISE EXCEPTION 'PENDING_JOB_HEAD_DENIED'; END IF;
 SELECT * INTO a FROM core_dispatch.authorities WHERE authority_id=aid FOR UPDATE;
 IF NOT FOUND OR a.lifecycle_store_id IS DISTINCT FROM sid OR a.lifecycle_sequence IS DISTINCT FROM prior OR a.lifecycle_head IS DISTINCT FROM t->>'previousHash'
 THEN RAISE EXCEPTION 'PENDING_JOB_ANCHOR_DENIED'; END IF;
 SELECT * INTO j FROM transfer_authority.jobs WHERE id=jid AND authority_id=aid FOR UPDATE;
 IF NOT FOUND OR row_to_json(j)::text IS DISTINCT FROM original_job OR j.pending_id IS DISTINCT FROM rid
 OR j.state NOT IN ('ACTIVE','CANCELLED') OR j.final_receipt IS NOT NULL OR j.final_commit IS NOT NULL
 THEN RAISE EXCEPTION 'PENDING_JOB_ROW_DENIED'; END IF;
 SELECT * INTO c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid FOR UPDATE;
 IF NOT FOUND OR row_to_json(c)::text IS DISTINCT FROM original_claim OR c.legacy_terminal IS NULL OR c.state NOT IN ('APPLIED','NO_EFFECT')
 OR c.epoch>j.epoch OR (c.epoch=j.epoch AND c.lease_hash<>j.lease_hash)
 THEN RAISE EXCEPTION 'PENDING_JOB_CLAIM_DENIED'; END IF;
 term:=c.legacy_terminal; outcome:=c.state; p:=c.intent; b:=j.binding;
 IF term->>'kind' IS DISTINCT FROM 'TRANSFER_CLAIM' OR term->>'rowId' IS DISTINCT FROM rid::text
 OR term->>'authorityId' IS DISTINCT FROM aid::text OR term->>'storeId' IS DISTINCT FROM sid::text
 OR term->>'outcome' IS DISTINCT FROM outcome OR term->>'jobSha256' IS DISTINCT FROM t->>'jobSha256'
 OR term->>'nextHash' IS DISTINCT FROM t->>'terminalHead'
 OR COALESCE(term->>'previousSequence','') !~ '^(0|[1-9][0-9]{0,18})$'
 OR (term->>'previousSequence')::numeric+1>prior
 THEN RAISE EXCEPTION 'PENDING_JOB_TERMINAL_HISTORY_DENIED'; END IF;
 IF NOT(p ?& ARRAY['kind','requestId','epoch','offset','length','sha256','dispatched']) OR (SELECT count(*) FROM jsonb_object_keys(p))<>7
 OR p->>'requestId' IS DISTINCT FROM rid::text OR p->'dispatched' IS DISTINCT FROM 'true'::jsonb
 OR p->>'kind' NOT IN ('write','publish') OR COALESCE(p->>'sha256','') !~ '^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['epoch','offset','length']) f(k) WHERE jsonb_typeof(p->f.k) IS DISTINCT FROM 'number' OR COALESCE(p->>f.k,'') !~ '^(0|[1-9][0-9]{0,15})$')
 OR (p->>'epoch')::bigint IS DISTINCT FROM c.epoch OR c.epoch>9007199254740991 OR j.epoch>9007199254740991
 OR NOT(b ?& ARRAY['id','ownerId','projectId','sourceDeviceId','targetDeviceId','sourcePath','targetPath','stagePath','size','sha256'])
 OR (SELECT count(*) FROM jsonb_object_keys(b))<>10
 OR b->>'id' IS DISTINCT FROM jid::text OR b->>'ownerId' IS DISTINCT FROM j.owner_id::text OR b->>'projectId' IS DISTINCT FROM j.project_id
 OR b->>'sourceDeviceId' IS DISTINCT FROM j.source_device_id::text OR b->>'targetDeviceId' IS DISTINCT FROM j.target_device_id::text
 OR b->>'stagePath' IS DISTINCT FROM (b->>'targetPath')||'.nexowire-upload-'||jid::text||'.part'
 OR lower(b->>'targetPath') IS DISTINCT FROM j.target_path_key
 OR COALESCE(b->>'sha256','') !~ '^[a-f0-9]{64}$' OR jsonb_typeof(b->'size') IS DISTINCT FROM 'number' OR COALESCE(b->>'size','') !~ '^(0|[1-9][0-9]{0,15})$'
 THEN RAISE EXCEPTION 'PENDING_JOB_INTENT_DENIED'; END IF;
 off:=(p->>'offset')::bigint; len:=(p->>'length')::bigint; sz:=(b->>'size')::bigint;
 IF off<>j.confirmed_offset OR sz>9007199254740991 OR len>65536 OR off>sz OR len>sz-off
 OR (off>0 AND NOT j.stage_created)
 OR (p->>'kind'='publish' AND (off<>sz OR len<>0 OR p->>'sha256' IS DISTINCT FROM b->>'sha256' OR NOT j.stage_created OR c.epoch<>j.epoch))
 OR (p->>'kind'='write' AND len=0 AND (sz<>0 OR off<>0 OR p->>'sha256' IS DISTINCT FROM b->>'sha256' OR j.stage_created))
 THEN RAISE EXCEPTION 'PENDING_JOB_INTENT_DENIED'; END IF;
 plan:=plan_text::jsonb;
 IF jsonb_typeof(plan)<>'object' OR NOT(plan ?& ARRAY['outcome','offset','stageCreated','state','finalReceipt','finalCommit']) OR (SELECT count(*) FROM jsonb_object_keys(plan))<>6
 OR plan->>'outcome' IS DISTINCT FROM outcome OR jsonb_typeof(plan->'offset') IS DISTINCT FROM 'number'
 OR COALESCE(plan->>'offset','') !~ '^(0|[1-9][0-9]{0,15})$' OR jsonb_typeof(plan->'stageCreated') IS DISTINCT FROM 'boolean'
 THEN RAISE EXCEPTION 'PENDING_JOB_PLAN_DENIED'; END IF;
 r:=plan->'finalReceipt'; cm:=plan->'finalCommit';
 IF outcome='NO_EFFECT' THEN
  IF (plan->>'offset')::bigint<>j.confirmed_offset OR (plan->>'stageCreated')::boolean<>j.stage_created
  OR plan->>'state' IS DISTINCT FROM j.state OR r IS DISTINCT FROM 'null'::jsonb OR cm IS DISTINCT FROM 'null'::jsonb
  THEN RAISE EXCEPTION 'PENDING_JOB_NO_EFFECT_DIVERGED'; END IF;
 ELSIF p->>'kind'='write' THEN
  IF (plan->>'offset')::bigint<>off+len OR plan->'stageCreated' IS DISTINCT FROM 'true'::jsonb
  OR plan->>'state' IS DISTINCT FROM j.state OR r IS DISTINCT FROM 'null'::jsonb OR cm IS DISTINCT FROM 'null'::jsonb
  THEN RAISE EXCEPTION 'PENDING_JOB_WRITE_DIVERGED'; END IF;
 ELSE
  IF j.state<>'ACTIVE' OR plan->>'state' IS DISTINCT FROM 'COMPLETE' OR (plan->>'offset')::bigint<>off OR plan->'stageCreated' IS DISTINCT FROM 'true'::jsonb
  OR jsonb_typeof(r) IS DISTINCT FROM 'object' OR jsonb_typeof(cm) IS DISTINCT FROM 'object'
  OR NOT(r ?& ARRAY['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof']) OR (SELECT count(*) FROM jsonb_object_keys(r))<>8
  OR NOT(cm ?& ARRAY['jobId','requestId','epoch','sha256','commitId']) OR (SELECT count(*) FROM jsonb_object_keys(cm))<>5
  OR r->>'jobId' IS DISTINCT FROM jid::text OR r->>'requestId' IS DISTINCT FROM rid::text OR r->'epoch' IS DISTINCT FROM p->'epoch'
  OR r->>'targetDeviceId' IS DISTINCT FROM j.target_device_id::text OR r->>'targetPath' IS DISTINCT FROM b->>'targetPath'
  OR r->'size' IS DISTINCT FROM b->'size' OR r->>'sha256' IS DISTINCT FROM b->>'sha256' OR COALESCE(r->>'proof','') !~ '^[A-Za-z0-9_-]{86}$'
  OR cm->>'jobId' IS DISTINCT FROM jid::text OR cm->>'requestId' IS DISTINCT FROM rid::text OR cm->'epoch' IS DISTINCT FROM p->'epoch'
  OR cm->>'sha256' IS DISTINCT FROM b->>'sha256' OR COALESCE(cm->>'commitId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  THEN RAISE EXCEPTION 'PENDING_JOB_PUBLICATION_DIVERGED'; END IF;
 END IF;
 -- The independent provider verifies signed original durable evidence,
 -- including native final signature/commit where applicable, BEFORE staging.
 -- SQL cannot substitute for those checks. No claim, epoch or lease update.
 UPDATE transfer_authority.jobs SET pending_id=NULL,confirmed_offset=(plan->>'offset')::bigint,
 stage_created=(plan->>'stageCreated')::boolean,state=plan->>'state',final_receipt=NULLIF(r,'null'::jsonb),final_commit=NULLIF(cm,'null'::jsonb)
 WHERE id=jid AND authority_id=aid AND pending_id=rid AND epoch=j.epoch AND lease_hash=j.lease_hash;
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>1 THEN RAISE EXCEPTION 'PENDING_JOB_ROW_DENIED'; END IF;
 UPDATE core_dispatch.authorities SET lifecycle_sequence=prior+1,lifecycle_head=next_hash
 WHERE authority_id=aid AND lifecycle_store_id=sid AND lifecycle_sequence=prior AND lifecycle_head=t->>'previousHash';
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>1 THEN RAISE EXCEPTION 'PENDING_JOB_ANCHOR_DENIED'; END IF;
 RETURN next_hash;
END $$;
ALTER FUNCTION helper_selection.stage_pending_transfer_job(jsonb,text,text,text) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.stage_pending_transfer_job(jsonb,text,text,text) FROM PUBLIC,nx_lifecycle_consume,nx_lifecycle_reconcile;
GRANT UPDATE(pending_id,confirmed_offset,stage_created,state,final_receipt,final_commit) ON transfer_authority.jobs TO nx_lifecycle_sql_owner;
DO $$
DECLARE r record;
BEGIN
 IF EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles p ON p.oid=m.roleid WHERE p.rolname='nx_lifecycle_sql_owner')
 THEN RAISE EXCEPTION 'PENDING_JOB_OWNER_MEMBERSHIP_DENIED'; END IF;
 FOR r IN SELECT oid FROM pg_roles WHERE NOT rolsuper AND rolname<>'nx_lifecycle_sql_owner' LOOP
  IF has_function_privilege(r.oid,'helper_selection.stage_pending_transfer_job(jsonb,text,text,text)','EXECUTE')
  OR has_function_privilege(r.oid,'helper_selection.read_pending_transfer_job(uuid,uuid,uuid)','EXECUTE')
  THEN RAISE EXCEPTION 'PENDING_JOB_UNEXPECTED_EXECUTE'; END IF;
  IF pg_has_role(r.oid,'nx_lifecycle_reconcile','MEMBER') AND
   (has_any_column_privilege(r.oid,'transfer_authority.jobs','INSERT,UPDATE') OR has_table_privilege(r.oid,'transfer_authority.jobs','DELETE,TRUNCATE,TRIGGER'))
  THEN RAISE EXCEPTION 'PENDING_JOB_DIRECT_PRIVILEGE_DENIED'; END IF;
 END LOOP;
END $$;
COMMIT;
