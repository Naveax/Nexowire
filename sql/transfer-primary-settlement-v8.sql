-- Explicit independent PRIMARY authority migration, AFTER lifecycle review.
-- No runtime startup grants, no global legacy trigger bypass.
BEGIN;
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('nx_transfer_settlement_owner','nx_transfer_settlement') AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)) OR
 (SELECT count(*) FROM pg_roles WHERE rolname IN ('nx_transfer_settlement_owner','nx_transfer_settlement'))<>2 OR
 EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid OR r.oid=m.member WHERE r.rolname='nx_transfer_settlement_owner') THEN
  RAISE EXCEPTION 'TRANSFER_V8_ROLE_DENIED';
 END IF;
END $$;
GRANT USAGE ON SCHEMA transfer_authority,core_dispatch TO nx_transfer_settlement_owner;
GRANT USAGE ON SCHEMA transfer_authority TO nx_transfer_settlement;
GRANT SELECT ON core_dispatch.authorities,transfer_authority.jobs,transfer_authority.claims TO nx_transfer_settlement_owner;
GRANT UPDATE(lifecycle_sequence) ON core_dispatch.authorities TO nx_transfer_settlement_owner;
GRANT UPDATE(state) ON transfer_authority.claims TO nx_transfer_settlement_owner;
GRANT UPDATE(state,pending_id,confirmed_offset,stage_created,final_receipt,final_commit) ON transfer_authority.jobs TO nx_transfer_settlement_owner;
-- Only UPDATE from the isolated NOLOGIN definer may enter its narrow
-- settlement function. INSERT/DELETE and every other legacy UPDATE retain
-- the original guard. No membership in the definer is permitted.
DROP TRIGGER lifecycle_unintegrated_writer ON transfer_authority.jobs;
DROP TRIGGER lifecycle_unintegrated_writer ON transfer_authority.claims;
CREATE TRIGGER lifecycle_unintegrated_writer BEFORE INSERT OR DELETE ON transfer_authority.jobs FOR EACH ROW EXECUTE FUNCTION helper_selection.guard_unintegrated_writer();
CREATE TRIGGER lifecycle_unintegrated_writer BEFORE INSERT OR DELETE ON transfer_authority.claims FOR EACH ROW EXECUTE FUNCTION helper_selection.guard_unintegrated_writer();
CREATE TRIGGER lifecycle_unintegrated_update BEFORE UPDATE ON transfer_authority.jobs FOR EACH ROW WHEN (CURRENT_USER <> 'nx_transfer_settlement_owner') EXECUTE FUNCTION helper_selection.guard_unintegrated_writer();
CREATE TRIGGER lifecycle_unintegrated_update BEFORE UPDATE ON transfer_authority.claims FOR EACH ROW WHEN (CURRENT_USER <> 'nx_transfer_settlement_owner') EXECUTE FUNCTION helper_selection.guard_unintegrated_writer();
CREATE FUNCTION transfer_authority.assert_v8_role() RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF NOT pg_has_role(session_user,'nx_transfer_settlement','MEMBER') OR
 EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)) OR
 pg_has_role(session_user,'nx_lifecycle_consume','MEMBER') OR pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER') OR
 pg_has_role(session_user,'nx_transfer_settlement_owner','MEMBER') OR
 EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname NOT IN (session_user,'nx_transfer_settlement') AND pg_has_role(session_user,r.oid,'MEMBER')) THEN RAISE EXCEPTION 'TRANSFER_V8_ROLE_DENIED'; END IF;
END $$;
CREATE FUNCTION transfer_authority.lock_v8_anchor(aid uuid) RETURNS TABLE(lifecycle_store_id uuid,lifecycle_sequence text,lifecycle_head text)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM transfer_authority.assert_v8_role();
 RETURN QUERY SELECT a.lifecycle_store_id,a.lifecycle_sequence::text,a.lifecycle_head FROM core_dispatch.authorities a WHERE a.authority_id=aid AND a.lifecycle_store_id IS NOT NULL FOR UPDATE;
END $$;
CREATE FUNCTION transfer_authority.lock_v8_original(aid uuid,jid uuid,rid uuid) RETURNS TABLE(job jsonb,claim jsonb)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM transfer_authority.assert_v8_role();
 IF NOT EXISTS(SELECT 1 FROM transfer_authority.lock_v8_anchor(aid)) THEN RAISE EXCEPTION 'TRANSFER_V8_ANCHOR_DENIED'; END IF;
 RETURN QUERY SELECT to_jsonb(j),to_jsonb(c) FROM transfer_authority.jobs j JOIN transfer_authority.claims c ON c.job_id=j.id
 WHERE j.authority_id=aid AND j.id=jid AND c.request_id=rid FOR UPDATE OF j,c;
END $$;
CREATE FUNCTION transfer_authority.stage_v8_terminal(aid uuid,jid uuid,rid uuid,b jsonb,p jsonb,cid uuid,leasehash text,outcome text,receipt jsonb,commit_data jsonb) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE j transfer_authority.jobs%ROWTYPE; c transfer_authority.claims%ROWTYPE; off bigint; len bigint; kind text;
BEGIN
 PERFORM transfer_authority.assert_v8_role();
 IF NOT EXISTS(SELECT 1 FROM transfer_authority.lock_v8_anchor(aid)) THEN RAISE EXCEPTION 'TRANSFER_V8_ANCHOR_DENIED'; END IF;
 SELECT * INTO STRICT j FROM transfer_authority.jobs WHERE authority_id=aid AND id=jid FOR UPDATE;
 SELECT * INTO STRICT c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid FOR UPDATE;
 off:=(p->>'offset')::bigint;len:=(p->>'length')::bigint;kind:=p->>'kind';
 IF j.state<>'ACTIVE' OR j.pending_id IS DISTINCT FROM rid OR j.binding IS DISTINCT FROM b OR j.confirmed_offset IS DISTINCT FROM off OR
 j.epoch IS DISTINCT FROM (p->>'epoch')::bigint OR j.lease_hash IS DISTINCT FROM leasehash OR c.claim_id IS DISTINCT FROM cid OR c.intent IS DISTINCT FROM p OR
 c.epoch<>j.epoch OR c.lease_hash IS DISTINCT FROM leasehash OR c.state NOT IN ('ACTIVE','SETTLED','UNKNOWN','SEALED') OR
 outcome NOT IN ('APPLIED','NO_EFFECT') OR kind NOT IN ('publish','write') OR off IS NULL OR len IS NULL OR off<0 OR len<0 OR len>65536 OR off+len>(b->>'size')::bigint OR
 p->>'requestId' IS DISTINCT FROM rid::text OR p->'dispatched' IS DISTINCT FROM 'true'::jsonb
 THEN RAISE EXCEPTION 'TRANSFER_V8_ORIGINAL_DENIED'; END IF;
 IF kind='publish' AND outcome='APPLIED' THEN
  IF off<>(b->>'size')::bigint OR len<>0 OR NOT j.stage_created OR jsonb_typeof(receipt) IS DISTINCT FROM 'object' OR
   receipt->>'jobId' IS DISTINCT FROM jid::text OR receipt->>'requestId' IS DISTINCT FROM rid::text OR receipt->>'epoch' IS DISTINCT FROM p->>'epoch' OR
   receipt->>'targetDeviceId' IS DISTINCT FROM b->>'targetDeviceId' OR receipt->>'targetPath' IS DISTINCT FROM b->>'targetPath' OR
   receipt->>'size' IS DISTINCT FROM b->>'size' OR receipt->>'sha256' IS DISTINCT FROM b->>'sha256' OR
   commit_data IS DISTINCT FROM jsonb_build_object('jobId',jid,'requestId',rid,'epoch',j.epoch,'sha256',b->>'sha256','commitId',rid)
  THEN RAISE EXCEPTION 'TRANSFER_V8_RECEIPT_DENIED'; END IF;
 ELSE
  IF receipt IS DISTINCT FROM 'null'::jsonb OR commit_data IS DISTINCT FROM 'null'::jsonb THEN RAISE EXCEPTION 'TRANSFER_V8_RECEIPT_DENIED'; END IF;
 END IF;
 IF outcome='NO_EFFECT' AND c.state='ACTIVE' THEN UPDATE transfer_authority.claims SET state='SEALED' WHERE request_id=rid; END IF;
 UPDATE transfer_authority.claims SET state=outcome WHERE request_id=rid;
 IF kind='publish' AND outcome='APPLIED' THEN
  UPDATE transfer_authority.jobs SET state='COMPLETE',pending_id=NULL,final_receipt=receipt,final_commit=commit_data WHERE id=jid;
 ELSE
  UPDATE transfer_authority.jobs SET confirmed_offset=off+CASE WHEN outcome='APPLIED' THEN len ELSE 0 END,stage_created=stage_created OR outcome='APPLIED',pending_id=NULL WHERE id=jid;
 END IF;
 RETURN true;
END $$;
ALTER FUNCTION transfer_authority.assert_v8_role() OWNER TO nx_transfer_settlement_owner;
ALTER FUNCTION transfer_authority.lock_v8_anchor(uuid) OWNER TO nx_transfer_settlement_owner;
ALTER FUNCTION transfer_authority.lock_v8_original(uuid,uuid,uuid) OWNER TO nx_transfer_settlement_owner;
ALTER FUNCTION transfer_authority.stage_v8_terminal(uuid,uuid,uuid,jsonb,jsonb,uuid,text,text,jsonb,jsonb) OWNER TO nx_transfer_settlement_owner;
REVOKE ALL ON FUNCTION transfer_authority.assert_v8_role(),transfer_authority.lock_v8_anchor(uuid),transfer_authority.lock_v8_original(uuid,uuid,uuid),transfer_authority.stage_v8_terminal(uuid,uuid,uuid,jsonb,jsonb,uuid,text,text,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION transfer_authority.lock_v8_anchor(uuid),transfer_authority.lock_v8_original(uuid,uuid,uuid),transfer_authority.stage_v8_terminal(uuid,uuid,uuid,jsonb,jsonb,uuid,text,text,jsonb,jsonb) TO nx_transfer_settlement;
COMMIT;
-- This execute-only role is an independent trusted server principal; SQL
-- does not authenticate remote Ed25519 evidence. No production LOGIN grant.
