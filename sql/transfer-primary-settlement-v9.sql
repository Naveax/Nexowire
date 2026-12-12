-- V9 primary role hardening and bounded readback. Apply AFTER V8.
BEGIN;
CREATE OR REPLACE FUNCTION transfer_authority.assert_v8_role() RETURNS void
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE r record; owner_oid oid; rel_oid oid;
BEGIN
 SELECT oid INTO STRICT owner_oid FROM pg_roles WHERE rolname='nx_transfer_settlement_owner' AND NOT (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls);
 IF EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid=owner_oid OR member=owner_oid) OR
 NOT pg_has_role(session_user,'nx_transfer_settlement','MEMBER') OR
 EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN (session_user,'nx_transfer_settlement') AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)) OR
 EXISTS(SELECT 1 FROM pg_roles WHERE rolname='nx_transfer_settlement' AND rolcanlogin) OR
 EXISTS(SELECT 1 FROM pg_roles reachable WHERE reachable.rolname NOT IN (session_user,'nx_transfer_settlement') AND pg_has_role(session_user,reachable.oid,'MEMBER')) OR
 has_parameter_privilege(session_user,'session_replication_role','SET') OR
 has_schema_privilege(session_user,'transfer_authority','CREATE') OR has_schema_privilege(session_user,'core_dispatch','CREATE') OR has_schema_privilege(session_user,'helper_selection','CREATE')
 THEN RAISE EXCEPTION 'TRANSFER_V9_ROLE_DENIED'; END IF;
 FOR r IN SELECT tbl FROM (VALUES ('core_dispatch.authorities'),('core_dispatch.grants'),('core_dispatch.claims'),('core_dispatch.broker_credentials'),('core_dispatch.claim_credentials'),('helper_selection.leases'),('helper_selection.selections'),('transfer_authority.grants'),('transfer_authority.jobs'),('transfer_authority.claims')) AS t(tbl) LOOP
  SELECT c.oid INTO STRICT rel_oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=split_part(r.tbl,'.',1) AND c.relname=split_part(r.tbl,'.',2);
  IF has_any_column_privilege(session_user,rel_oid,'INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,rel_oid,'DELETE,TRUNCATE,TRIGGER') THEN RAISE EXCEPTION 'TRANSFER_V9_DIRECT_PRIVILEGE_DENIED'; END IF;
 END LOOP;
END $$;
-- No dynamic SQL; explicit schema qualification; no writable search_path.
CREATE FUNCTION transfer_authority.read_v9_history(aid uuid,ids uuid[])
 RETURNS TABLE(request_id uuid,state text,claim_id uuid,intent jsonb,epoch text,job_id uuid,confirmed_offset text,job_state text,final_receipt jsonb,final_commit jsonb,stage_created boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM transfer_authority.assert_v8_role();
 IF ids IS NULL OR cardinality(ids)<1 OR cardinality(ids)>256 OR array_position(ids,NULL::uuid) IS NOT NULL THEN RAISE EXCEPTION 'TRANSFER_V9_HISTORY_PAGE_DENIED'; END IF;
 IF NOT EXISTS(SELECT 1 FROM transfer_authority.lock_v8_anchor(aid)) THEN RAISE EXCEPTION 'TRANSFER_V8_ANCHOR_DENIED'; END IF;
 RETURN QUERY SELECT c.request_id,c.state,c.claim_id,c.intent,c.epoch::text,j.id,j.confirmed_offset::text,j.state,j.final_receipt,j.final_commit,j.stage_created
 FROM transfer_authority.claims c JOIN transfer_authority.jobs j ON j.id=c.job_id WHERE j.authority_id=aid AND c.request_id=ANY(ids);
END $$;
ALTER FUNCTION transfer_authority.read_v9_history(uuid,uuid[]) OWNER TO nx_transfer_settlement_owner;
REVOKE ALL ON FUNCTION transfer_authority.read_v9_history(uuid,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION transfer_authority.read_v9_history(uuid,uuid[]) TO nx_transfer_settlement;
-- Existing stage remains an EXECUTE-only trusted service seam; SQL does
-- not independently authenticate the external signature. Never grant to
-- a runtime, agent, or caller that can submit arbitrary SQL.
COMMIT;
