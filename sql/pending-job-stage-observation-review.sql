-- REVIEW ONLY. Compose AI02's independent original committed MVCC observer.
-- Stage-result marker is transaction-owner attestation, NOT independent
-- visibility of uncommitted rows. No new lock acquisition, ledger or grant.
BEGIN;
CREATE FUNCTION helper_selection.observe_pending_job_stage_review(t jsonb,receipt text,staged boolean)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE o jsonb; h text; m integer[]; n integer;
BEGIN
 o:=helper_selection.observe_pending_job_lock_review(t);
 IF receipt IS NULL OR receipt !~ '^[0-9a-f]{64}$' OR staged IS NULL THEN RAISE EXCEPTION 'PENDING_STAGE_MARKER_DENIED'; END IF;
 h:=encode(sha256(convert_to('nexowire.ai07.pending-job-stage.v1|'||receipt,'UTF8')),'hex');
 m:=ARRAY[('x'||substr(h,1,8))::bit(32)::int,('x'||substr(h,9,8))::bit(32)::int,('x'||substr(h,17,8))::bit(32)::int,('x'||substr(h,25,8))::bit(32)::int];
 IF m[1]=m[3] AND m[2]=m[4] THEN RAISE EXCEPTION 'PENDING_STAGE_MARKER_DENIED'; END IF;
 SELECT count(*) INTO n FROM pg_locks x WHERE x.locktype='advisory' AND x.granted AND x.mode='ExclusiveLock' AND x.objsubid=2
 AND x.pid=(o->>'pid')::int AND x.virtualtransaction=o->>'vxid' AND x.database=(o->>'database')::oid
 AND ((x.classid::bigint=(m[1]::bigint & 4294967295::bigint) AND x.objid::bigint=(m[2]::bigint & 4294967295::bigint))
 OR (x.classid::bigint=(m[3]::bigint & 4294967295::bigint) AND x.objid::bigint=(m[4]::bigint & 4294967295::bigint)));
 IF n<>(CASE WHEN staged THEN 2 ELSE 0 END) THEN RAISE EXCEPTION 'PENDING_STAGE_MARKER_DENIED'; END IF;
 RETURN o;
END $$;
ALTER FUNCTION helper_selection.observe_pending_job_stage_review(jsonb,text,boolean) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.observe_pending_job_stage_review(jsonb,text,boolean) FROM PUBLIC;
COMMIT;
