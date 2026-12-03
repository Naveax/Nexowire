-- REVIEW ONLY. Independent observer of the ORIGINAL COMMITTED MVCC rows.
-- Never acquires FOR UPDATE or opens a writer transaction. No provisioning/grant.
-- Requires restricted pgrowlocks in nx_ack_review and a separately enrolled reader.
BEGIN;
CREATE FUNCTION helper_selection.observe_pending_job_lock_review(t jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a core_dispatch.authorities%ROWTYPE; j transfer_authority.jobs%ROWTYPE;
 c transfer_authority.claims%ROWTYPE; atid tid; jtid tid; ctid0 tid;
 al record; jl record; cl record; tx record; dbid oid; mh text; marks integer[]; expected text;
 aid uuid; jid uuid; rid uuid; prior bigint;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_pending_live_reader','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_ack_observer','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_ack_live_reader','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_sql_owner','MEMBER')
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolcreaterole OR rolreplication OR rolbypassrls))
 OR current_setting('transaction_isolation')<>'read committed'
 THEN RAISE EXCEPTION 'PENDING_LIVE_READER_DENIED'; END IF;
 IF t IS NULL OR jsonb_typeof(t)<>'object' OR NOT(t ?& ARRAY['authorityId','storeId','jobId','requestId','jobSha256','claimSha256','terminalHead','planSha256','previousSequence','previousHash','nextHash','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'])
 OR (SELECT count(*) FROM jsonb_object_keys(t))<>16
 OR EXISTS(SELECT 1 FROM jsonb_each(t) f WHERE jsonb_typeof(f.value)<>'string')
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['authorityId','storeId','jobId','requestId','ownerAccountId']) f(k) WHERE t->>f.k !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['jobSha256','claimSha256','terminalHead','planSha256','previousHash','nextHash','evidenceSha256','directoryHead','frozenWitnessSha256']) f(k) WHERE t->>f.k !~ '^[0-9a-f]{64}$')
 OR t->>'previousSequence' !~ '^(0|[1-9][0-9]{0,18})$' OR t->>'ownerEpoch' !~ '^[1-9][0-9]{0,18}$'
 THEN RAISE EXCEPTION 'PENDING_LIVE_TRANSITION_DENIED'; END IF;
 aid:=(t->>'authorityId')::uuid;jid:=(t->>'jobId')::uuid;rid:=(t->>'requestId')::uuid;prior:=(t->>'previousSequence')::bigint;
 IF prior=9223372036854775807 OR (t->>'ownerEpoch')::bigint<1 THEN RAISE EXCEPTION 'PENDING_LIVE_SEQUENCE_DENIED'; END IF;
 expected:=encode(sha256(convert_to(concat_ws('|','nexowire.lifecycle.transfer-pending-job.v1',
 t->>'authorityId',t->>'storeId',t->>'jobId',t->>'requestId',t->>'jobSha256',t->>'claimSha256',t->>'terminalHead',t->>'planSha256',
 t->>'previousSequence',t->>'previousHash',(prior+1)::text,t->>'evidenceSha256',t->>'ownerAccountId',t->>'ownerEpoch',t->>'directoryHead',t->>'frozenWitnessSha256'),'UTF8')),'hex');
 IF expected IS DISTINCT FROM t->>'nextHash' OR expected=t->>'previousHash' THEN RAISE EXCEPTION 'PENDING_LIVE_TRANSITION_DENIED'; END IF;
 -- Read the committed versions; if writer has staged the successor these
 -- are still the ORIGINAL tuples, never the writer's uncommitted successor.
 SELECT * INTO STRICT a FROM core_dispatch.authorities WHERE authority_id=aid;
 SELECT * INTO STRICT j FROM transfer_authority.jobs WHERE authority_id=aid AND id=jid;
 SELECT * INTO STRICT c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid;
 IF a.lifecycle_store_id IS DISTINCT FROM (t->>'storeId')::uuid OR a.lifecycle_sequence IS DISTINCT FROM prior OR a.lifecycle_head IS DISTINCT FROM t->>'previousHash'
 OR j.state IS DISTINCT FROM 'ACTIVE' OR j.pending_id IS DISTINCT FROM rid OR j.final_receipt IS NOT NULL OR j.final_commit IS NOT NULL
 OR j.owner_id IS DISTINCT FROM (t->>'ownerAccountId')::uuid
 OR c.state NOT IN ('APPLIED','NO_EFFECT') OR c.legacy_terminal IS NULL OR c.epoch>j.epoch OR (c.epoch=j.epoch AND c.lease_hash<>j.lease_hash)
 OR c.legacy_terminal->>'nextHash' IS DISTINCT FROM t->>'terminalHead'
 OR c.legacy_terminal->>'jobSha256' IS DISTINCT FROM t->>'jobSha256'
 OR c.legacy_terminal->>'authorityId' IS DISTINCT FROM t->>'authorityId'
 OR c.legacy_terminal->>'storeId' IS DISTINCT FROM t->>'storeId'
 OR c.legacy_terminal->>'rowId' IS DISTINCT FROM t->>'requestId'
 OR c.legacy_terminal->>'outcome' IS DISTINCT FROM c.state
 OR encode(sha256(convert_to(row_to_json(j)::text,'UTF8')),'hex') IS DISTINCT FROM t->>'jobSha256'
 OR encode(sha256(convert_to(row_to_json(c)::text,'UTF8')),'hex') IS DISTINCT FROM t->>'claimSha256'
 THEN RAISE EXCEPTION 'PENDING_LIVE_COMMITTED_ORIGINAL_DENIED'; END IF;
 SELECT x.ctid INTO STRICT atid FROM core_dispatch.authorities x WHERE authority_id=aid;
 SELECT x.ctid INTO STRICT jtid FROM transfer_authority.jobs x WHERE authority_id=aid AND id=jid;
 SELECT x.ctid INTO STRICT ctid0 FROM transfer_authority.claims x WHERE job_id=jid AND request_id=rid;
 SELECT p.* INTO STRICT al FROM nx_ack_review.pgrowlocks('core_dispatch.authorities') p WHERE p.locked_row=atid;
 SELECT p.* INTO STRICT jl FROM nx_ack_review.pgrowlocks('transfer_authority.jobs') p WHERE p.locked_row=jtid;
 SELECT p.* INTO STRICT cl FROM nx_ack_review.pgrowlocks('transfer_authority.claims') p WHERE p.locked_row=ctid0;
 -- Single actual locker for every committed tuple. Updated tuple headers
 -- may report Update/No Key Update after stage; claim is never updated.
 IF al.multi IS DISTINCT FROM false OR jl.multi IS DISTINCT FROM false OR cl.multi IS DISTINCT FROM false
 OR array_length(al.xids,1) IS DISTINCT FROM 1 OR array_length(jl.xids,1) IS DISTINCT FROM 1 OR array_length(cl.xids,1) IS DISTINCT FROM 1
 OR array_length(al.pids,1) IS DISTINCT FROM 1 OR array_length(jl.pids,1) IS DISTINCT FROM 1 OR array_length(cl.pids,1) IS DISTINCT FROM 1
 OR al.pids[1]<=0 OR al.pids[1] IS DISTINCT FROM jl.pids[1] OR al.pids[1] IS DISTINCT FROM cl.pids[1]
 OR al.locker IS DISTINCT FROM al.xids[1] OR jl.locker IS DISTINCT FROM al.xids[1] OR cl.locker IS DISTINCT FROM al.xids[1]
 OR al.xids[1] IS DISTINCT FROM jl.xids[1] OR al.xids[1] IS DISTINCT FROM cl.xids[1]
 OR array_length(al.modes,1) IS DISTINCT FROM 1 OR array_length(jl.modes,1) IS DISTINCT FROM 1
 OR al.modes[1] NOT IN ('For Update','Update','No Key Update')
 OR jl.modes[1] NOT IN ('For Update','Update','No Key Update')
 OR cl.modes IS DISTINCT FROM ARRAY['For Update']::text[]
 THEN RAISE EXCEPTION 'PENDING_LIVE_TUPLE_LOCK_DENIED'; END IF;
 mh:=encode(sha256(convert_to('nexowire.ai02.pending-job-lock.v1|'||expected,'UTF8')),'hex');
 marks:=ARRAY[('x'||substr(mh,1,8))::bit(32)::int,('x'||substr(mh,9,8))::bit(32)::int,('x'||substr(mh,17,8))::bit(32)::int,('x'||substr(mh,25,8))::bit(32)::int];
 IF marks[1]=marks[3] AND marks[2]=marks[4] THEN RAISE EXCEPTION 'PENDING_LIVE_MARKER_DENIED'; END IF;
 SELECT oid INTO STRICT dbid FROM pg_database WHERE datname=current_database();
 SELECT x.pid,x.virtualtransaction,x.transactionid INTO STRICT tx FROM pg_locks x
 JOIN pg_stat_activity activity ON activity.pid=x.pid AND activity.datid=dbid
 WHERE x.locktype='transactionid' AND x.transactionid=al.xids[1] AND x.pid=al.pids[1] AND x.granted AND x.mode='ExclusiveLock'
 AND pg_has_role(activity.usesysid,'nx_lifecycle_reconcile','MEMBER')
 AND NOT pg_has_role(activity.usesysid,'nx_lifecycle_consume','MEMBER')
 AND NOT pg_has_role(activity.usesysid,'nx_lifecycle_sql_owner','MEMBER')
 AND NOT pg_has_role(activity.usesysid,'nx_lifecycle_pending_live_reader','MEMBER')
 AND NOT pg_has_role(activity.usesysid,'nx_lifecycle_ack_observer','MEMBER')
 AND NOT pg_has_role(activity.usesysid,'nx_lifecycle_ack_live_reader','MEMBER')
 AND EXISTS(SELECT 1 FROM pg_locks m WHERE m.locktype='advisory' AND m.granted AND m.mode='ExclusiveLock' AND m.database=dbid
 AND m.objsubid=2 AND m.pid=x.pid AND m.virtualtransaction=x.virtualtransaction AND m.classid::bigint=(marks[1]::bigint & 4294967295::bigint) AND m.objid::bigint=(marks[2]::bigint & 4294967295::bigint))
 AND EXISTS(SELECT 1 FROM pg_locks m WHERE m.locktype='advisory' AND m.granted AND m.mode='ExclusiveLock' AND m.database=dbid
 AND m.objsubid=2 AND m.pid=x.pid AND m.virtualtransaction=x.virtualtransaction AND m.classid::bigint=(marks[3]::bigint & 4294967295::bigint) AND m.objid::bigint=(marks[4]::bigint & 4294967295::bigint));
 RETURN jsonb_build_object('observation','ORIGINAL_COMMITTED_MVCC_ONLY','authorityId',aid,'storeId',a.lifecycle_store_id,
 'jobId',jid,'requestId',rid,'jobSha256',t->>'jobSha256','claimSha256',t->>'claimSha256','transitionNextHash',expected,
 'committedHead',jsonb_build_object('sequence',prior::text,'hash',a.lifecycle_head),
 'pid',tx.pid::text,'xid',tx.transactionid::text,'vxid',tx.virtualtransaction,'database',dbid::text,
 'serverStartedUs',(extract(epoch FROM pg_postmaster_start_time())*1000000)::bigint::text,'effectAuthorized',false);
END $$;
ALTER FUNCTION helper_selection.observe_pending_job_lock_review(jsonb) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.observe_pending_job_lock_review(jsonb) FROM PUBLIC;
COMMIT;
