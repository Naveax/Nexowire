-- ACCEPTANCE ONLY. Independent committed-MVCC observer of an existing
-- pending-job transaction. No conflicting row lock, writer privilege or grant.
BEGIN;
CREATE FUNCTION helper_selection.observe_pending_transfer_lock_review(
 aid uuid,sid uuid,jid uuid,rid uuid,seq bigint,hh text,jh text,ch text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a core_dispatch.authorities%ROWTYPE; j transfer_authority.jobs%ROWTYPE;
 c transfer_authority.claims%ROWTYPE; atid tid; jtid tid; ctid0 tid;
 al record; jl record; cl record; tx record; dbid oid;
 m text; marks integer[]; facts jsonb;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_pending_live_reader','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_sql_owner','MEMBER')
 THEN RAISE EXCEPTION 'PENDING_LIVE_READER_DENIED'; END IF;
 IF aid IS NULL OR sid IS NULL OR jid IS NULL OR rid IS NULL OR seq IS NULL OR seq<0
 OR hh IS NULL OR hh !~ '^[0-9a-f]{64}$' OR jh IS NULL OR jh !~ '^[0-9a-f]{64}$'
 OR ch IS NULL OR ch !~ '^[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'PENDING_LIVE_SCOPE_DENIED'; END IF;
 -- READ COMMITTED sees only the original committed version, including
 -- during an uncommitted stage_pending_transfer_job UPDATE. Do not claim
 -- that the staged successor was read from this independent connection.
 SELECT v.* INTO STRICT a FROM core_dispatch.authorities v
 WHERE v.authority_id=aid AND v.lifecycle_store_id=sid AND v.lifecycle_sequence=seq AND v.lifecycle_head=hh;
 SELECT v.ctid INTO STRICT atid FROM core_dispatch.authorities v WHERE v.authority_id=aid;
 SELECT v.* INTO STRICT j FROM transfer_authority.jobs v WHERE v.id=jid AND v.authority_id=aid;
 SELECT v.ctid INTO STRICT jtid FROM transfer_authority.jobs v WHERE v.id=jid;
 SELECT v.* INTO STRICT c FROM transfer_authority.claims v WHERE v.request_id=rid AND v.job_id=jid;
 SELECT v.ctid INTO STRICT ctid0 FROM transfer_authority.claims v WHERE v.request_id=rid;
 IF encode(sha256(convert_to(row_to_json(j)::text,'UTF8')),'hex') IS DISTINCT FROM jh
 OR encode(sha256(convert_to(row_to_json(c)::text,'UTF8')),'hex') IS DISTINCT FROM ch
 OR c.state NOT IN ('APPLIED','NO_EFFECT') OR c.legacy_terminal IS NULL
 OR c.epoch>j.epoch OR (c.epoch=j.epoch AND c.lease_hash<>j.lease_hash)
 OR (j.pending_id IS NOT NULL AND (j.pending_id<>rid OR j.state<>'ACTIVE'))
 OR j.state='CANCELLED'
 THEN RAISE EXCEPTION 'PENDING_LIVE_COMMITTED_ROW_DENIED'; END IF;
 -- Read-only historical post-COMMIT COMPLETE is observable; mutation of
 -- COMPLETE/CANCELLED remains impossible in the original stage function.
 m:=encode(sha256(convert_to(concat_ws('|','nexowire.ai07.pending-job-live-review.v1',
 aid::text,sid::text,jid::text,rid::text,seq::text,hh,jh,ch),'UTF8')),'hex');
 marks:=ARRAY[('x'||substr(m,1,8))::bit(32)::integer,('x'||substr(m,9,8))::bit(32)::integer,
 ('x'||substr(m,17,8))::bit(32)::integer,('x'||substr(m,25,8))::bit(32)::integer];
 IF marks[1]=marks[3] AND marks[2]=marks[4] THEN RAISE EXCEPTION 'PENDING_LIVE_MARKER_COLLISION'; END IF;
 SELECT p.* INTO STRICT al FROM nx_pending_review.pgrowlocks('core_dispatch.authorities') p WHERE p.locked_row=atid;
 SELECT p.* INTO STRICT jl FROM nx_pending_review.pgrowlocks('transfer_authority.jobs') p WHERE p.locked_row=jtid;
 SELECT p.* INTO STRICT cl FROM nx_pending_review.pgrowlocks('transfer_authority.claims') p WHERE p.locked_row=ctid0;
 IF al.multi IS DISTINCT FROM false OR jl.multi IS DISTINCT FROM false OR cl.multi IS DISTINCT FROM false
 OR NOT (al.modes IN (ARRAY['For Update']::text[],ARRAY['Update']::text[],ARRAY['No Key Update']::text[]))
 OR NOT (jl.modes IN (ARRAY['For Update']::text[],ARRAY['Update']::text[],ARRAY['No Key Update']::text[]))
 OR cl.modes IS DISTINCT FROM ARRAY['For Update']::text[]
 OR array_length(al.xids,1) IS DISTINCT FROM 1 OR array_length(jl.xids,1) IS DISTINCT FROM 1 OR array_length(cl.xids,1) IS DISTINCT FROM 1
 OR array_length(al.pids,1) IS DISTINCT FROM 1 OR array_length(jl.pids,1) IS DISTINCT FROM 1 OR array_length(cl.pids,1) IS DISTINCT FROM 1
 OR al.locker IS DISTINCT FROM al.xids[1] OR jl.locker IS DISTINCT FROM al.locker OR cl.locker IS DISTINCT FROM al.locker
 OR jl.xids IS DISTINCT FROM al.xids OR cl.xids IS DISTINCT FROM al.xids OR jl.pids IS DISTINCT FROM al.pids OR cl.pids IS DISTINCT FROM al.pids
 OR al.pids[1]<=0
 THEN RAISE EXCEPTION 'PENDING_LIVE_ROW_LOCK_DENIED'; END IF;
 SELECT oid INTO STRICT dbid FROM pg_database WHERE datname=current_database();
 SELECT x.pid,x.virtualtransaction,x.transactionid INTO STRICT tx FROM pg_locks x
 JOIN pg_stat_activity v ON v.pid=x.pid AND v.datid=dbid
 WHERE x.locktype='transactionid' AND x.transactionid=al.xids[1] AND x.pid=al.pids[1]
 AND x.granted AND x.mode='ExclusiveLock'
 AND pg_has_role(v.usesysid,'nx_lifecycle_reconcile','MEMBER')
 AND NOT pg_has_role(v.usesysid,'nx_lifecycle_pending_live_reader','MEMBER')
 AND NOT pg_has_role(v.usesysid,'nx_lifecycle_consume','MEMBER')
 AND NOT pg_has_role(v.usesysid,'nx_lifecycle_sql_owner','MEMBER')
 AND EXISTS(SELECT 1 FROM pg_locks k WHERE k.locktype='advisory' AND k.granted AND k.mode='ExclusiveLock'
 AND k.database=dbid AND k.objsubid=2 AND k.pid=x.pid AND k.virtualtransaction=x.virtualtransaction
 AND k.classid::bigint=(marks[1]::bigint & 4294967295::bigint) AND k.objid::bigint=(marks[2]::bigint & 4294967295::bigint))
 AND EXISTS(SELECT 1 FROM pg_locks k WHERE k.locktype='advisory' AND k.granted AND k.mode='ExclusiveLock'
 AND k.database=dbid AND k.objsubid=2 AND k.pid=x.pid AND k.virtualtransaction=x.virtualtransaction
 AND k.classid::bigint=(marks[3]::bigint & 4294967295::bigint) AND k.objid::bigint=(marks[4]::bigint & 4294967295::bigint));
 -- Recheck visible original tuple versions before returning. An observation
 -- is not an atomic permit: service must reobserve at every live boundary.
 IF NOT EXISTS(SELECT 1 FROM core_dispatch.authorities v WHERE v.authority_id=aid AND v.ctid=atid AND v.lifecycle_store_id=sid AND v.lifecycle_sequence=seq AND v.lifecycle_head=hh)
 OR NOT EXISTS(SELECT 1 FROM transfer_authority.jobs v WHERE v.id=jid AND v.authority_id=aid AND v.ctid=jtid AND encode(sha256(convert_to(row_to_json(v)::text,'UTF8')),'hex')=jh)
 OR NOT EXISTS(SELECT 1 FROM transfer_authority.claims v WHERE v.request_id=rid AND v.job_id=jid AND v.ctid=ctid0 AND encode(sha256(convert_to(row_to_json(v)::text,'UTF8')),'hex')=ch)
 THEN RAISE EXCEPTION 'PENDING_LIVE_SNAPSHOT_CHANGED'; END IF;
 facts:=jsonb_build_object('authorityId',aid,'storeId',sid,'jobId',jid,'requestId',rid,
 'head',jsonb_build_object('sequence',seq::text,'hash',hh),'jobSha256',jh,'claimSha256',ch,
 'devices',jsonb_build_array(j.source_device_id,j.target_device_id));
 RETURN jsonb_build_object('committed',facts,'pid',tx.pid::text,'xid',tx.transactionid::text,
 'vxid',tx.virtualtransaction,'database',dbid::text,
 'serverStartedUs',(extract(epoch FROM pg_postmaster_start_time())*1000000)::bigint::text);
END $$;
ALTER FUNCTION helper_selection.observe_pending_transfer_lock_review(uuid,uuid,uuid,uuid,bigint,text,text,text) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.observe_pending_transfer_lock_review(uuid,uuid,uuid,uuid,bigint,text,text,text) FROM PUBLIC;
COMMIT;
