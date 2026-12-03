-- Acceptance-only independent observation; no production migration/grant.
-- The observer never takes a competing anchor lock. pgrowlocks is explicitly
-- installed/restricted in a disposable database by the acceptance harness.
BEGIN;
CREATE FUNCTION helper_selection.observe_exact_consume_ack_lock_review(s jsonb, lease uuid, seq bigint, hash text, marks integer[])
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE anchor_tid tid; l helper_selection.leases%ROWTYPE; held record; tx record; dbid oid;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_ack_live_reader','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_ack_observer','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_sql_owner','MEMBER')
 OR array_length(marks,1) IS DISTINCT FROM 4 OR array_lower(marks,1) IS DISTINCT FROM 1
 OR array_position(marks,NULL) IS NOT NULL OR (marks[1]=marks[3] AND marks[2]=marks[4])
 THEN RAISE EXCEPTION 'ACK_LIVE_READER_DENIED'; END IF;
 SELECT a.ctid INTO STRICT anchor_tid FROM core_dispatch.authorities a
 WHERE a.authority_id=(s->>'authorityId')::uuid AND a.lifecycle_store_id=(s->>'storeId')::uuid
 AND a.lifecycle_sequence=seq AND a.lifecycle_head=hash;
 SELECT * INTO l FROM helper_selection.leases WHERE id=lease AND authority_id=(s->>'authorityId')::uuid
 AND device_id=(s->>'deviceId')::uuid AND kind='RECOVERY';
 IF NOT FOUND OR l.state IS DISTINCT FROM 'ACTIVE' OR l.lifecycle_scope IS DISTINCT FROM s
 OR l.consume_sequence IS DISTINCT FROM seq OR l.consume_head IS DISTINCT FROM hash
 OR l.request_id IS DISTINCT FROM (s->>'requestId')::uuid OR l.request_hash IS DISTINCT FROM s->>'requestSha256'
 OR l.authorization_id IS DISTINCT FROM (s->>'authorizationId')::uuid
 OR l.transaction_sha256 IS DISTINCT FROM s->>'transactionSha256'
 OR l.lifecycle_generation IS DISTINCT FROM (s->>'generation')::bigint
 OR l.terminal_sequence IS NOT NULL OR l.terminal_head IS NOT NULL
 OR l.terminal_evidence_sha256 IS NOT NULL OR l.terminal_outcome IS NOT NULL
 OR (s->>'deadlineMs')::bigint<=floor(extract(epoch from clock_timestamp())*1000)
 THEN RAISE EXCEPTION 'ACK_LIVE_CONSUME_DENIED'; END IF;
 -- Tuple header identifies actual locker; heavyweight tuple lock/PID alone
 -- is insufficient. Reject multi-locker and non-exclusive cases.
 SELECT p.* INTO STRICT held FROM nx_ack_review.pgrowlocks('core_dispatch.authorities') p WHERE p.locked_row=anchor_tid;
 IF held.multi IS DISTINCT FROM false OR held.modes IS DISTINCT FROM ARRAY['For Update']::text[]
 OR array_length(held.xids,1) IS DISTINCT FROM 1 OR array_length(held.pids,1) IS DISTINCT FROM 1
 OR held.pids[1]<=0 OR held.locker IS DISTINCT FROM held.xids[1]
 THEN RAISE EXCEPTION 'ACK_LIVE_ROW_LOCK_DENIED'; END IF;
 SELECT oid INTO STRICT dbid FROM pg_database WHERE datname=current_database();
 -- Two request-specific advisory markers correlate the real row transaction;
 -- they do not replace the row lock. No additional authority/ledger.
 SELECT x.pid,x.virtualtransaction,x.transactionid INTO STRICT tx FROM pg_locks x
 JOIN pg_stat_activity a ON a.pid=x.pid AND a.datid=dbid
 WHERE x.locktype='transactionid' AND x.transactionid=held.xids[1]
 AND x.pid=held.pids[1] AND x.granted AND x.mode='ExclusiveLock'
 AND pg_has_role(a.usesysid,'nx_lifecycle_ack_observer','MEMBER')
 AND NOT pg_has_role(a.usesysid,'nx_lifecycle_ack_live_reader','MEMBER')
 AND NOT pg_has_role(a.usesysid,'nx_lifecycle_consume','MEMBER')
 AND NOT pg_has_role(a.usesysid,'nx_lifecycle_reconcile','MEMBER')
 AND NOT pg_has_role(a.usesysid,'nx_lifecycle_sql_owner','MEMBER')
 AND EXISTS(SELECT 1 FROM pg_locks m WHERE m.locktype='advisory' AND m.granted
  AND m.mode='ExclusiveLock' AND m.database=dbid AND m.objsubid=2 AND m.pid=x.pid
  AND m.virtualtransaction=x.virtualtransaction
  AND m.classid::bigint=(marks[1]::bigint & 4294967295::bigint)
  AND m.objid::bigint=(marks[2]::bigint & 4294967295::bigint))
 AND EXISTS(SELECT 1 FROM pg_locks m WHERE m.locktype='advisory' AND m.granted
  AND m.mode='ExclusiveLock' AND m.database=dbid AND m.objsubid=2 AND m.pid=x.pid
  AND m.virtualtransaction=x.virtualtransaction
  AND m.classid::bigint=(marks[3]::bigint & 4294967295::bigint)
  AND m.objid::bigint=(marks[4]::bigint & 4294967295::bigint));
 RETURN jsonb_build_object('row',jsonb_build_object('leaseId',l.id,'state',l.state,'scope',l.lifecycle_scope,
  'head',jsonb_build_object('sequence',l.consume_sequence::text,'hash',l.consume_head)),
  'pid',tx.pid::text,'xid',tx.transactionid::text,'vxid',tx.virtualtransaction,
  'database',dbid::text,'serverStartedUs',(extract(epoch FROM pg_postmaster_start_time())*1000000)::bigint::text);
END $$;
ALTER FUNCTION helper_selection.observe_exact_consume_ack_lock_review(jsonb,uuid,bigint,text,integer[]) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.observe_exact_consume_ack_lock_review(jsonb,uuid,bigint,text,integer[]) FROM PUBLIC;
COMMIT;
