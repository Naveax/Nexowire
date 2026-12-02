-- REVIEW ONLY: issuer-owned status lock, not a grant or migration.
-- Requires operator-created nx_lifecycle_ack_observer NOLOGIN, disjoint from
-- consume/reconcile/owner. NO production EXECUTE grant in this source.
BEGIN;
CREATE FUNCTION helper_selection.lock_exact_consume_for_ack(s jsonb, lease uuid, seq bigint, hash text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a record; l helper_selection.leases%ROWTYPE; aid uuid; did uuid;
BEGIN
 IF NOT pg_has_role(session_user,'nx_lifecycle_ack_observer','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_consume','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_reconcile','MEMBER')
 OR pg_has_role(session_user,'nx_lifecycle_sql_owner','MEMBER')
 THEN RAISE EXCEPTION 'ACK_ISSUER_ROLE_DENIED'; END IF;
 aid:=(s->>'authorityId')::uuid; did:=(s->>'deviceId')::uuid;
 SELECT * INTO a FROM helper_selection.lock_recovery_anchor(aid);
 IF NOT FOUND OR a.lifecycle_store_id IS DISTINCT FROM (s->>'storeId')::uuid
 OR a.lifecycle_sequence IS DISTINCT FROM seq OR a.lifecycle_head IS DISTINCT FROM hash
 THEN RAISE EXCEPTION 'ACK_ISSUER_ANCHOR_DENIED'; END IF;
 SELECT * INTO l FROM helper_selection.leases WHERE id=lease AND authority_id=aid AND device_id=did AND kind='RECOVERY';
 IF NOT FOUND OR l.state IS DISTINCT FROM 'ACTIVE' OR l.lifecycle_scope IS DISTINCT FROM s
 OR l.consume_sequence IS DISTINCT FROM seq OR l.consume_head IS DISTINCT FROM hash
 OR l.request_id IS DISTINCT FROM (s->>'requestId')::uuid
 OR l.request_hash IS DISTINCT FROM s->>'requestSha256'
 OR l.authorization_id IS DISTINCT FROM (s->>'authorizationId')::uuid
 OR l.transaction_sha256 IS DISTINCT FROM s->>'transactionSha256'
 OR l.lifecycle_generation IS DISTINCT FROM (s->>'generation')::bigint
 OR l.terminal_sequence IS NOT NULL OR l.terminal_head IS NOT NULL
 OR l.terminal_evidence_sha256 IS NOT NULL OR l.terminal_outcome IS NOT NULL
 OR (s->>'deadlineMs')::bigint<=floor(extract(epoch from clock_timestamp())*1000)
 THEN RAISE EXCEPTION 'ACK_ISSUER_CONSUME_DENIED'; END IF;
 RETURN jsonb_build_object('leaseId',l.id,'state',l.state,'scope',l.lifecycle_scope,
 'head',jsonb_build_object('sequence',l.consume_sequence::text,'hash',l.consume_head));
END $$;
ALTER FUNCTION helper_selection.lock_exact_consume_for_ack(jsonb,uuid,bigint,text) OWNER TO nx_lifecycle_sql_owner;
REVOKE ALL ON FUNCTION helper_selection.lock_exact_consume_for_ack(jsonb,uuid,bigint,text) FROM PUBLIC;
COMMIT;
