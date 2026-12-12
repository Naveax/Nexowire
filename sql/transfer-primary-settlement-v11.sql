-- V11 additive: after V8 -> V9 -> V10. No enrollment or product activation.
-- Preserve exact V10 source migration; old callable signatures now fail closed.
BEGIN;
CREATE OR REPLACE FUNCTION transfer_authority.challenge_v10_terminal(args jsonb,terminal_sha text,signed_terminal_sha text,native_operation_sha text)
 RETURNS TABLE(challenge text,challenge_mac text)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 RAISE EXCEPTION 'TRANSFER_V11_LEGACY_ENTRYPOINT_DENIED';
END $$;
CREATE OR REPLACE FUNCTION transfer_authority.stage_v10_terminal(challenge_text text,permit_mac text) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 RAISE EXCEPTION 'TRANSFER_V11_LEGACY_ENTRYPOINT_DENIED';
END $$;
REVOKE ALL ON FUNCTION transfer_authority.challenge_v10_terminal(jsonb,text,text,text),transfer_authority.stage_v10_terminal(text,text) FROM PUBLIC,nx_transfer_settlement;
-- Independently authenticated issuer must verify exactly the confirmation proof
-- bytes (not a caller boolean) before releasing the domain-specific one-use MAC.
CREATE FUNCTION transfer_authority.challenge_v11_terminal(args jsonb,terminal_sha text,signed_terminal_sha text,native_operation_sha text,confirmation_proof_sha text)
 RETURNS TABLE(challenge text,challenge_mac text)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE a record;k bytea;v text;now_ms bigint;aid uuid; xid_text text;
BEGIN
 PERFORM transfer_authority.assert_v10_role();
 IF jsonb_typeof(args) IS DISTINCT FROM 'array' OR jsonb_array_length(args)<>10 OR octet_length(args::text)>24576 OR
 terminal_sha IS NULL OR terminal_sha !~ '^[a-f0-9]{64}$' OR signed_terminal_sha IS NULL OR signed_terminal_sha !~ '^[a-f0-9]{64}$' OR native_operation_sha IS NULL OR native_operation_sha !~ '^[a-f0-9]{64} RAISE EXCEPTION 'TRANSFER_V10_CHALLENGE_INPUT_DENIED'; END IF;
 aid:=(args->>0)::uuid;
 SELECT * INTO STRICT a FROM transfer_authority.lock_v8_anchor(aid);
 SELECT secret INTO STRICT k FROM transfer_authority.primary_mutation_keys WHERE authority_id=aid AND store_id=a.lifecycle_store_id;
 IF NOT EXISTS(SELECT 1 FROM transfer_authority.lock_v8_original(aid,(args->>1)::uuid,(args->>2)::uuid)) THEN RAISE EXCEPTION 'TRANSFER_V10_ORIGINAL_DENIED'; END IF;
 now_ms:=floor(extract(epoch from clock_timestamp())*1000)::bigint;xid_text:=pg_current_xact_id()::text;
 v:=jsonb_build_object('domain','nexowire.transfer.primary-mutation.v2','authorityId',aid,'storeId',a.lifecycle_store_id,'headSequence',a.lifecycle_sequence,'headHash',a.lifecycle_head,'nonce',encode(nx_transfer_crypto.gen_random_bytes(32),'hex'),'pid',pg_backend_pid(),'xid',xid_text,'issuedAtMs',now_ms,'expiresAtMs',now_ms+2000,'args',args,'terminalSha256',terminal_sha,'signedTerminalSha256',signed_terminal_sha,'nativeOperationSha256',native_operation_sha,'confirmationProofSha256',confirmation_proof_sha)::text;
 INSERT INTO transfer_authority.primary_mutation_challenges(backend_pid,xid,authority_id,challenge,expires_ms) VALUES(pg_backend_pid(),xid_text,aid,v,now_ms+2000);
 RETURN QUERY SELECT v,encode(nx_transfer_crypto.hmac(convert_to('challenge:'||v,'UTF8'),k,'sha256'),'hex');
END $$;
 OR confirmation_proof_sha IS NULL OR confirmation_proof_sha !~ '^[a-f0-9]{64} RAISE EXCEPTION 'TRANSFER_V10_CHALLENGE_INPUT_DENIED'; END IF;
 aid:=(args->>0)::uuid;
 SELECT * INTO STRICT a FROM transfer_authority.lock_v8_anchor(aid);
 SELECT secret INTO STRICT k FROM transfer_authority.primary_mutation_keys WHERE authority_id=aid AND store_id=a.lifecycle_store_id;
 IF NOT EXISTS(SELECT 1 FROM transfer_authority.lock_v8_original(aid,(args->>1)::uuid,(args->>2)::uuid)) THEN RAISE EXCEPTION 'TRANSFER_V10_ORIGINAL_DENIED'; END IF;
 now_ms:=floor(extract(epoch from clock_timestamp())*1000)::bigint;xid_text:=pg_current_xact_id()::text;
 v:=jsonb_build_object('domain','nexowire.transfer.primary-mutation.v1','authorityId',aid,'storeId',a.lifecycle_store_id,'headSequence',a.lifecycle_sequence,'headHash',a.lifecycle_head,'nonce',encode(nx_transfer_crypto.gen_random_bytes(32),'hex'),'pid',pg_backend_pid(),'xid',xid_text,'issuedAtMs',now_ms,'expiresAtMs',now_ms+2000,'args',args,'terminalSha256',terminal_sha,'signedTerminalSha256',signed_terminal_sha,'nativeOperationSha256',native_operation_sha)::text;
 INSERT INTO transfer_authority.primary_mutation_challenges(backend_pid,xid,authority_id,challenge,expires_ms) VALUES(pg_backend_pid(),xid_text,aid,v,now_ms+2000);
 RETURN QUERY SELECT v,encode(nx_transfer_crypto.hmac(convert_to('challenge:'||v,'UTF8'),k,'sha256'),'hex');
END $$;
 OR confirmation_proof_sha=repeat('0',64) THEN RAISE EXCEPTION 'TRANSFER_V10_CHALLENGE_INPUT_DENIED'; END IF;
 aid:=(args->>0)::uuid;
 SELECT * INTO STRICT a FROM transfer_authority.lock_v8_anchor(aid);
 SELECT secret INTO STRICT k FROM transfer_authority.primary_mutation_keys WHERE authority_id=aid AND store_id=a.lifecycle_store_id;
 IF NOT EXISTS(SELECT 1 FROM transfer_authority.lock_v8_original(aid,(args->>1)::uuid,(args->>2)::uuid)) THEN RAISE EXCEPTION 'TRANSFER_V10_ORIGINAL_DENIED'; END IF;
 now_ms:=floor(extract(epoch from clock_timestamp())*1000)::bigint;xid_text:=pg_current_xact_id()::text;
 v:=jsonb_build_object('domain','nexowire.transfer.primary-mutation.v1','authorityId',aid,'storeId',a.lifecycle_store_id,'headSequence',a.lifecycle_sequence,'headHash',a.lifecycle_head,'nonce',encode(nx_transfer_crypto.gen_random_bytes(32),'hex'),'pid',pg_backend_pid(),'xid',xid_text,'issuedAtMs',now_ms,'expiresAtMs',now_ms+2000,'args',args,'terminalSha256',terminal_sha,'signedTerminalSha256',signed_terminal_sha,'nativeOperationSha256',native_operation_sha)::text;
 INSERT INTO transfer_authority.primary_mutation_challenges(backend_pid,xid,authority_id,challenge,expires_ms) VALUES(pg_backend_pid(),xid_text,aid,v,now_ms+2000);
 RETURN QUERY SELECT v,encode(nx_transfer_crypto.hmac(convert_to('challenge:'||v,'UTF8'),k,'sha256'),'hex');
END $$;

ALTER FUNCTION transfer_authority.challenge_v11_terminal(jsonb,text,text,text,text) OWNER TO nx_transfer_settlement_owner;
REVOKE ALL ON FUNCTION transfer_authority.challenge_v11_terminal(jsonb,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION transfer_authority.challenge_v11_terminal(jsonb,text,text,text,text) TO nx_transfer_settlement;
-- Original deferred COMMIT trigger still rejects unconsumed challenges.
CREATE FUNCTION transfer_authority.stage_v11_terminal(challenge_text text,permit_mac text) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE q transfer_authority.primary_mutation_challenges%ROWTYPE; a record;k bytea;v jsonb;args jsonb;aid uuid;jid uuid;rid uuid;b jsonb;p jsonb;cid uuid;leasehash text;outcome text;receipt jsonb;commit_data jsonb;j transfer_authority.jobs%ROWTYPE;c transfer_authority.claims%ROWTYPE;off bigint;len bigint;kind text;now_ms bigint;expected bytea;
BEGIN
 PERFORM transfer_authority.assert_v10_role();
 IF challenge_text IS NULL OR octet_length(challenge_text)>32768 OR permit_mac IS NULL OR permit_mac !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'TRANSFER_V10_AUTHORIZATION_DENIED'; END IF;
 SELECT * INTO q FROM transfer_authority.primary_mutation_challenges WHERE backend_pid=pg_backend_pid() AND xid=pg_current_xact_id()::text FOR UPDATE;
 now_ms:=floor(extract(epoch from clock_timestamp())*1000)::bigint;
 IF NOT FOUND OR q.challenge IS DISTINCT FROM challenge_text OR now_ms>=q.expires_ms THEN RAISE EXCEPTION 'TRANSFER_V10_CHALLENGE_DENIED'; END IF;
 v:=q.challenge::jsonb;args:=v->'args';aid:=(args->>0)::uuid;
 SELECT * INTO STRICT a FROM transfer_authority.lock_v8_anchor(aid);
 IF v->>'domain' IS DISTINCT FROM 'nexowire.transfer.primary-mutation.v2' OR
    v->>'pid' IS DISTINCT FROM pg_backend_pid()::text OR
    v->>'xid' IS DISTINCT FROM pg_current_xact_id()::text OR
    v->>'expiresAtMs' IS DISTINCT FROM q.expires_ms::text OR
    (v->>'expiresAtMs')::bigint-(v->>'issuedAtMs')::bigint<>2000 OR
    v->>'confirmationProofSha256' IS NULL OR
    v->>'confirmationProofSha256' !~ '^[a-f0-9]{64} OR v->>'headSequence' IS DISTINCT FROM a.lifecycle_sequence OR v->>'headHash' IS DISTINCT FROM a.lifecycle_head OR now_ms<(v->>'issuedAtMs')::bigint THEN RAISE EXCEPTION 'TRANSFER_V10_ANCHOR_DENIED'; END IF;
 SELECT secret INTO STRICT k FROM transfer_authority.primary_mutation_keys WHERE authority_id=aid AND store_id=a.lifecycle_store_id;
 expected:=nx_transfer_crypto.hmac(convert_to('permit:'||challenge_text,'UTF8'),k,'sha256');
 -- Compare keyed digests rather than the raw secret-derived MAC.
 IF nx_transfer_crypto.hmac(decode(permit_mac,'hex'),k,'sha256') IS DISTINCT FROM nx_transfer_crypto.hmac(expected,k,'sha256') THEN RAISE EXCEPTION 'TRANSFER_V10_AUTHORIZATION_DENIED'; END IF;
 jid:=(args->>1)::uuid;rid:=(args->>2)::uuid;b:=args->3;p:=args->4;cid:=(args->>5)::uuid;leasehash:=args->>6;outcome:=args->>7;receipt:=args->8;commit_data:=args->9;
 SELECT * INTO STRICT j FROM transfer_authority.jobs WHERE authority_id=aid AND id=jid FOR UPDATE;
 SELECT * INTO STRICT c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid FOR UPDATE;
 off:=(p->>'offset')::bigint;len:=(p->>'length')::bigint;kind:=p->>'kind';
 IF outcome IS NULL OR kind IS NULL OR leasehash IS NULL THEN RAISE EXCEPTION 'TRANSFER_V10_ORIGINAL_DENIED'; END IF;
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
 DELETE FROM transfer_authority.primary_mutation_challenges WHERE backend_pid=q.backend_pid AND xid=q.xid;
 RETURN true;
END $$;
 OR
    v->>'confirmationProofSha256'=repeat('0',64) OR
    v->>'nativeOperationSha256' IS NULL OR
    v->>'nativeOperationSha256' !~ '^[a-f0-9]{64} OR v->>'headSequence' IS DISTINCT FROM a.lifecycle_sequence OR v->>'headHash' IS DISTINCT FROM a.lifecycle_head OR now_ms<(v->>'issuedAtMs')::bigint THEN RAISE EXCEPTION 'TRANSFER_V10_ANCHOR_DENIED'; END IF;
 SELECT secret INTO STRICT k FROM transfer_authority.primary_mutation_keys WHERE authority_id=aid AND store_id=a.lifecycle_store_id;
 expected:=nx_transfer_crypto.hmac(convert_to('permit:'||challenge_text,'UTF8'),k,'sha256');
 -- Compare keyed digests rather than the raw secret-derived MAC.
 IF nx_transfer_crypto.hmac(decode(permit_mac,'hex'),k,'sha256') IS DISTINCT FROM nx_transfer_crypto.hmac(expected,k,'sha256') THEN RAISE EXCEPTION 'TRANSFER_V10_AUTHORIZATION_DENIED'; END IF;
 jid:=(args->>1)::uuid;rid:=(args->>2)::uuid;b:=args->3;p:=args->4;cid:=(args->>5)::uuid;leasehash:=args->>6;outcome:=args->>7;receipt:=args->8;commit_data:=args->9;
 SELECT * INTO STRICT j FROM transfer_authority.jobs WHERE authority_id=aid AND id=jid FOR UPDATE;
 SELECT * INTO STRICT c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid FOR UPDATE;
 off:=(p->>'offset')::bigint;len:=(p->>'length')::bigint;kind:=p->>'kind';
 IF outcome IS NULL OR kind IS NULL OR leasehash IS NULL THEN RAISE EXCEPTION 'TRANSFER_V10_ORIGINAL_DENIED'; END IF;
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
 DELETE FROM transfer_authority.primary_mutation_challenges WHERE backend_pid=q.backend_pid AND xid=q.xid;
 RETURN true;
END $$;
 OR
    v->>'signedTerminalSha256' IS NULL OR
    v->>'signedTerminalSha256' !~ '^[a-f0-9]{64} OR v->>'headSequence' IS DISTINCT FROM a.lifecycle_sequence OR v->>'headHash' IS DISTINCT FROM a.lifecycle_head OR now_ms<(v->>'issuedAtMs')::bigint THEN RAISE EXCEPTION 'TRANSFER_V10_ANCHOR_DENIED'; END IF;
 SELECT secret INTO STRICT k FROM transfer_authority.primary_mutation_keys WHERE authority_id=aid AND store_id=a.lifecycle_store_id;
 expected:=nx_transfer_crypto.hmac(convert_to('permit:'||challenge_text,'UTF8'),k,'sha256');
 -- Compare keyed digests rather than the raw secret-derived MAC.
 IF nx_transfer_crypto.hmac(decode(permit_mac,'hex'),k,'sha256') IS DISTINCT FROM nx_transfer_crypto.hmac(expected,k,'sha256') THEN RAISE EXCEPTION 'TRANSFER_V10_AUTHORIZATION_DENIED'; END IF;
 jid:=(args->>1)::uuid;rid:=(args->>2)::uuid;b:=args->3;p:=args->4;cid:=(args->>5)::uuid;leasehash:=args->>6;outcome:=args->>7;receipt:=args->8;commit_data:=args->9;
 SELECT * INTO STRICT j FROM transfer_authority.jobs WHERE authority_id=aid AND id=jid FOR UPDATE;
 SELECT * INTO STRICT c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid FOR UPDATE;
 off:=(p->>'offset')::bigint;len:=(p->>'length')::bigint;kind:=p->>'kind';
 IF outcome IS NULL OR kind IS NULL OR leasehash IS NULL THEN RAISE EXCEPTION 'TRANSFER_V10_ORIGINAL_DENIED'; END IF;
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
 DELETE FROM transfer_authority.primary_mutation_challenges WHERE backend_pid=q.backend_pid AND xid=q.xid;
 RETURN true;
END $$;

 THEN RAISE EXCEPTION 'TRANSFER_V11_PROOF_OR_TRANSACTION_DENIED'; END IF;
 IF q.authority_id<>aid OR v->>'storeId' IS DISTINCT FROM a.lifecycle_store_id::text OR v->>'headSequence' IS DISTINCT FROM a.lifecycle_sequence OR v->>'headHash' IS DISTINCT FROM a.lifecycle_head OR now_ms<(v->>'issuedAtMs')::bigint THEN RAISE EXCEPTION 'TRANSFER_V10_ANCHOR_DENIED'; END IF;
 SELECT secret INTO STRICT k FROM transfer_authority.primary_mutation_keys WHERE authority_id=aid AND store_id=a.lifecycle_store_id;
 expected:=nx_transfer_crypto.hmac(convert_to('permit:'||challenge_text,'UTF8'),k,'sha256');
 -- Compare keyed digests rather than the raw secret-derived MAC.
 IF nx_transfer_crypto.hmac(decode(permit_mac,'hex'),k,'sha256') IS DISTINCT FROM nx_transfer_crypto.hmac(expected,k,'sha256') THEN RAISE EXCEPTION 'TRANSFER_V10_AUTHORIZATION_DENIED'; END IF;
 jid:=(args->>1)::uuid;rid:=(args->>2)::uuid;b:=args->3;p:=args->4;cid:=(args->>5)::uuid;leasehash:=args->>6;outcome:=args->>7;receipt:=args->8;commit_data:=args->9;
 SELECT * INTO STRICT j FROM transfer_authority.jobs WHERE authority_id=aid AND id=jid FOR UPDATE;
 SELECT * INTO STRICT c FROM transfer_authority.claims WHERE job_id=jid AND request_id=rid FOR UPDATE;
 off:=(p->>'offset')::bigint;len:=(p->>'length')::bigint;kind:=p->>'kind';
 IF outcome IS NULL OR kind IS NULL OR leasehash IS NULL THEN RAISE EXCEPTION 'TRANSFER_V10_ORIGINAL_DENIED'; END IF;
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
 DELETE FROM transfer_authority.primary_mutation_challenges WHERE backend_pid=q.backend_pid AND xid=q.xid;
 RETURN true;
END $$;

ALTER FUNCTION transfer_authority.stage_v11_terminal(text,text) OWNER TO nx_transfer_settlement_owner;
REVOKE ALL ON FUNCTION transfer_authority.stage_v11_terminal(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION transfer_authority.stage_v11_terminal(text,text) TO nx_transfer_settlement;
COMMIT;
