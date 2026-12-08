import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import pg from 'pg';
import {composeHelperSelectionRevokeDrain} from '../../src/security/protected-helper-services-startup.js';
import {helperEvidenceRequiredFacts} from '../../src/security/signed-helper-selection-evidence.js';
import {createProtectedNativeDrainVerifier} from '../../src/agent/protected-native-completion-reader.js';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';

const enabled=process.env.NX_AI05_DRAIN_CONTINUITY_LAB==='1'&&process.env.GITHUB_ACTIONS==='true'&&process.env.RUNNER_ENVIRONMENT==='github-hosted';
const {Pool}=pg,uid=randomUUID,sha=v=>createHash('sha256').update(v).digest('hex');

test('real restricted PG drain rechecks original grant selection and lease after independent signed LAB readback',{skip:!enabled,timeout:30000},async t=>{
 const config={host:'127.0.0.1',port:Number(process.env.NEXOWIRE_HELPER_SELECTION_PG_PORT),database:'nexowire_helper_ci',password:'fixture-only-not-production',connectionTimeoutMillis:3000,max:4};
 const admin=new Pool({...config,user:'nexowire_helper_ci'});
 const reader=new Pool({...config,user:'nx_ai05_drain_reader'});
 t.after(async()=>{await reader.end();await admin.end();});
 for(const name of ['core-broker-dispatch-authority.sql','helper-selection-authority.sql'])await admin.query(readFileSync(new URL('../../sql/'+name,import.meta.url),'utf8'));
 await admin.query("CREATE ROLE nx_ai05_drain_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'fixture-only-not-production'; GRANT USAGE ON SCHEMA core_dispatch,helper_selection TO nx_ai05_drain_reader; GRANT SELECT ON core_dispatch.grants,helper_selection.selections,helper_selection.leases TO nx_ai05_drain_reader");
 const scope={authorityId:uid(),deviceId:uid(),ownerId:uid(),deviceEpoch:uid(),sessionEpoch:uid(),ownerEpoch:1,generation:7,brokerId:uid()};
 const args=[scope.authorityId,scope.deviceId,scope.ownerId,scope.deviceEpoch,scope.sessionEpoch,scope.ownerEpoch,scope.generation,scope.brokerId];
 const revision=uid(),lease=uid();
 await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,$2)',[scope.authorityId,Date.now()]);
 await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state,core_enabled) VALUES($1,$2,$3,$4,$5,$6,$7+1,$8,'REVOKING',false)",args);
 await admin.query('INSERT INTO helper_selection.selections(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[...args,revision]);
 await admin.query("INSERT INTO helper_selection.leases(id,request_id,authority_id,device_id,kind,request_hash,expected_revision,state) VALUES($1,$2,$3,$4,'RUNTIME',$5,$6,'ACTIVE')",[lease,uid(),scope.authorityId,scope.deviceId,sha('LAB request'),revision]);
 const req={ownerId:scope.ownerId,deviceId:scope.deviceId,deviceEpoch:scope.deviceEpoch,sessionEpoch:scope.sessionEpoch,expectedGeneration:scope.generation,signedOwnerApproval:'fixture-only-owner-approval'};
 const helper=generateKeyPairSync('ed25519'),native=generateKeyPairSync('ed25519'),clock=createRecoveryRuntimeClock();
 const pem=k=>k.publicKey.export({type:'spki',format:'pem'}).toString();
 let fault='none',nativeCalls=0,helperCalls=0;
 // Existing verifier, distinct disposable signed domains. These are LAB
 // observer proofs, not actual OS drain or production permanent fencing.
 const signedNative=createProtectedNativeDrainVerifier({authorityId:scope.authorityId,observerPublicKeyPem:pem(native),clock,
   async readback(w,nonce){
    nativeCalls++;
    const payload=Buffer.from(JSON.stringify({version:1,kind:'core_native_drain_readback_v1',authorityId:scope.authorityId,nonce,ownerId:w.ownerId,deviceId:w.deviceId,deviceEpoch:w.deviceEpoch,sessionEpoch:w.sessionEpoch,previousGeneration:w.expectedGeneration,generation:w.expectedGeneration+1,ownerApprovalSha256:sha(w.signedOwnerApproval),permanentFence:true,pendingNativeEffects:0,outcome:'TERMINAL_DRAINED',evidenceSha256:sha('LAB OS proof'),observedAtMs:clock.now()}));
    return {payload:payload.toString('base64url'),signature:sign(null,payload,native.privateKey).toString('base64url')};
   }});
 const drain=composeHelperSelectionRevokeDrain({pool:reader,scope,nativeEvidence:{observerPublicKeyPem:pem(helper),clock,
   async requestProof(challenge,request){
    helperCalls++;const observedAt=clock.now();
    const payload=JSON.stringify({...challenge,accepted:true,facts:helperEvidenceRequiredFacts(request.phase),observedAt,expiresAt:observedAt+2000});
    return {payload,proof:sign(null,Buffer.from(payload,'utf8'),helper.privateKey).toString('base64url')};
   }},async verifyExistingNativeDrain(w,signal){
    if(await signedNative(w,signal)!==true)return false;
    // Simulate out-of-band privileged DB drift (not a permitted owner
    // mutation). The restricted production observer never writes rows.
    if(fault==='selection')await admin.query('UPDATE helper_selection.selections SET revision=$1 WHERE authority_id=$2 AND device_id=$3',[uid(),scope.authorityId,scope.deviceId]);
    if(fault==='lease')await admin.query("UPDATE helper_selection.leases SET state='RELEASED' WHERE id=$1",[lease]);
    return true;
   }});
 const lock=await admin.connect();
 try{
  await lock.query('BEGIN');
  await lock.query('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[scope.authorityId]);
  assert.equal(await drain(req),true);assert.equal(nativeCalls,1);assert.equal(helperCalls,1);
  fault='selection';assert.equal(await drain(req),false);
  await admin.query('UPDATE helper_selection.selections SET revision=$1 WHERE authority_id=$2 AND device_id=$3',[revision,scope.authorityId,scope.deviceId]);
  fault='lease';assert.equal(await drain(req),false);
  const before=nativeCalls;
  await admin.query('UPDATE core_dispatch.grants SET core_enabled=true WHERE authority_id=$1 AND device_id=$2',[scope.authorityId,scope.deviceId]);
  assert.equal(await drain(req),false);assert.equal(nativeCalls,before);
  assert.equal((await admin.query('SELECT state FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2',[scope.authorityId,scope.deviceId])).rows[0].state,'REVOKING');
  assert.equal((await admin.query('SELECT state FROM helper_selection.leases WHERE id=$1',[lease])).rows[0].state,'RELEASED');
  t.diagnostic('Actual PG read-only connection, original authority lock, signed LAB proofs; selection/lease drift and still-enabled grant denied');
 }finally{await lock.query('ROLLBACK');lock.release();}
});
