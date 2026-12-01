import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,randomUUID} from 'node:crypto';
import {PostgresProtectedTransferAuthority} from '../../src/security/postgres-protected-transfer-authority.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import type {DispatchStorePool} from '../../src/agent/postgres-broker-dispatch-authority.js';

function fixture(proofs:readonly boolean[],state='UNANCHORED'){
 const authorityId=randomUUID(),ownerId=randomUUID(),sourceDeviceId=randomUUID(),targetDeviceId=randomUUID();
 const scope={ownerId,sourceDeviceId,targetDeviceId,projectId:'fixture'};
 const k=generateKeyPairSync('ed25519'),pub=k.publicKey.export({type:'spki',format:'pem'}).toString();
 const witness=new ProtectedRecoveryWitnessReadback({authorityId,storeId:randomUUID(),endpoint:'https://127.0.0.1:1/v1/lifecycle/readback',
  caPem:'-----BEGIN CERTIFICATE-----',clientCertificatePem:'-----BEGIN CERTIFICATE-----',clientKeyPem:'-----BEGIN PRIVATE KEY-----',
  serverSpkiSha256:'1'.repeat(64),witnessPublicKeyPem:pub,witnessSpkiSha256:createHash('sha256').update(k.publicKey.export({type:'spki',format:'der'})).digest('hex'),recoveryAckSpkiSha256:'2'.repeat(64)});
 let calls=0,connections=0;const log:string[]=[],signals:AbortSignal[]=[];
 // Synthetic readback and SQL, never actual witness authorization or PG.
 Object.defineProperty(witness,'current',{value:async()=>{log.push('witness');return {state};}});
 const epoch=randomUUID(),session=randomUUID(),clock=Date.now();
 const grant={state:'ACTIVE',expires_ms:clock+60000,source_device_epoch:epoch,source_session_epoch:session,source_owner_epoch:1,source_generation:1,target_device_epoch:epoch,target_session_epoch:session,target_owner_epoch:1,target_generation:1,target_public_key_pem:pub};
 const anchor={lifecycle_store_id:null,lifecycle_sequence:null,lifecycle_head:null};
 const pool:DispatchStorePool={async connect(){connections++;log.push('connect');return {
  async query(sql){
   if(sql.includes("current_setting('fsync')"))return {rows:[{fsync:'on',full_page_writes:'on',recovery:false,elevated:false,ddl:false,grant_write:false,erase:false,owns:false}]};
   if(sql.includes('to_jsonb(a)')){log.push('lock');return {rows:[{max_seen_ms:clock-1000,authority_row:anchor}]};}
   if(sql.includes('lifecycle_store_id')&&sql.includes('FOR UPDATE'))return {rows:[anchor]};
   if(sql.includes('clock_timestamp()'))return {rows:[{ms:clock}]};
   if(sql.includes('FROM transfer_authority.grants')){log.push('grant');return {rows:[grant]};}
   if(sql.includes('FROM core_dispatch.grants'))return {rows:[{state:'ACTIVE',owner_id:ownerId,device_epoch:epoch,session_epoch:session,owner_epoch:1,generation:1}]};
   if(sql.startsWith('UPDATE'))log.push('update');
   if(sql==='COMMIT'||sql==='ROLLBACK')log.push(sql);
   return {rows:[]};
  },release(destroy){log.push('release:'+destroy);}
 };}};
 const backend=new PostgresProtectedTransferAuthority({authorityId,pool,recoveryWitness:witness,
  async verifyProvenance(signal){assert.ok(signal instanceof AbortSignal);assert.equal(signal.aborted,false);signals.push(signal);log.push('provenance'+(++calls));return {verified:proofs[calls-1]===true,authorityId,validUntil:Date.now()+30000};},
  async observeNativeIntent(){assert.fail('unexpected effect observer');},async readNativeReceipt(){assert.fail('unexpected receipt observer');}});
 return {backend,scope,log,signals,connections:()=>connections};
}
test('invalid provenance preflight denies without connection, including configured V3 witness',async()=>{
 const f=fixture([false]);await assert.rejects(f.backend.assertGrant(f.scope),/TRANSFER_PG_PROVENANCE_UNVERIFIED/);
 assert.equal(f.connections(),0);assert.deepEqual(f.log,['provenance1']);
});
test('preflight cannot substitute for fresh locked provenance',async()=>{
 const f=fixture([true,false]);await assert.rejects(f.backend.assertGrant(f.scope),/TRANSFER_PG_PROVENANCE_UNVERIFIED/);
 assert.deepEqual(f.log,['provenance1','connect','lock','witness','provenance2','ROLLBACK','release:false']);
});
test('valid preflight cannot bypass pending witness',async()=>{
 const f=fixture([true,true],'PENDING');await assert.rejects(f.backend.assertGrant(f.scope),/LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED/);
 assert.deepEqual(f.log,['provenance1','connect','lock','witness','ROLLBACK','release:false']);
});
test('fresh precommit provenance denial rolls back even after grant read',async()=>{
 const f=fixture([true,true,false]);await assert.rejects(f.backend.assertGrant(f.scope),/TRANSFER_PG_PROVENANCE_UNVERIFIED/);
 assert.deepEqual(f.log,['provenance1','connect','lock','witness','provenance2','grant','provenance3','ROLLBACK','release:false']);
});
test('read-only grant status uses three fresh provenance calls and two witness checks',async()=>{
 const f=fixture([true,true,true]);await f.backend.assertGrant(f.scope);
 assert.deepEqual(f.log,['provenance1','connect','lock','witness','provenance2','grant','provenance3','witness','update','COMMIT','release:false']);
 assert.equal(new Set(f.signals).size,3);assert.ok(f.signals.every(s=>s.aborted));
});
