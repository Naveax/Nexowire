// Actual AI03 V11 PostgreSQL readback regression on two disposable
// clusters. No Windows native execution in this Linux-specific control.
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync,realpathSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
import pg from 'pg';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.ts';
import {OriginalTerminalContinuation} from '../../src/security/original-terminal-continuation.ts';
import {bindFreshPrimaryTerminalReadback} from '../../src/security/fresh-primary-terminal-readback.ts';
import {createV11PgFixture} from './v11-pg-fixture.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x!==null&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const clock=createRecoveryRuntimeClock(),root=realpathSync(process.env.NX03_DISPOSABLE_ROOT??'/nonexistent');
assert.equal(readFileSync(path.join(root,'fixture.marker'),'utf8'),'NX03_DISPOSABLE_ONLY\n');
const cfg=(cluster,user='nx_fixture_admin',database='postgres')=>({host:path.join(root,cluster,'sock'),port:cluster==='external'?55484:55483,user,database,connectionTimeoutMillis:2000,max:4});
const sig=()=>new AbortController().signal;
const pgArgs=['-h',path.join(root,'primary','sock'),'-p','55483','-U','nx_fixture_admin','-w'];
let markers=0;const ok=name=>{markers++;console.log('NX11_PG_PASS '+name);};
for(const scenario of ['positive','restore']){
 const x=await createV11PgFixture(clock,cfg);let restored;
 try{
  await x.reserve();
  const snapshot=path.join(root,'before-'+x.p.requestId+'.dump');
  if(scenario==='restore')execFileSync('pg_dump',[...pgArgs,'-Fc','-f',snapshot,'postgres'],{stdio:'inherit',timeout:60000});
  const o=x.o,b=x.b,p=x.p,producer={handle:'123',pid:456,creation100ns:'789',session:0,volumeSerial:'1',fileId:'a'.repeat(32)},identity=sha(canon(producer)),sessionBinding=sha(randomBytes(32));
  const material=x.publicationMaterial(identity),proofSha=sha(material.terminalProof),terminalSha=sha(canon(material.terminal));
  const input={requestId:p.requestId,nativeOperationSha256:o.nativeOperationSha256,signedTerminalSha256:proofSha,nativeOwnerSha256:o.nativeOwnerSha256,installationId:o.installationId,
    stageIdentitySha256:o.target.stageIdentitySha256,nativeReceiptIdentitySha256:identity,receiptBytesSha256:sha(material.receiptBytes)};
  const e={original:o,sessionBinding,bindingSha256:sha(canon(b)),intentSha256:sha(canon(p)),producerSha256:identity,nativeReceiptIdentitySha256:identity,
    terminalSignerPublicKeyPem:x.terminalSigner.publicKeyPem,terminalSignerSpkiSha256:x.terminalSigner.spkiSha256};
  const request=step=>canon({domain:'nexowire.transfer.original-receipt.v1',step,operationSha256:o.nativeOperationSha256,sessionBinding,bindingSha256:e.bindingSha256,intentSha256:e.intentSha256,
    nonce:sha(randomBytes(32)),producer,receiptBytes:material.receiptBytes.length,receiptBytesSha256:input.receiptBytesSha256,receiptLimit:8192});
  const adopt=request('ADOPT'),finish=request('FINISH');let active=x.settlementPool,prepares=0,settlements=0,observations=0,dispatched=0,unknown=false;
  const observer=bindFreshPrimaryTerminalReadback({connect:()=>active.connect()},{async verifyTerminalForNativeOwner(...args){observations++;return x.provider.verifyTerminalForNativeOwner(...args);}},clock);
  const term=new OriginalTerminalContinuation(e,{async prepareTerminal(...args){prepares++;return x.provider.prepareTerminal(...args);},
    async settlePrimary(...args){settlements++;return x.provider.settlePrimary(...args);},withFreshTerminalForNativeOwner:observer.withFreshTerminalForNativeOwner},
    {assertLive(){if(unknown)throw Error('UNKNOWN');},async prepared(){return material;},retainUnknown(){unknown=true;}},clock);
  await term.settleWhileHeld(adopt,proofSha,sig(),()=>{});
  assert.equal(prepares,1);assert.equal(settlements,1);assert.equal(x.issuedPermits.length,1);
  assert.equal((await x.rows()).job.state,'COMPLETE');assert.equal((await x.rows()).claim.state,'APPLIED');assert.equal((await x.f.uses())[0].state,'TERMINAL');
  await assert.rejects(x.provider.verifyTerminalForNativeOwner(input,material.terminalProof,sig()));
  ok('valid_format_confirmation_substitution_'+scenario);
  if(scenario==='positive'){
   const fresh={original:o,input,terminalSha256:terminalSha,receiptBytes:material.receiptBytes,terminalProof:material.terminalProof,confirmationProof:material.confirmationProof};
   for(let i=0;i<2;i++)await observer.withFreshTerminalForNativeOwner(fresh,sig(),async()=>null);
   assert.equal(observations,4);ok('repeated_fresh_readonly_observation');
   const result=await term.dispatchFinish(finish,proofSha,sig(),()=>{},async proof=>{
     dispatched++;assert.deepEqual(proof,material.terminalProof);
     // Real second PostgreSQL connection must not obtain job lock while
     // native dispatch continuation is active under the primary fence.
     const db=await x.admin.connect();try{
       await db.query('BEGIN');await assert.rejects(db.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE NOWAIT',[b.id]),e=>e.code==='55P03');
     }finally{await db.query('ROLLBACK');db.release();}
     return 'LOCAL_CUSTODY_FIXTURE';
   });
   assert.equal(result,'LOCAL_CUSTODY_FIXTURE');assert.equal(dispatched,1);assert.equal(observations,6);ok('actual_primary_lock_held_through_dispatch_callback');
   await assert.rejects(term.dispatchFinish(finish,proofSha,sig(),()=>{},async()=>{dispatched++;}));
   assert.equal(dispatched,1);assert(unknown);ok('finish_replay_denied');
  }else{
   const db='nx_restore_'+p.requestId.replaceAll('-','');await x.admin.query('CREATE DATABASE '+db);
   execFileSync('pg_restore',[...pgArgs,'--exit-on-error','-d',db,snapshot],{stdio:'inherit',timeout:60000});
   restored=new pg.Pool(cfg('primary','nx_fixture_transfer_settle',db));active=restored;
   const old=(await restored.query('SELECT * FROM transfer_authority.lock_v8_original($1,$2,$3)',[o.target.scope.authorityId,b.id,p.requestId])).rows[0];
   assert.equal(old.job.state,'ACTIVE');assert.equal(old.claim.state,'ACTIVE');
   assert.equal((await x.provider.verifyTerminalForNativeOwner(input,material.confirmationProof,sig())).status,'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY');
   ok('external_only_observation_still_matches_restored_primary');
   await assert.rejects(term.dispatchFinish(finish,proofSha,sig(),()=>{},async()=>{dispatched++;}),/NX10_TERMINAL_UNKNOWN/);
   assert(unknown);assert.equal(dispatched,0);assert.equal(observations,0);ok('actual_restored_primary_before_finish_denied');
   await assert.rejects(term.dispatchFinish(finish,proofSha,sig(),()=>{},async()=>{dispatched++;}));
   assert.equal(dispatched,0);ok('restore_sticky_unknown_no_dispatch');
  }
  assert.equal(prepares,1);assert.equal(settlements,1);assert.equal(x.issuedPermits.length,1);assert.equal((await x.f.uses())[0].state,'TERMINAL');
  ok('single_actual_settlement_'+scenario);
 }finally{if(restored)await restored.end();await x.close();}
}
assert.equal(markers,10);console.log('NX11_PG_TOTAL '+markers);
