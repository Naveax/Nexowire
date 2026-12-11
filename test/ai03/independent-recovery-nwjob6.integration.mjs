// Actual same-witness PG NWJOB6 codec/persistence integration. LAB proofs only.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,randomUUID,generateKeyPairSync,sign,verify,randomBytes} from 'node:crypto';
import {readFileSync,realpathSync} from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import {PostgresLifecycleWitness} from '../../src/security/postgres-lifecycle-witness.js';
import {witnessCanonicalJson as json} from '../../src/security/recovery-provider-readback.js';
import {scheduledAgentV6ForwardSigningBytes,scheduledAgentV6ReleaseSigningBytes,scheduledAgentV6ForwardEnvelopeSha256} from '../../src/agent/windows-scheduled-v6-evidence.js';
import {PostgresMonotonicWitness} from '../../src/agent/postgres-monotonic-witness.js';
const uid=randomUUID,h=c=>c.repeat(64),sha=v=>createHash('sha256').update(v).digest('hex');
const key=()=>generateKeyPairSync('ed25519'),fk=key(),rk=key(),nk=key();
const der=k=>k.publicKey.export({type:'spki',format:'der'});
const pins={forwardSpkiBase64:der(fk).toString('base64'),forwardSpkiSha256:sha(der(fk)),releaseSpkiBase64:der(rk).toString('base64'),releaseSpkiSha256:sha(der(rk))};
const signal=()=>new AbortController().signal,genesis={sequence:'0',hash:h('0')};
test('existing NWJOB6 forward/release/terminal codec on same external witness',async()=>{
 const root=realpathSync(process.env.NX03_DISPOSABLE_ROOT??'/nonexistent');
 assert.equal(readFileSync(path.join(root,'fixture.marker'),'utf8'),'NX03_DISPOSABLE_ONLY\n');
 const ext=new pg.Pool({host:path.join(root,'external','sock'),port:55484,user:'nx_fixture_admin',database:'postgres',connectionTimeoutMillis:2000,max:8});
 let count=0;const ok=s=>{count++;console.log('NX03_NWJOB6_PASS '+s);};
 async function seed(){
  const authorityId=uid(),storeId=uid(),ownerAccountId=uid(),deviceId=uid(),deviceEpoch=uid(),sessionEpoch=uid(),directoryHead=h('a');
  const op={ownerAccountId,ownerEpoch:'1',directoryHead,deviceEpoch,sessionEpoch,delegationGeneration:'1'};
  const task={deviceId,installationId:uid(),bootEpoch:uid(),sourceCommit:'f53fb66f9de2defaeca6a7f9e4df74b5fbaef4c0',taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:h('b'),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:h('c'),launcherSha256:h('d'),helperSha256:h('e'),launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:3:4:6'};
  await ext.query("INSERT INTO witness_devices(device_id,owner_id,epoch,generation,state) VALUES($1,$2,$3,1,'active')",[deviceId,ownerAccountId,deviceEpoch]);
  await ext.query("INSERT INTO witness_delegations(device_id,owner_id,epoch,session_epoch,generation,max_seen_ms) VALUES($1,$2,$3,$4,1,0)",[deviceId,ownerAccountId,deviceEpoch,sessionEpoch]);
  await ext.query("INSERT INTO witness_lifecycle(authority_id,store_id,owner_account_id,owner_epoch,directory_head,sequence,head,state,transition_sha256) VALUES($1,$2,$3,1,$4,0,$5,'COMMITTED',$6)",[authorityId,storeId,ownerAccountId,directoryHead,genesis.hash,h('1')]);
  const proofs=new Map(),vp=new Map(),provenance=async()=>({verified:true,authorityId,validUntil:Date.now()+20000});
  const witness=new PostgresLifecycleWitness({pool:ext,authorityId,storeId,verifyProvenance:provenance,verifyTransitionLocked:async(_db,t)=>{const p=vp.get(sha(json(t)));if(!p||!verify(null,Buffer.from(json(t)),nk.publicKey,p))throw Error('LAB_V3_PROOF_DENIED');}});
  const reserve=id=>sha('fixture-r4-reservation:'+id);
  function authorize(input,wrong=false){
   const reservationSha256=wrong?h('9'):reserve(input.observed.attemptId),raw=Buffer.from(json([input,reservationSha256]));
   proofs.set(sha(json(input)),{reservationSha256,proof:sign(null,raw,nk.privateKey)});
   return input;
  }
  function verifyNative(input){
   const p=proofs.get(sha(json(input)));if(!p||!verify(null,Buffer.from(json([input,p.reservationSha256])),nk.publicKey,p.proof))throw Error('LAB_NATIVE_PROOF_DENIED');
   return {reservationSha256:p.reservationSha256,nativeEvidenceSha256:sha(p.proof)};
  }
  const native={
   verifyForwardLocked:async(_db,input)=>verifyNative(input),
   verifyReleaseLocked:async(_db,input)=>verifyNative(input),
   verifyTerminalLocked:async(_db,row,settlement,proof)=>{
    if(!verify(null,Buffer.from(json([row.attempt_id,settlement])),nk.publicKey,proof))throw Error('LAB_TERMINAL_PROOF_DENIED');
    return {...op,terminalEvidenceSha256:settlement.terminalEvidenceSha256};
   }
  };
  const provider=witness.bindScheduledV6({...op,task,pins},native);
  function forward(generation=1,overrides={},expired=false){
   const b={...task,attemptId:uid(),fenceGeneration:generation,fenceSha256:h('f'),...overrides},now=Date.now();
   const payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding:b,issuedAtMs:now-(expired?1000:5),expiresAtMs:now+(expired?-1:60000)};
   return authorize({observed:b,forwardEnvelope:{payload,signature:sign(null,scheduledAgentV6ForwardSigningBytes(payload),fk.privateKey).toString('base64url')}});
  }
  function release(f,expired=false){
   const assignment={rootPid:123,rootCreationFiletime:'134000000000000001',guardianPid:124,guardianCreationFiletime:'134000000000000000',sessionId:0},now=Date.now();
   const payload={kind:'nexowire.scheduled-agent-v6.release.v1',binding:f.observed,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(f.forwardEnvelope),issuedAtMs:now-(expired?1000:0),expiresAtMs:now+(expired?-1:10000)};
   return authorize({...f,observedAssignment:assignment,releaseEnvelope:{payload,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(payload),rk.privateKey).toString('base64url')}});
  }
  const rows=async()=>(await ext.query('SELECT * FROM witness_scheduled_v6_uses WHERE authority_id=$1 ORDER BY forward_sequence',[authorityId])).rows;
  const settlement=(f,outcome='NO_EFFECT')=>({reservationSha256:reserve(f.observed.attemptId),outcome,terminalEvidenceSha256:h('8')});
  const terminalProof=(f,s)=>sign(null,Buffer.from(json([f.observed.attemptId,s])),nk.privateKey);
  const finish=(f,s)=>provider.settleTerminal(f.observed.attemptId,s,terminalProof(f,s),signal());
  async function wire(action,t){
   const read=action==='READBACK',req={authorityId,storeId,action,nonce:randomBytes(32).toString('hex'),domain:read?'nexowire.lifecycle.witness.readback.v1':'nexowire.lifecycle.witness.transition.v1',...(read?{}:{transition:t,transitionSha256:sha(json(['nexowire.lifecycle.pending.v1',t]))})};
   return witness.exchange(Buffer.from(json(req)),h('2'),signal());
  }
  function v3(){
   const scope={authorityId,storeId,ownerAccountId,ownerEpoch:'1',directoryHead,deviceId,installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch,generation:'1',purpose:'rollback',transactionSha256:sha(uid()),authorizationId:uid(),attemptId:uid(),requestId:uid(),challenge:h('b'),requestSha256:h('c'),bindingSha256:h('d'),envelopeSha256:h('e'),signerSpkiSha256:sha(der(nk)),deadlineMs:Date.now()+25000};
   const leaseId=uid(),sequence='1',t={kind:'CONSUME',scope,leaseId,previous:genesis,next:{sequence,hash:sha(json(['nexowire.lifecycle.transition.v1',genesis.sequence,genesis.hash,sequence,['CONSUME',scope,leaseId]]))}};
   vp.set(sha(json(t)),sign(null,Buffer.from(json(t)),nk.privateKey));return t;
  }
  return {authorityId,deviceId,deviceEpoch,ownerAccountId,op,task,provider,forward,release,authorize,rows,settlement,terminalProof,finish,wire,v3,provenance};
 }
 try{
  const a=await seed(),f=a.forward(),receipt=await a.provider.consumeForward(f,signal());
  assert.equal(receipt.forwardConsumed,true);assert.equal(receipt.activationAuthorized,false);assert.equal(receipt.releaseAuthorized,false);
  assert.equal((await a.rows())[0].state,'FORWARD_CONSUMED');await assert.rejects(a.provider.consumeForward(f,signal()));ok('durable forward burn, no effect, duplicate denied');
  await assert.rejects(a.wire('READBACK'),/SCHEDULED_OPERATION_UNRESOLVED/);
  await assert.rejects(a.wire('PREPARE_PENDING',a.v3()),/SCHEDULED_OPERATION_UNRESOLVED/);
  await assert.rejects(a.provider.consumeForward(a.forward(2),signal()),/UNRESOLVED/);ok('unresolved scheduled operation excludes V3 and another generation');
  const r=a.release(f);
  await assert.rejects(a.provider.consumeRelease({...r,observedAssignment:{...r.observedAssignment,rootPid:999}},signal()));
  a.authorize(r,true);await assert.rejects(a.provider.consumeRelease(r,signal()),/RESERVATION_DIVERGED/);
  a.authorize(r);assert.equal((await a.rows())[0].state,'FORWARD_CONSUMED');ok('release assignment and original reservation mismatch denied');
  const rr=await a.provider.consumeRelease(r,signal());assert.equal(rr.releaseConsumed,true);assert.equal(rr.releaseAuthorized,false);
  await assert.rejects(a.provider.consumeRelease(r,signal()));assert.equal((await a.rows())[0].state,'RELEASE_CONSUMED');ok('exact signed release consumed once, no native authorization');
  const s=a.settlement(f,'APPLIED');await assert.rejects(a.provider.settleTerminal(f.observed.attemptId,s,Buffer.alloc(64),signal()),/LAB_TERMINAL_PROOF_DENIED/);
  await a.finish(f,s);const row=(await a.rows())[0];assert.equal(row.state,'TERMINAL');
  assert.ok(BigInt(row.forward_sequence)<BigInt(row.release_sequence)&&BigInt(row.release_sequence)<BigInt(row.terminal_sequence));
  await assert.rejects(a.finish(f,s));assert.equal((await a.wire('READBACK')).snapshot.state,'COMMITTED');ok('authenticated terminal settles once, shared monotonic clock, V3 readback resumes');
  await assert.rejects(a.provider.consumeForward(a.forward(1),signal()),/FENCE_REPLAY/);
  const f2=a.forward(2),f3=a.forward(2);const winners=await Promise.allSettled([a.provider.consumeForward(f2,signal()),a.provider.consumeForward(f3,signal())]);
  assert.equal(winners.filter(x=>x.status==='fulfilled').length,1);
  const won=winners[0].status==='fulfilled'?f2:f3;
  await assert.rejects(a.finish(won,a.settlement(won,'APPLIED')),/TERMINAL_ORIGINAL_DENIED/);
  await a.finish(won,a.settlement(won));ok('generation race one winner; no APPLIED before release');
  const b=await seed(),bf=b.forward();await b.provider.consumeForward(bf,signal());
  const intent={kind:'freeze',authorityId:b.authorityId,deviceId:b.deviceId,ownerId:b.ownerAccountId,epoch:b.deviceEpoch};
  const mono=new PostgresMonotonicWitness({pool:ext,authorityId:b.authorityId,resolvePrincipal:async()=>undefined,verifyProvenance:b.provenance,verifyOperatorApproval:async(i,p)=>verify(null,Buffer.from(json(i)),nk.publicKey,Buffer.from(p,'base64url'))});
  await mono.freezeDevice(b.deviceId,b.deviceEpoch,b.ownerAccountId,sign(null,Buffer.from(json(intent)),nk.privateKey).toString('base64url'));
  await assert.rejects(b.provider.consumeRelease(b.release(bf),signal()),/OWNER_GENERATION_DENIED/);
  assert.equal((await b.rows())[0].state,'FORWARD_CONSUMED');await b.finish(bf,b.settlement(bf));ok('existing revoke fence blocks release; explicit NO_EFFECT terminal only');
  const c=await seed();await assert.rejects(c.provider.consumeForward(c.forward(1,{},true),signal()),/EXPIRED/);
  await assert.rejects(c.provider.consumeForward(c.forward(1,{installationId:uid()}),signal()),/REGISTERED_TASK/);
  assert.equal((await c.rows()).length,0);const cf=c.forward();await c.provider.consumeForward(cf,signal());
  await assert.rejects(c.provider.consumeRelease(c.release(cf,true),signal()),/EXPIRED/);assert.equal((await c.rows())[0].state,'FORWARD_CONSUMED');ok('expiry and registered installation denial; original pending retained');
  const d=await seed();await d.wire('PREPARE_PENDING',d.v3());await assert.rejects(d.provider.consumeForward(d.forward(),signal()),/RECOVERY_WITNESS_OCCUPIED/);assert.equal((await d.rows()).length,0);ok('reverse V3 pending excludes NWJOB6 forward');
  assert.equal(count,9);console.log('NX03_NWJOB6_CASES 9 PASS; FIXTURE_NATIVE_EVIDENCE_ONLY; PRODUCTION_PROVIDER_NOT_PROVISIONED');
 }finally{await ext.end();}
});
