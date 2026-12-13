// Actual issuer + exact AI01 terminal continuation, one original descriptor.
// The independent provider and C dispatch are synthetic here; no PostgreSQL
// or production native authority acceptance. Windows executes the real addon.
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,verify} from 'node:crypto';
import {openSync,closeSync,writeSync,readSync,fstatSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createSingleProtectedReceiptTerminalChain} from '../../src/security/original-receipt-dispatch-boundary.js';
import {VerifiedOriginalReceiptHostSession,originalReceiptV1Bytes} from '../../src/agent/original-receipt-host-session.js';
import {createProtectedOriginalReceiptWriter} from '../../src/agent/protected-original-receipt-factory.js';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';
import {bindFreshPrimaryTerminalReadback} from '../../src/security/fresh-primary-terminal-readback.js';
const sha=v=>createHash('sha256').update(v).digest('hex');
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x!==null&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const h=c=>c.repeat(64),pem=k=>k.export({type:'spki',format:'pem'}).toString(),pin=k=>sha(k.export({type:'spki',format:'der'}));
const sig=()=>new AbortController().signal;
export const cases=['success','finish_before_settlement','lost_capture','lost_adopt','lost_finish','duplicate_settlement','ambiguous_commit','restore_after_confirm','wrong_confirmation','wrong_signed_proof','late_finish','peer_loss_after_adopt','missing_fresh_provider','settlement_race','aborted_settlement','prepare_rejected','readback_denied','readback_authority_bit','native_dispatch_failure','receipt_tampered_after_confirm','readback_exception','callback_omitted','callback_replayed','post_dispatch_failure','callback_late','callback_parallel','readback_release_bit','readback_post_digest','readback_primary_anchor','readback_bridge_success'];
export async function exercise(mode,addon,clockConfig){
 const clock=createRecoveryRuntimeClock(clockConfig),root=mkdtempSync(path.join(tmpdir(),'nx07-single-')),file=path.join(root,'receipt');
 const ack=generateKeyPairSync('ed25519'),independent=generateKeyPairSync('ed25519'),terminalKey=generateKeyPairSync('ed25519'),receiptKey=generateKeyPairSync('ed25519');
 const b=Object.freeze({ownerId:randomUUID(),projectId:'v11-lab',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id:randomUUID(),sourcePath:'source',targetPath:'target',stagePath:'stage',sha256:h('a'),size:7});
 const p=Object.freeze({kind:'publish',requestId:randomUUID(),sha256:b.sha256,epoch:1,offset:7,length:0,dispatched:true});
 const fields={jobId:b.id,requestId:p.requestId,epoch:1,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:7,sha256:b.sha256};
 const r=Object.freeze({...fields,proof:sign(null,canon(fields),receiptKey.privateKey).toString('base64url')});
 const receipt=originalReceiptV1Bytes(r),digest=sha(receipt),pubBytes=canon(['fixture-publication',p.requestId,digest]);
 const publication={payload:pubBytes.toString('base64url'),signature:sign(null,pubBytes,independent.privateKey).toString('base64url')};
 const head={sequence:'1',hash:h('c')},scope={authorityId:randomUUID(),storeId:randomUUID(),head},lease={epoch:1,token:'disposable-fixture-token'},claim={claimId:randomUUID(),intentSha256:h('d'),jobId:b.id,requestId:p.requestId,epoch:1};
 const o={operation:{intentSha256:h('b'),operationId:p.requestId,head},nativeOperationSha256:h('1'),nativeOwnerSha256:h('3'),installationId:randomUUID(),reservationSha256:h('6'),target:{binding:b,intent:p,stageIdentitySha256:h('4'),scope,lease,claim}};
 const e={operationSha256:o.nativeOperationSha256,sessionBinding:h('2'),bindingSha256:sha(canon(b)),intentSha256:sha(canon(p)),signerPublicKeyPem:pem(ack.publicKey),signerSpkiSha256:pin(ack.publicKey),providerPublicKeyPem:pem(independent.publicKey),providerSpkiSha256:pin(independent.publicKey)};
 const semantic={outcome:'APPLIED',reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,receiptBytesSha256:digest,receiptSemanticSha256:sha(Buffer.from(JSON.stringify(Object.values(r)))),publicationEvidenceSha256:sha(pubBytes),nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256,nativeReceiptIdentitySha256:h('5'),stageIdentitySha256:o.target.stageIdentitySha256};
 const proof=sign(null,canon(semantic),terminalKey.privateKey),proofSha=sha(proof),t={...semantic,signedTerminalSha256:proofSha},tsha=sha(canon(t));
 const confirmation=sign(null,canon(['CONFIRM',t]),terminalKey.privateKey);
 const wrongConfirmation=sign(null,canon(['CONFIRM',{...t,reservationSha256:h('7')}]),terminalKey.privateKey);
 const wrongProof=sign(null,canon({...semantic,nativeOperationSha256:h('8')}),terminalKey.privateKey);
 let lateAction,fd,rawIdentity,identity,issuer,writer,closed=0,unknown=0,retained=0,peer=true,phase='pending',prepares=0,settles=0,reads=0,events=[];
 let callbacks=0,dispatchAttempts=0,finishAcks=0,bridgeError=null,externalReads=0;
 const bridgeModes=['readback_denied','readback_authority_bit','readback_release_bit','readback_post_digest','readback_primary_anchor','readback_bridge_success'];
 const bridgeMode=bridgeModes.includes(mode),positive=['success','readback_bridge_success'].includes(mode);
 const inspected=[],transactions=[];
 // Exact AI01 readback validator under test. Only the database connection and
 // external response are fixtures; no actual PG or owner-provider acceptance.
 const bridge=bindFreshPrimaryTerminalReadback({
  async connect(){transactions.push('CONNECT');let active=false;
   return {
    async query(sql,args){
     if(sql==='BEGIN'){assert.equal(active,false);active=true;transactions.push('BEGIN');return {rows:[]};}
     assert.equal(active,true);
     if(sql==='COMMIT'||sql==='ROLLBACK'){active=false;transactions.push(sql);return {rows:[]};}
     if(sql.startsWith('SET LOCAL '))return {rows:[]};
     if(sql==='SELECT * FROM transfer_authority.lock_v8_anchor($1)'){
      assert.deepEqual(args,[scope.authorityId]);return {rows:[{lifecycle_store_id:scope.storeId,lifecycle_sequence:head.sequence,lifecycle_head:mode==='readback_primary_anchor'?h('e'):head.hash}]};
     }
     if(sql==='SELECT * FROM transfer_authority.lock_v8_original($1,$2,$3)'){
      assert.deepEqual(args,[scope.authorityId,b.id,p.requestId]);
      return {rows:[{job:{id:b.id,authority_id:scope.authorityId,binding:b,state:'COMPLETE',pending_id:null,stage_created:true,epoch:1,lease_hash:sha(lease.token),confirmed_offset:p.offset,final_receipt:r,final_commit:{jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:p.requestId}},claim:{request_id:p.requestId,job_id:b.id,claim_id:claim.claimId,state:'APPLIED',epoch:1,lease_hash:sha(lease.token),intent_hash:claim.intentSha256,intent:p}}]};
     }
     throw Error('UNEXPECTED_FIXTURE_QUERY');
    },
    release(destroy){assert.equal(active,false);assert.equal(destroy,false);transactions.push('RELEASE');}
   };
  }
 },{
  async verifyTerminalForNativeOwner(input,confirm,signal){
   signal.throwIfAborted();externalReads++;
   assert.equal(input.signedTerminalSha256,proofSha);assert.deepEqual(confirm,confirmation);
   const digestWrong=mode==='readback_denied'||(mode==='readback_post_digest'&&externalReads===2);
   // Access instrumentation proves exactly which real validator predicate
   // rejected, even though the product deliberately exposes one denial code.
   return {
    status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY',
    get terminalSha256(){inspected.push('digest');return digestWrong?h('9'):tsha;},
    get effectAuthorized(){inspected.push('effect');return mode==='readback_authority_bit';},
    get releaseAuthorized(){inspected.push('release');return mode==='readback_release_bit';}
   };
  }
 },clock);
 const osLive=()=>{assert.equal(closed,0);if(addon){if(rawIdentity)addon.assertLive();}else if(fd!==undefined)assert.equal(fstatSync(fd).isFile(),true);};
 const live=()=>{osLive();if(!peer||unknown)throw Error('fixture peer/owner unavailable');};
 const producer=()=>({handle:String(identity.handle),pid:identity.pid,creation100ns:String(identity.creation100ns),session:identity.session,volumeSerial:String(identity.volumeSerial),fileId:identity.fileId});
 const native={
  assertLive:live,
  assertOriginalHeld(raw){live();const q=JSON.parse(raw);assert.deepEqual(q.producer,producer());if(q.step!=='CAPTURE'){const bytes=Buffer.alloc(receipt.length);assert.equal(fstatSync(fd).size,receipt.length);assert.equal(readSync(fd,bytes,0,bytes.length,0),bytes.length);assert.deepEqual(bytes,receipt);}},
  async evidence(raw,challenge,signal){signal.throwIfAborted();const q=JSON.parse(raw),now=clock.now();
   const payload=canon({domain:'nexowire.transfer.original-custody-evidence.v1',step:q.step,operationSha256:q.operationSha256,sessionBinding:q.sessionBinding,requestSha256:sha(raw),challenge,producerSha256:sha(canon(q.producer)),receiptBytes:q.receiptBytes,receiptBytesSha256:q.receiptBytesSha256,issuedMs:now,expiresMs:now+1500,terminalProofSha256:q.step==='FINISH'?(mode==='wrong_signed_proof'?sha(wrongProof):proofSha):null,effectAuthorized:false,releaseAuthorized:false,status:'ORIGINAL_CUSTODY_EVIDENCE'});
   return canon({payload:payload.toString('base64url'),signature:sign(null,payload,independent.privateKey).toString('base64url')});
  },
  async dispatchExact(raw,requestSha,originalProof,originalSha,signal){signal.throwIfAborted();const q=JSON.parse(raw);assert.equal(sha(raw),requestSha);
   if(q.step==='FINISH'){dispatchAttempts++;assert.equal(phase,'confirmed');assert.deepEqual(originalProof,proof);assert.equal(originalSha,proofSha);assert.ok(verify(null,canon(semantic),terminalKey.publicKey,originalProof));assert.equal(reads,1);if(mode==='native_dispatch_failure')throw Error('fixture native terminal dispatcher failed');}
   else{assert.equal(originalProof,null);assert.equal(originalSha,null);}
   events.push(q.step);return {requestSha256:requestSha,status:'LOCAL_CUSTODY_STATUS_ONLY'};
  },
  deliveryLost(){unknown++;peer=false;}
 };
 const provider={
  async prepareTerminal(original,pub,bytes,nativeId,originalProof){prepares++;events.push('PREPARE');assert.equal(phase,'pending');assert.deepEqual(original,o);assert.deepEqual(pub,publication);assert.deepEqual(bytes,receipt);assert.equal(nativeId,h('5'));assert.deepEqual(originalProof,proof);if(mode==='prepare_rejected')throw Error('fixture primary PREPARE unavailable');phase='prepared';return {status:'PENDING_TERMINAL',terminalSha256:tsha,effectAuthorized:false};},
  async settlePrimary(original,terminalSha,bytes,confirm){settles++;events.push('SETTLE');assert.equal(phase,'prepared');assert.equal(terminalSha,tsha);assert.deepEqual(confirm,confirmation);assert.deepEqual(bytes,receipt);phase='confirmed';if(mode==='ambiguous_commit')throw Error('fixture lost COMMIT reply');return {status:'PRIMARY_CONFIRMED',outcome:'APPLIED',terminalSha256:tsha,commit:{jobId:b.id,requestId:p.requestId,commitId:p.requestId,epoch:p.epoch,sha256:b.sha256},effectAuthorized:false,releaseAuthorized:false};},
  async withFreshTerminalForNativeOwner(material,signal,action){const {input,confirmationProof:confirm}=material;assert.deepEqual(material.original,o);assert.deepEqual(material.receiptBytes,receipt);assert.deepEqual(material.terminalProof,proof);assert.equal(material.terminalSha256,tsha);signal.throwIfAborted();reads++;events.push('READBACK');assert.equal(input.signedTerminalSha256,proofSha);assert.equal(input.requestId,p.requestId);assert.deepEqual(confirm,confirmation);if(phase!=='confirmed')throw Error('fixture restored primary mismatch');if(mode==='readback_exception')throw Error('fixture primary readback unavailable');const originalAction=action;action=async()=>{callbacks++;return originalAction();};if(bridgeMode){try{return await bridge.withFreshTerminalForNativeOwner(material,signal,action);}catch(error){bridgeError=error.message;throw error;}}if(mode==='callback_omitted')return {};if(mode==='callback_late'){lateAction=action;return {};}if(mode==='callback_parallel'){const results=await Promise.allSettled([action(),action()]);assert.ok(results.some(x=>x.status==='rejected'));throw Error('parallel callback denied');}const result=await action();if(mode==='callback_replayed')await action();if(mode==='post_dispatch_failure')throw Error('fixture post-dispatch correspondence failure');return result;}
 };
 const terminalBoundary={assertLive:live,async prepared(){return {terminal:t,publication,terminalProof:proof,confirmationProof:mode==='wrong_confirmation'?wrongConfirmation:confirmation,receiptBytes:receipt};},retainUnknown(){retained++;peer=false;}};
 const makeIssuer=()=>{
  const enrollment={...e,producerPid:identity.pid,producerCreation100ns:String(identity.creation100ns),producerSession:identity.session};
  const te={original:o,sessionBinding:e.sessionBinding,bindingSha256:e.bindingSha256,intentSha256:e.intentSha256,producerSha256:sha(canon(producer())),nativeReceiptIdentitySha256:h('5'),terminalSignerPublicKeyPem:pem(terminalKey.publicKey),terminalSignerSpkiSha256:pin(terminalKey.publicKey)};
  if(mode==='missing_fresh_provider'){
   const legacy={prepareTerminal:provider.prepareTerminal,settlePrimary:provider.settlePrimary,verifyTerminalForNativeOwner:async()=>({})};
   assert.throws(()=>createSingleProtectedReceiptTerminalChain(enrollment,ack.privateKey,te,legacy,terminalBoundary,native,clock),/NX07_FRESH_PRIMARY_REQUIRED/);
   throw Error('fixture missing fresh provider');
  }
  return createSingleProtectedReceiptTerminalChain(enrollment,ack.privateKey,te,provider,terminalBoundary,native,clock);
 };
 const transport={assertLive:live,invalidate(){if(issuer)issuer.deliveryLost();else if(!unknown){unknown++;peer=false;}},async exchange(raw,signal){
  issuer??=makeIssuer();const out=await issuer.issue(raw,signal),step=JSON.parse(raw).step;if(step==='FINISH')finishAcks++;
  if(mode==='lost_'+step.toLowerCase())throw Error('fixture lost response');
  if(mode==='late_finish'&&step==='FINISH'){if(writer)writer.quarantine();else transport.invalidate();}
  return out;
 }};
 const setIdentity=raw=>{rawIdentity=raw;fd=raw.fd;identity=Object.freeze({handle:raw.handle,pid:raw.pid,creation100ns:raw.creation100ns,session:raw.session,volumeSerial:raw.volumeSerial,fileId:raw.fileId.toString('hex')});};
 try{
  let open,write,adopt,finish;
  if(addon){
   const binding={create(name){assert.equal(name,file);assert.equal(rawIdentity,undefined);const raw=addon.create(name);setIdentity(raw);return raw;},assertLive:()=>addon.assertLive(),closeAfterFinish(){addon.closeAfterFinish();closed++;}};
   assert.throws(()=>createProtectedOriginalReceiptWriter(binding,e,transport,undefined),/RECOVERY_RUNTIME_CLOCK_INSTANCE_DENIED/);
   writer=createProtectedOriginalReceiptWriter(binding,e,transport,clock);writer.reservePublication(b,p);
   let handle;open=async()=>{handle=await writer.open(file,b,p);};write=async()=>{await handle.writeFile(receipt);await handle.sync();const bytes=Buffer.alloc(receipt.length);assert.equal((await handle.read(bytes,0,bytes.length,0)).bytesRead,bytes.length);assert.deepEqual(bytes,receipt);};
   adopt=()=>writer.adopt(r,receipt.length,digest);finish=()=>writer.finish(b,p);
  }else{
   const session=new VerifiedOriginalReceiptHostSession(e,transport,clock);
   open=async()=>{fd=openSync(file,'wx+',0o600);setIdentity({fd,handle:BigInt(fd+1),pid:process.pid,creation100ns:123456n,session:0,volumeSerial:42n,fileId:Buffer.alloc(16,11)});await session.capture(b,p,identity);};
   write=async()=>{assert.equal(writeSync(fd,receipt,0,receipt.length,0),receipt.length);};
   adopt=()=>session.adopt(b,p,identity,r,receipt.length,digest);finish=()=>session.finish(b,p,identity,digest);
  }
  const run=async()=>{
   await open();await write();await adopt();
   assert.equal(prepares,0);assert.equal(settles,0);assert.equal(reads,0);
   if(mode==='finish_before_settlement')return finish();
   if(mode==='peer_loss_after_adopt'){peer=false;transport.invalidate();return finish();}
   if(mode==='aborted_settlement'){
    const cancelled=new AbortController();cancelled.abort();
    return issuer.settleCompletedWhileHeld(proofSha,cancelled.signal);
   }
   if(mode==='settlement_race'){
    const results=await Promise.allSettled([
     issuer.settleCompletedWhileHeld(proofSha,sig()),
     issuer.settleCompletedWhileHeld(proofSha,sig())
    ]);
    assert.deepEqual(results.map(x=>x.status),['rejected','rejected']);
    throw Error('fixture simultaneous settlement must quarantine');
   }
   await issuer.settleCompletedWhileHeld(proofSha,sig());
   assert.equal(prepares,1);assert.equal(settles,1);assert.equal(reads,0);
   if(mode==='duplicate_settlement')return issuer.settleCompletedWhileHeld(proofSha,sig());
   if(mode==='restore_after_confirm')phase='restored';
   if(mode==='receipt_tampered_after_confirm')assert.equal(writeSync(fd,Buffer.from('Q'),0,1,0),1);
   return finish();
  };
  if(positive){
   await run();assert.deepEqual(events,['CAPTURE','ADOPT','PREPARE','SETTLE','READBACK','FINISH']);assert.equal(settles,1);assert.equal(reads,1);assert.deepEqual([callbacks,dispatchAttempts,finishAcks],[1,1,1]);
   if(writer){writer.assertFinished(b,p);assert.equal(closed,1);assert.throws(()=>addon.assertLive());}else{osLive();closeSync(fd);closed++;}assert.equal(unknown,0);
  }else{
   await assert.rejects(run());assert.equal(closed,0);osLive();
   // Settlement-side failures are delivered to the existing held guard,
   // which quarantines the local writer before any subsequent call.
   // Assert that the product emitted UNKNOWN before fixture teardown.
   // Otherwise a test-only invalidate() hides a missing quarantine.
   assert.equal(unknown,1,'FAILURE_MUST_SELF_QUARANTINE');
   if(issuer)assert.equal(retained,1,'FAILURE_MUST_RETAIN_ORIGINAL');
   if(writer)writer.quarantine();transport.invalidate();
   assert.equal(unknown,1);if(issuer)assert.equal(retained,1);
   if(mode==='callback_late'){assert.equal(typeof lateAction,'function');assert.equal(callbacks,0);await assert.rejects(lateAction());assert.equal(callbacks,1);}
   assert.ok(events.filter(x=>x==='FINISH').length<=1);
   const before=[prepares,settles,reads,callbacks,dispatchAttempts,finishAcks,...events];await assert.rejects(finish());if(issuer)await assert.rejects(issuer.settleCompletedWhileHeld(proofSha,sig()));
   assert.deepEqual([prepares,settles,reads,callbacks,dispatchAttempts,finishAcks,...events],before);osLive();
   const expected=['lost_capture','lost_adopt','finish_before_settlement','wrong_confirmation','peer_loss_after_adopt','missing_fresh_provider','settlement_race','aborted_settlement','prepare_rejected'].includes(mode)?0:1;
   assert.equal(settles,expected);assert.ok(!events.includes('FINISH')||['lost_finish','late_finish','callback_replayed','post_dispatch_failure','callback_parallel','readback_post_digest'].includes(mode));
   if(mode==='restore_after_confirm')assert.equal(reads,1);
   if(mode==='wrong_confirmation')assert.equal(prepares,0);
   if(mode==='wrong_signed_proof'||mode==='receipt_tampered_after_confirm')assert.equal(reads,0);
   if(['readback_denied','readback_authority_bit','readback_exception','native_dispatch_failure'].includes(mode))assert.equal(reads,1);
   if(mode==='settlement_race'||mode==='aborted_settlement')assert.equal(settles,0);
   const callbackExpected={callback_omitted:[0,0,0],callback_replayed:[2,1,0],post_dispatch_failure:[1,1,0],callback_late:[1,0,0],callback_parallel:[2,1,0],native_dispatch_failure:[1,1,0]};
   if(Object.hasOwn(callbackExpected,mode))assert.deepEqual([callbacks,dispatchAttempts,finishAcks],callbackExpected[mode]);
  }
  if(bridgeMode){
   // Do not treat a generic exception or fixture assertion as semantic PASS.
   // Each invalid field has a distinct observed predicate trace, exact
   // underlying denial, and transaction/callback/dispatch/ACK expectation.
   const expected={
    readback_denied:['NX11_EXTERNAL_TERMINAL_DIVERGED',['digest'],1,0,0,0],
    readback_authority_bit:['NX11_EXTERNAL_TERMINAL_DIVERGED',['digest','effect'],1,0,0,0],
    readback_release_bit:['NX11_EXTERNAL_TERMINAL_DIVERGED',['digest','effect','release'],1,0,0,0],
    readback_post_digest:['NX11_EXTERNAL_TERMINAL_DIVERGED',['digest','effect','release','digest'],2,1,1,0],
    readback_primary_anchor:['NX11_PRIMARY_ANCHOR_DIVERGED',[],0,0,0,0],
    readback_bridge_success:[null,['digest','effect','release','digest','effect','release'],2,1,1,1]
   }[mode];
   assert.deepEqual([bridgeError,inspected,externalReads,callbacks,dispatchAttempts,finishAcks],expected);
   assert.deepEqual(transactions,['CONNECT','BEGIN',positive?'COMMIT':'ROLLBACK','RELEASE']);
   assert.equal(settles,1);assert.equal(closed,positive?1:0);
  }
 }finally{
  // Linux standalone fixture teardown only. Windows UNKNOWN keeps original
  // until the disposable child process exits; no close/reopen on error.
  if(!addon){if(fd!==undefined&&!closed)closeSync(fd);rmSync(root,{recursive:true,force:true});}
  else if(closed)rmSync(root,{recursive:true,force:true});
 }
}
