// V10 exact detached terminal proof and single settlement boundary tests.
// These use real Ed25519 and existing enrolled runtime clock, but the
// corrected AI03 PG provider is NOT substituted by the fixture below.
import assert from 'node:assert/strict';
import {writeFileSync} from 'node:fs';
import path from 'node:path';
import {createHash,generateKeyPairSync,sign,verify,randomUUID} from 'node:crypto';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.ts';
import {OriginalTerminalContinuation} from '../../src/security/original-terminal-continuation.ts';
import {createExactOriginalReceiptAckIssuer} from '../../src/security/exact-original-receipt-ack-issuer.ts';
import {VerifiedOriginalReceiptHostSession} from '../../src/agent/original-receipt-host-session.ts';
const sha=b=>createHash('sha256').update(b).digest('hex');
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x!==null&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const h=c=>c.repeat(64),pem=k=>k.export({type:'spki',format:'pem'}).toString(),pin=k=>sha(k.export({type:'spki',format:'der'}));
const clock=createRecoveryRuntimeClock({modulePath:process.argv[2],moduleSha256:process.argv[3]});
const terminalSigner=generateKeyPairSync('ed25519'),providerSigner=generateKeyPairSync('ed25519'),ackSigner=generateKeyPairSync('ed25519'),receiptSigner=generateKeyPairSync('ed25519');
const b=Object.freeze({id:randomUUID(),ownerId:randomUUID(),projectId:'v10-lab',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),
  sourcePath:'C:\\lab\\source',targetPath:'C:\\lab\\target',stagePath:'C:\\lab\\stage',size:0,sha256:sha(Buffer.alloc(0))});
const p=Object.freeze({kind:'publish',requestId:randomUUID(),epoch:1,dispatched:true,offset:0,length:0,sha256:b.sha256});
const identity=Object.freeze({handle:123n,pid:456,creation100ns:789n,session:0,volumeSerial:1n,fileId:'a'.repeat(32)});
const producer={handle:'123',pid:456,creation100ns:'789',session:0,volumeSerial:'1',fileId:'a'.repeat(32)};
const o={operation:{intentSha256:h('1'),operationId:p.requestId},target:{intent:p,binding:b,stageIdentitySha256:h('2')},
  installationId:randomUUID(),reservationSha256:h('3'),nativeOwnerSha256:h('4'),nativeOperationSha256:h('5')};
const fields={jobId:b.id,requestId:p.requestId,epoch:1,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:0,sha256:b.sha256};
const r=Object.freeze({...fields,proof:sign(null,canon(fields),receiptSigner.privateKey).toString('base64url')});
const receipt=Buffer.from(JSON.stringify(r)),digest=sha(receipt);
const pubBytes=canon(['disposable-publication-fixture',p.requestId,digest]),publication={payload:pubBytes.toString('base64url'),signature:sign(null,pubBytes,providerSigner.privateKey).toString('base64url')};
const commit={jobId:b.id,requestId:p.requestId,commitId:p.requestId,epoch:p.epoch,sha256:b.sha256};
const semantic={outcome:'APPLIED',reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,receiptBytesSha256:digest,
  receiptSemanticSha256:sha(Buffer.from(JSON.stringify(Object.values(r)))),publicationEvidenceSha256:sha(pubBytes),
  nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256,nativeReceiptIdentitySha256:h('7'),stageIdentitySha256:o.target.stageIdentitySha256};
const proof=sign(null,canon(semantic),terminalSigner.privateKey),proofSha=sha(proof),t={...semantic,signedTerminalSha256:proofSha},tsha=sha(canon(t));
const confirmation=sign(null,canon(['CONFIRM',t]),terminalSigner.privateKey);
const e={original:o,sessionBinding:h('8'),bindingSha256:sha(canon(b)),intentSha256:sha(canon(p)),producerSha256:sha(canon(producer)),
  nativeReceiptIdentitySha256:h('7'),terminalSignerPublicKeyPem:pem(terminalSigner.publicKey),terminalSignerSpkiSha256:pin(terminalSigner.publicKey)};
const enroll={operationSha256:o.nativeOperationSha256,sessionBinding:e.sessionBinding,bindingSha256:e.bindingSha256,intentSha256:e.intentSha256,
  signerPublicKeyPem:pem(ackSigner.publicKey),signerSpkiSha256:pin(ackSigner.publicKey),providerPublicKeyPem:pem(providerSigner.publicKey),providerSpkiSha256:pin(providerSigner.publicKey),
  producerPid:producer.pid,producerCreation100ns:producer.creation100ns,producerSession:producer.session};
const request=(step,nonce=h('9'),alter={})=>canon({domain:'nexowire.transfer.original-receipt.v1',step,operationSha256:o.nativeOperationSha256,sessionBinding:e.sessionBinding,
  bindingSha256:e.bindingSha256,intentSha256:e.intentSha256,nonce,producer,receiptBytes:step==='CAPTURE'?0:receipt.length,receiptBytesSha256:step==='CAPTURE'?h('0'):digest,receiptLimit:8192,...alter});
const adopt=request('ADOPT'),finish=request('FINISH',h('a')),signal=()=>new AbortController().signal;
let count=0;const ok=n=>{count++;console.log('NX10_PASS '+n);};
function setup(options={}){
  let prepares=0,settlements=0,readbacks=0,retained=0,active=true,dispatches=0,losses=0;
  const term=new OriginalTerminalContinuation(e,{
    async prepareTerminal(original,pub,bytes,receiptId,originalProof,abort){
      prepares++;abort.throwIfAborted();assert.deepEqual(original,o);assert.deepEqual(pub,publication);assert.deepEqual(bytes,receipt);assert.equal(receiptId,e.nativeReceiptIdentitySha256);assert.deepEqual(originalProof,proof);
      return options.prepareResult??{status:'PENDING_TERMINAL',terminalSha256:tsha,effectAuthorized:false};
    },
    async settlePrimary(original,terminalSha256,bytes,confirm,abort){
      settlements++;abort.throwIfAborted();assert.deepEqual(original,o);assert.equal(terminalSha256,tsha);assert.deepEqual(bytes,receipt);assert.deepEqual(confirm,confirmation);
      if(options.settleError)throw Error('ambiguous COMMIT fixture');
      return options.settleResult??{status:'PRIMARY_CONFIRMED',outcome:'APPLIED',terminalSha256:tsha,commit,effectAuthorized:false,releaseAuthorized:false};
    },
    async verifyTerminalForNativeOwner(input,confirm,abort){
      readbacks++;abort.throwIfAborted();assert.equal(input.signedTerminalSha256,proofSha);assert.equal(input.nativeOperationSha256,o.nativeOperationSha256);
      assert.equal(input.requestId,p.requestId);assert.equal(input.nativeReceiptIdentitySha256,e.nativeReceiptIdentitySha256);assert.deepEqual(confirm,confirmation);
      return options.readbackResult??{status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY',terminalSha256:tsha,effectAuthorized:false,releaseAuthorized:false};
    }
  },{
    assertLive(){if(!active)throw Error('retained unknown');},
    async prepared(){return {terminal:t,publication,terminalProof:proof,confirmationProof:confirmation,receiptBytes:receipt,...options.prepared};},
    retainUnknown(){retained++;active=false;}
  },clock);
  const native={
    assertLive(){if(!active)throw Error('native unknown');},
    assertOriginalHeld(raw,phase){if(!active||options.heldFailure&&phase==='AFTER')throw Error('original no longer held');assert(JSON.parse(raw).producer.pid===producer.pid);},
    async evidence(raw,challenge){
      const q=JSON.parse(raw),now=clock.now(),payload=canon({domain:'nexowire.transfer.original-custody-evidence.v1',step:q.step,operationSha256:q.operationSha256,
        sessionBinding:q.sessionBinding,requestSha256:sha(raw),challenge,producerSha256:sha(canon(q.producer)),receiptBytes:q.receiptBytes,
        receiptBytesSha256:q.receiptBytesSha256,issuedMs:now,expiresMs:now+1000,terminalProofSha256:q.step==='FINISH'?proofSha:null,
        effectAuthorized:false,releaseAuthorized:false,status:'ORIGINAL_CUSTODY_EVIDENCE'});
      return canon({payload:payload.toString('base64url'),signature:sign(null,payload,providerSigner.privateKey).toString('base64url')});
    },
    async dispatchExact(raw,reqSha,rawProof,rawProofSha,abort){
      dispatches++;abort.throwIfAborted();assert.equal(sha(raw),reqSha);
      if(JSON.parse(raw).step==='FINISH'){assert.deepEqual(rawProof,proof);assert.equal(rawProofSha,proofSha);assert(verify(null,canon(semantic),terminalSigner.publicKey,rawProof));}
      else{assert.equal(rawProof,null);assert.equal(rawProofSha,null);}
      return {requestSha256:reqSha,status:'LOCAL_CUSTODY_STATUS_ONLY'};
    },
    deliveryLost(){losses++;active=false;}
  };
  return {term,native,counts:()=>({prepares,settlements,readbacks,retained,dispatches,losses})};
}
const reject=(fn)=>assert.rejects(fn,/NX10_TERMINAL_UNKNOWN/);
{
 const x=setup();await x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{});
 assert.deepEqual(await x.term.verifyFinish(finish,proofSha,signal(),()=>{}),proof);
 assert.deepEqual(x.counts(),{prepares:1,settlements:1,readbacks:1,retained:0,dispatches:0,losses:0});
 ok('exact_original_proof_and_distinct_confirmation_fixture');
 await reject(()=>x.term.verifyFinish(finish,proofSha,signal(),()=>{}));
 assert.equal(x.counts().settlements,1);assert.equal(x.counts().readbacks,1);ok('finish_replay_no_second_settlement');
}
for(const [name,options] of [
 ['tampered_raw_proof',{prepared:{terminalProof:Buffer.from([proof[0]^1,...proof.subarray(1)])}}],
 ['confirmation_substituted',{prepared:{terminalProof:confirmation}}],
 ['wrong_confirmation',{prepared:{confirmationProof:proof}}],
 ['receipt_byte_mutation',{prepared:{receiptBytes:Buffer.concat([receipt,Buffer.from(' ')])}}],
 ['wrong_native_operation',{prepared:{terminal:{...t,nativeOperationSha256:h('b')}}}],
 ['wrong_native_receipt',{prepared:{terminal:{...t,nativeReceiptIdentitySha256:h('b')}}}],
 ['semantic_hash_substituted',{prepared:{terminal:{...t,signedTerminalSha256:tsha}}}],
 ['publication_payload_substituted',{prepared:{publication:{...publication,payload:Buffer.from('other').toString('base64url')}}}]
]){
 const x=setup(options);await reject(()=>x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{}));
 assert.equal(x.counts().prepares,0);assert.equal(x.counts().settlements,0);assert.equal(x.counts().retained,1);ok(name);
}
{
 const x=setup();await reject(()=>x.term.verifyFinish(finish,proofSha,signal(),()=>{}));assert.equal(x.counts().settlements,0);ok('finish_before_settlement_denied');
}
{
 const x=setup({settleError:true});await reject(()=>x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{}));
 await reject(()=>x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{}));assert.equal(x.counts().settlements,1);assert.equal(x.counts().readbacks,0);ok('ambiguous_commit_no_retry');
}
{
 const x=setup({settleResult:{status:'SETTLED',terminalSha256:tsha,effectAuthorized:false,releaseAuthorized:false}});
 await reject(()=>x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{}));assert.equal(x.counts().readbacks,0);ok('status_only_primary_denied');
}
{
 const x=setup({readbackResult:{status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY',terminalSha256:tsha,effectAuthorized:false,releaseAuthorized:true}});
 await x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{});await reject(()=>x.term.verifyFinish(finish,proofSha,signal(),()=>{}));ok('release_permission_denied');
}
{
 const x=setup();await x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{});
 await reject(()=>x.term.verifyFinish(request('FINISH',h('a'),{operationSha256:h('b')}),proofSha,signal(),()=>{}));assert.equal(x.counts().readbacks,0);ok('finish_original_operation_bound');
}
{
 const x=setup();await x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{});
 await reject(()=>x.term.verifyFinish(finish,tsha,signal(),()=>{}));assert.equal(x.counts().readbacks,0);ok('semantic_digest_not_raw_proof');
}
{
 const x=setup(),issuer=createExactOriginalReceiptAckIssuer(enroll,ackSigner.privateKey,x.term,x.native,clock);let adopted;
 const session=new VerifiedOriginalReceiptHostSession(enroll,{assertLive(){x.native.assertLive();},async exchange(raw,abort){
   const ack=await issuer.issue(raw,abort);if(JSON.parse(raw).step==='ADOPT')adopted=Buffer.from(raw);return ack;
 },invalidate(){issuer.deliveryLost();}},clock);
 await session.capture(b,p,identity);await session.adopt(b,p,identity,r,receipt.length,digest);
 assert(adopted);await issuer.settleCompletedWhileHeld(proofSha,signal());await session.finish(b,p,identity,digest);
 assert.deepEqual(x.counts(),{prepares:1,settlements:1,readbacks:1,retained:0,dispatches:3,losses:0});ok('exact_issuer_producer_crypto_fixture_chain');
 issuer.deliveryLost();issuer.deliveryLost();assert.equal(x.counts().retained,1);assert.equal(x.counts().losses,1);ok('post_dispatch_loss_sticky_native_notification');
 await assert.rejects(issuer.issue(finish,signal()),/NX10_ACK_UNKNOWN/);assert.equal(x.counts().dispatches,3);ok('lost_ack_no_replay');
}
{
 const x=setup(),issuer=createExactOriginalReceiptAckIssuer(enroll,ackSigner.privateKey,x.term,x.native,clock);
 const ac=new AbortController();ac.abort();
 await assert.rejects(issuer.issue(request('CAPTURE'),ac.signal),/NX10_ACK_UNKNOWN/);assert.equal(x.counts().dispatches,0);assert.equal(x.counts().losses,1);ok('aborted_delivery_retains');
}
{
 const x=setup({prepareResult:{status:'PENDING_TERMINAL',terminalSha256:h('b'),effectAuthorized:false}});
 await reject(()=>x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{}));assert.equal(x.counts().prepares,1);assert.equal(x.counts().settlements,0);ok('prepare_exact_digest_before_primary_mutation');
}
{
 const x=setup({settleResult:{status:'PRIMARY_CONFIRMED',outcome:'APPLIED',terminalSha256:tsha,commit:{...commit,commitId:randomUUID()},effectAuthorized:false,releaseAuthorized:false}});
 await reject(()=>x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{}));assert.equal(x.counts().readbacks,0);ok('wrong_primary_commit_identity_denied');
}
{
 const x=setup();let heldChecks=0;
 await reject(()=>x.term.settleWhileHeld(adopt,proofSha,signal(),()=>{if(++heldChecks===3)throw Error('original drift after prepare');}));
 assert.equal(x.counts().prepares,1);assert.equal(x.counts().settlements,0);ok('held_recheck_after_prepare_denies_settlement');
}
{
 const x=setup({heldFailure:true}),issuer=createExactOriginalReceiptAckIssuer(enroll,ackSigner.privateKey,x.term,x.native,clock);
 await assert.rejects(issuer.issue(request('CAPTURE'),signal()),/NX10_ACK_UNKNOWN/);
 assert.equal(x.counts().dispatches,1);assert.equal(x.counts().losses,1);ok('native_post_dispatch_drift_denies_ack');
}
writeFileSync(path.join(process.argv[4],'original-terminal-proof.bin'),proof);
writeFileSync(path.join(process.argv[4],'original-terminal-proof.sha256'),proofSha);
console.log('NX10_TOTAL '+count);assert.equal(count,24);
