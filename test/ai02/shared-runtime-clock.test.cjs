// New targeted verifier tests; no runtime effect or production signing.
const {test}=require('node:test'),assert=require('node:assert/strict');
const {createHash,generateKeyPairSync,sign,randomUUID,X509Certificate}=require('node:crypto');
const {readFileSync,mkdtempSync,rmSync}=require('node:fs'),{tmpdir}=require('node:os'),{join}=require('node:path');
const {execFileSync}=require('node:child_process'),{createServer}=require('node:https');
const {createRecoveryRuntimeClock,evidenceClock}=require('../../src/security/recovery-runtime-clock.ts');
const {ProtectedRecoveryWitnessReadback}=require('../../src/security/recovery-provider-readback.ts');
const {ProtectedRecoveryBoundaryEvidence}=require('../../src/security/recovery-boundary-evidence.ts');
const {createSignedHelperSelectionEvidenceVerifier,helperEvidenceRequiredFacts}=require('../../src/security/signed-helper-selection-evidence.ts');
const {bindHelperRollbackGuard}=require('../../src/security/protected-helper-rollback-guard.ts');
const {createProtectedNativeDrainVerifier,ProtectedNativeCompletionReader}=require('../../src/agent/protected-native-completion-reader.ts');
const sha=b=>createHash('sha256').update(b).digest('hex'),id=randomUUID,hash=()=>sha(id());
const config=process.platform==='win32'?{modulePath:process.env.NX_TEST_PRECISE_CLOCK_PATH,moduleSha256:sha(readFileSync(process.env.NX_TEST_PRECISE_CLOCK_PATH))}:undefined;
const clock=createRecoveryRuntimeClock(config);
const pair=()=>{const k=generateKeyPairSync('ed25519');return {...k,pin:{publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),spkiSha256:sha(k.publicKey.export({type:'spki',format:'der'}))}}};
const canon=v=>JSON.stringify(sort(v)),sort=v=>Array.isArray(v)?v.map(sort):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,sort(v[k])])):v;
const env=(v,k)=>{const raw=Buffer.from(canon(v));return {payload:raw.toString('base64url'),signature:sign(null,raw,k.privateKey).toString('base64url')}};
const helperEnv=(v,k)=>{const payload=JSON.stringify(v);return {payload,proof:sign(null,Buffer.from(payload),k.privateKey).toString('base64url')}};
async function poisoned(fn){const saved=Date.now;Date.now=()=>saved()+60000;try{return await fn();}finally{Date.now=saved;}}
test('same precise clock cannot be replaced with a fabricated object',()=>{assert.equal(evidenceClock(clock),clock);assert.throws(()=>evidenceClock({...clock}),/CLOCK_INSTANCE_DENIED/);});
test('actual TLS witness and signed boundary proofs use shared clock not Date.now',async()=>{
 const root=mkdtempSync(join(tmpdir(),'nx-clock-'));
 const openssl=(...a)=>execFileSync('openssl',a,{cwd:root,stdio:'ignore'});
 let server;
 try{
  openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=ClockLabCA');
  for(const name of ['server','client']){
   openssl('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj',name==='server'?'/CN=127.0.0.1':'/CN=ClockLabClient',...(name==='server'?['-addext','subjectAltName=IP:127.0.0.1']:[]));
   openssl('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','1','-copy_extensions','copy','-out',name+'.pem');
  }
  const pem=n=>readFileSync(join(root,n),'utf8'),wkey=pair(),ack=pair(),directory=pair(),original=pair(),scope={authorityId:id(),storeId:id(),ownerAccountId:id(),ownerEpoch:'1',deviceId:id(),installationLineageId:id(),resourceId:id(),bootId:id(),sessionEpoch:id(),generation:'1',directoryHead:hash(),signerSpkiSha256:original.pin.spkiSha256,deadlineMs:clock.now()+20000},head={sequence:'7',hash:hash()},transitionSha256=hash();
  let timeDelta=0;
  server=createServer({key:pem('server.key'),cert:pem('server.pem'),ca:pem('ca.pem'),requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},(req,res)=>{
   let raw='';req.on('data',b=>raw+=b);req.on('end',()=>{const q=JSON.parse(raw),now=clock.now()+timeDelta;const snapshot={authorityId:scope.authorityId,storeId:scope.storeId,head,state:'COMMITTED',transitionSha256,ownerAccountId:scope.ownerAccountId,ownerEpoch:scope.ownerEpoch,directoryHead:scope.directoryHead,issuedMs:now,expiresMs:now+4000};
    const body=canon(env({domain:q.domain,nonce:q.nonce,requestSha256:sha(raw),snapshot},wkey));res.writeHead(200,{'content-type':'application/json','content-length':Buffer.byteLength(body)});res.end(body);});
  });
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const w=new ProtectedRecoveryWitnessReadback({authorityId:scope.authorityId,storeId:scope.storeId,endpoint:'https://127.0.0.1:'+server.address().port+'/v1/lifecycle/readback',caPem:pem('ca.pem'),clientCertificatePem:pem('client.pem'),clientKeyPem:pem('client.key'),serverSpkiSha256:sha(new X509Certificate(pem('server.pem')).publicKey.export({type:'spki',format:'der'})),witnessPublicKeyPem:wkey.pin.publicKeyPem,witnessSpkiSha256:wkey.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256,clock});
  assert.equal(w.runtimeClock(),clock);assert.throws(()=>w.bindRuntimeClock(createRecoveryRuntimeClock(config)),/CLOCK_DIVERGED/);
  await poisoned(async()=>{assert.equal((await w.current()).state,'COMMITTED');timeDelta=10000;await assert.rejects(w.current(),/FRESHNESS_DENIED/);timeDelta=-10000;await assert.rejects(w.current(),/FRESHNESS_DENIED/);timeDelta=0;
   const names=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
   const keys=Object.fromEntries(names.map(n=>[n,n==='OWNER_DIRECTORY'?directory:pair()]));const directoryId=id(),installationId=id(),enrollmentId=id(),fence=hash();
   const e=new ProtectedRecoveryBoundaryEvidence({authorityId:scope.authorityId,storeId:scope.storeId,directory:directory.pin,directoryId,installationId,enrollmentId,witness:w,participants:Object.fromEntries(names.map(n=>[n,keys[n].pin])),originalAuthorizationSignerSpkiSha256:original.pin.spkiSha256,restoreWitnessSpkiSha256:wkey.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256,clock});
   // DB observation fixture only; actual TLS readback and signatures.
   const db={query:async()=>({rows:[{lifecycle_store_id:scope.storeId,lifecycle_sequence:head.sequence,lifecycle_head:head.hash}]})};
   const read=delta=>async c=>{const issuedMs=clock.now()+delta,expiresMs=issuedMs+3000,common={nonce:c.nonce,requestSha256:sha(canon(c)),scopeSha256:c.scopeSha256,authorityId:scope.authorityId,storeId:scope.storeId,issuedMs,expiresMs};
    const d={...common,domain:'nexowire.lifecycle.owner-directory.v1',directoryId,directoryGeneration:'1',restoreEpoch:id(),registrationSha256:hash(),ownerAccountId:scope.ownerAccountId,ownerEpoch:scope.ownerEpoch,directoryHead:scope.directoryHead,deviceId:scope.deviceId,installationId,installationLineageId:scope.installationLineageId,enrollmentId,resourceId:scope.resourceId,bootId:scope.bootId,sessionEpoch:scope.sessionEpoch,generation:scope.generation,originalSignerSpkiSha256:scope.signerSpkiSha256,state:'ACTIVE'};
    return {directory:env(d,directory),participants:names.map(writer=>env({...common,domain:'nexowire.lifecycle.writer-fence.v1',writer,state:'FENCED',head,directoryHead:scope.directoryHead,nativeFenceSha256:fence,evidenceSha256:hash()},keys[writer]))};};
   assert.equal((await e.verifyLocked(db,scope,head,read(0))).participants.length,13);
   await assert.rejects(e.verifyLocked(db,scope,head,read(10000)),/EXPIRED/);
  });
 }finally{if(server)await new Promise(r=>server.close(r));rmSync(root,{recursive:true,force:true});}
});
test('helper selection and rollback guard keep strict issued/expiry checks with same clock',async()=>{
 const k=pair(),g=pair(),pin={sha256:hash(),signerSha256:hash()},approved={runtime:{manifestSha256:hash(),sourceCommit:'a'.repeat(40),releaseSequence:2,reader:'sqlite-only',schemaVersion:1},helperPin:pin,approvedStateSha256:hash(),sqliteTreeSha256:hash(),sqliteRecords:1};
 const req={phase:'BEGIN_DEPLOYMENT',scope:{authorityId:id(),deviceId:id(),ownerId:id(),deviceEpoch:id(),sessionEpoch:id(),ownerEpoch:1,generation:1,brokerId:id()},lease:{id:id(),requestId:id(),kind:'DEPLOYMENT',expectedRevision:1},selection:{revision:1,pin:null},request:{requestId:id(),operation:'rollback',expected:{revision:1,pin:null},desired:pin}};
 let nativeDelta=0,guardDelta=0;
 const native={clock,observerPublicKeyPem:k.pin.publicKeyPem,requestProof:async c=>{const observedAt=clock.now()+nativeDelta;return helperEnv({...c,accepted:true,facts:helperEvidenceRequiredFacts(req.phase),observedAt,expiresAt:observedAt+3000},k)}};
 const guard={observerPublicKeyPem:g.pin.publicKeyPem,approved,requestProof:async c=>{const observedAt=clock.now()+guardDelta;return helperEnv({...c,domain:'nexowire.helper-rollback-guard.v2',approvedStateSha256:approved.approvedStateSha256,currentStateSha256:approved.approvedStateSha256,writerFenced:true,unknownOperations:false,recoveryPending:false,priorHelperCompatible:true,observedAt,expiresAt:observedAt+3000,sqliteReview:{manifestSha256:approved.runtime.manifestSha256,sourceCommit:approved.runtime.sourceCommit,releaseSequence:2,schemaVersion:1,treeSha256:approved.sqliteTreeSha256,sqliteRecords:1,succeeded:1,failed:0,unknown:0,inProgress:0,releaseAnchorAdvanced:false,productionRollbackAuthorized:false}},g)}};
 const verify=createSignedHelperSelectionEvidenceVerifier(bindHelperRollbackGuard(native,guard));
 await poisoned(async()=>{assert.equal(await verify(req),true);nativeDelta=10000;assert.equal(await verify(req),false);nativeDelta=0;guardDelta=-10000;assert.equal(await verify(req),false);});
});
test('native drain and completion use same clock; future timestamps denied',async()=>{
 const k=pair(),authorityId=id(),req={ownerId:id(),deviceId:id(),deviceEpoch:id(),sessionEpoch:id(),expectedGeneration:1,signedOwnerApproval:'lab signed owner approval'};let delta=0;
 const verify=createProtectedNativeDrainVerifier({authorityId,clock,observerPublicKeyPem:k.pin.publicKeyPem,readback:async(q,nonce)=>env({version:1,kind:'core_native_drain_readback_v1',authorityId,nonce,ownerId:q.ownerId,deviceId:q.deviceId,deviceEpoch:q.deviceEpoch,sessionEpoch:q.sessionEpoch,previousGeneration:1,generation:2,ownerApprovalSha256:sha(q.signedOwnerApproval),permanentFence:true,pendingNativeEffects:0,outcome:'TERMINAL_DRAINED',evidenceSha256:hash(),observedAtMs:clock.now()+delta},k)});
 await poisoned(async()=>{assert.equal(await verify(req),true);delta=10000;assert.equal(await verify(req),false);
  const completion=new ProtectedNativeCompletionReader({observerPublicKeyPem:k.pin.publicKeyPem,clock,evidenceByCapability:{LAB:'JOB_OBJECT_EMPTY'}});
  const request={requestId:id(),fingerprint:hash(),capability:'LAB',scope:{ownerId:req.ownerId,deviceId:req.deviceId,deviceEpoch:req.deviceEpoch,sessionEpoch:req.sessionEpoch,ownerEpoch:1,expectedGeneration:1,requiredPrivilege:'CORE'}};
  const claim={authorityId,dispatchId:id(),brokerId:id(),commitNonce:hash(),request,reservedAtMs:clock.now()-1000};
  const record=ms=>env({version:1,kind:'core_native_effect_completion_v1',authorityId,dispatchId:claim.dispatchId,brokerId:claim.brokerId,commitNonce:claim.commitNonce,request,outcome:'TERMINAL_DRAINED',evidenceKind:'JOB_OBJECT_EMPTY',evidenceSha256:hash(),completedAtMs:ms},k);
  const ok=record(clock.now()),bad=record(clock.now()+10000);
  assert.equal(completion.verifyRecord(ok.payload,ok.signature,claim,Date.now()),true);assert.equal(completion.verifyRecord(bad.payload,bad.signature,claim,Date.now()),false);
 });
});
