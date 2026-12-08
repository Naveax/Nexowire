// Acceptance-only carrier. No caller-supplied requestProof or alternate route.
// Default: independent Node wire verification against the actual Python server.
// NX_EXACT_CHECKOUT: run the real AI02 consumer in that exact checkout.
import assert from 'node:assert/strict';
import {createHash,createPublicKey,verify,X509Certificate,generateKeyPairSync} from 'node:crypto';
import {request} from 'node:https';
import {readFileSync} from 'node:fs';
import {PassThrough} from 'node:stream';
import {pathToFileURL} from 'node:url';
import path from 'node:path';
const f=JSON.parse(readFileSync(0,'utf8'));
const sha=v=>createHash('sha256').update(v).digest('hex');
const sorted=v=>Array.isArray(v)?v.map(sorted):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted(v[k])])):v;
const json=v=>JSON.stringify(sorted(v)),key=()=>{const p=generateKeyPairSync('ed25519');return {publicKeyPem:p.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:sha(p.publicKey.export({type:'spki',format:'der'})),privateKeyPem:p.privateKey.export({type:'pkcs8',format:'pem'}).toString()}};
const falseFields=['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'];
const start=process.hrtime.bigint();
if(!process.env.NX_EXACT_CHECKOUT){
  const raw=Buffer.from(json(f.request)),ac=new AbortController(),timer=setTimeout(()=>ac.abort(),2500);
  try{
    const env=await new Promise((resolve,reject)=>{
      const req=request(f.endpoint,{method:'POST',agent:false,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',ca:f.tls.caPem,cert:f.tls.clientCertificatePem,key:f.tls.clientKeyPem,rejectUnauthorized:true,signal:ac.signal,headers:{'Content-Type':'application/json','Content-Length':raw.length}},res=>{
        if(res.statusCode!==200){res.resume();reject(Error('SERVER_DENIED '+res.statusCode));return;}
        const chunks=[];let size=0;res.on('data',b=>{size+=b.length;if(size>32768)req.destroy(Error('BODY_LIMIT'));else chunks.push(b)});res.on('error',reject);res.on('end',()=>resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
      });req.on('socket',s=>s.once('secureConnect',()=>{try{assert.equal(s.authorized,true);assert.equal(s.getProtocol(),'TLSv1.3');assert.equal(sha(new X509Certificate(s.getPeerCertificate().raw).publicKey.export({type:'spki',format:'der'})),f.tls.serverSpkiSha256)}catch(e){req.destroy(e)}}));req.on('error',reject);req.end(raw);
    });
    const outerRaw=Buffer.from(env.payload,'base64url'),outer=JSON.parse(outerRaw);assert.equal(json(outer),outerRaw.toString());assert(verify(null,outerRaw,createPublicKey(f.participants.MANUAL.publicKeyPem),Buffer.from(env.signature,'base64url')));
    assert.equal(outer.domain,f.request.domain);assert.equal(outer.action,f.request.action);assert.equal(outer.nonce,f.request.nonce);assert.equal(outer.requestSha256,sha(raw));assert.equal(outer.authorityId,f.request.authorityId);assert.equal(outer.storeId,f.request.storeId);
    const inner=outer.result,proof=JSON.parse(inner.payload),q=f.request.payload.challenge;assert.equal(json(proof),inner.payload);assert(verify(null,Buffer.from(inner.payload),createPublicKey(f.observer.publicKeyPem),Buffer.from(inner.proof,'base64url')));
    assert.equal(proof.nonce,q.nonce);assert.equal(proof.requestSha256,sha(json(q)));assert.equal(proof.observerSpkiSha256,f.observer.spkiSha256);assert.equal(proof.observedLedgerEvidenceSha256,q.originalBinding.ledgerEvidenceSha256);assert.equal(proof.observedSqliteBaselineSha256,q.preparation.sqliteBaselineSha256);assert.notEqual(proof.observedLedgerEvidenceSha256,proof.observedSqliteBaselineSha256);assert.equal(proof.observedApprovedStateSha256,q.approvedStateSha256);assert.equal(proof.effectAuthorized,false);assert(proof.issuedMs<=Date.now()&&Date.now()<proof.expiresMs&&proof.expiresMs<=outer.expiresMs);assert(process.hrtime.bigint()-start<2500000000n);
    console.log(JSON.stringify({status:'NODE_ACTUAL_SERVER_TWO_SIGNATURES_PASS',elapsedMs:Number(process.hrtime.bigint()-start)/1e6,effectAuthorized:false}));
  }finally{clearTimeout(timer)}
}else{
  // Run only after the Python harness checks exact commit and source blobs.
  const root=process.env.NX_EXACT_CHECKOUT,load=p=>import(pathToFileURL(path.join(root,p)).href);
  const {ProtectedRecoveryRuntimeAdmission,ProtectedSupervisorStatusPipe}=await load('src/security/recovery-provider-runtime-admission.ts');
  const {ProtectedRecoveryWitnessReadback}=await load('src/security/recovery-provider-readback.ts');
  const {createRecoveryRuntimeClock}=await load('src/security/recovery-runtime-clock.ts');
  const {prepareR6AuthenticatedInstallerObserverCorrespondence}=await load('src/security/recovery-r5-runtime-composition.ts');
  const clock=createRecoveryRuntimeClock(),r=f.registration,origin=new URL(f.endpoint).origin;
  const ep=(k,p)=>({...k,...f.tls,endpoint:origin+p}),restore=f.restore,ack=f.ack,dir=f.participants.OWNER_DIRECTORY;
  const witness=new ProtectedRecoveryWitnessReadback({...ep(restore,'/v1/lifecycle/readback'),authorityId:r.authorityId,storeId:r.storeId,witnessPublicKeyPem:restore.publicKeyPem,witnessSpkiSha256:restore.spkiSha256,recoveryAckSpkiSha256:ack.spkiSha256});
  const a=new PassThrough(),b=new PassThrough();let pipeBytes=0;b.on('data',v=>pipeBytes+=v.length);const pipe=new ProtectedSupervisorStatusPipe(a,b);
  const provider=new ProtectedRecoveryRuntimeAdmission({registration:r,sharedClock:clock,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:dir,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness,participants:f.participants,originalAuthorizationSignerSpkiSha256:f.originalSigner.spkiSha256,restoreWitnessSpkiSha256:restore.spkiSha256,recoveryAckSpkiSha256:ack.spkiSha256},originalSigner:f.originalSigner,directory:ep(dir,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(Object.entries(f.participants).map(([w,k])=>[w,ep(k,'/v1/lifecycle/writer-evidence')])),ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:f.ackRegistration,durableOperations:{tenantId:f.request.payload.scope.tenantId,fileIdentitySha256:f.request.payload.scope.fileIdentitySha256,writer:ep(restore,'/v1/lifecycle/ordinary-writer'),issuance:ep(restore,'/v1/lifecycle/ack-issuance'),supervisorStatusPipe:pipe,ordinaryEffect:{consentKey:f.consent,signerKey:f.effect,installerIntent:{binding:f.input.binding,original:f.input.original}}},installerObserver:{observer:f.observer,approved:f.approved}});
  const forbidden=()=>assert.fail('legacy callback or effect invoked'),db={host:'127.0.0.1',port:5432,database:'fixture',caPem:f.tls.caPem};
  const c={core:{authorityId:r.authorityId,recoveryWitness:witness,database:db,host:'127.0.0.1',port:15441,privateKeyPem:key().privateKeyPem,nativeCompletion:{observerPublicKeyPem:key().publicKeyPem},verifyProvenance:forbidden,readProtectedBroker:forbidden,verifyOwnerRevocation:forbidden,verifyNativeDrain:forbidden,readNativeDrainProof:forbidden},transfer:{database:db,authority:{authorityId:r.authorityId,recoveryWitness:witness},server:{authorityId:r.authorityId,verifyIndependentProvenance:forbidden}},selection:{database:db,authority:{scope:{authorityId:r.authorityId,deviceId:r.deviceId,ownerId:r.grantOwnerId,deviceEpoch:r.deviceEpoch,sessionEpoch:r.sessionEpoch,ownerEpoch:Number(r.ownerEpoch),generation:Number(r.generation)},legacyWitness:witness,verifyProvenance:forbidden},nativeEvidence:{observerPublicKeyPem:key().publicKeyPem}},rollbackGuard:{observerPublicKeyPem:f.observer.publicKeyPem,approved:structuredClone(f.approved),requestProof:forbidden},transferHost:'127.0.0.1',transferPort:15442,selectionHost:'127.0.0.1',selectionPort:15443,startupScope:{ownerId:r.grantOwnerId,targetDeviceId:r.deviceId},verifyTransferRuntimeDrain:forbidden};
  try{
    const status=await prepareR6AuthenticatedInstallerObserverCorrespondence(c,provider,f.input);
    assert.equal(status.status,'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_MATCHED_STATUS_ONLY');for(const k of falseFields)assert.equal(status[k],false);assert.equal(pipeBytes,0);assert(!Object.hasOwn(status,'proof')&&!Object.hasOwn(status,'payload')&&!Object.hasOwn(status,'grant'));
    assert.equal(status.ledgerEvidenceSha256,f.input.binding.ledgerEvidenceSha256);assert.equal(status.sqliteBaselineSha256,f.approved.sqliteTreeSha256);assert.notEqual(status.ledgerEvidenceSha256,status.sqliteBaselineSha256);
    console.log(JSON.stringify({status:'EXACT_AI02_ACTUAL_SERVER_PASS',elapsedMs:Number(process.hrtime.bigint()-start)/1e6,effectAuthorized:false}));
  }finally{pipe.invalidate()}
}
