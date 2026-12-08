import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,X509Certificate} from 'node:crypto';
import {createServer} from 'node:https';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {PassThrough} from 'node:stream';
import {ProtectedRecoveryRuntimeAdmission,ProtectedSupervisorStatusPipe} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';
import {prepareR6AuthenticatedInstallerObserverCorrespondence,prepareR6InstallerObserverCorrespondence,bindR6ThreeListenerRuntimeConfiguration} from '../../src/security/recovery-r5-runtime-composition.js';
import {startProtectedTransferAndCoreServices} from '../../src/security/protected-transfer-services-startup.js';

const sha=x=>createHash('sha256').update(x).digest('hex'),uid=randomUUID;
const sorted=v=>Array.isArray(v)?v.map(sorted):v!==null&&typeof v==='object'?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,sorted(x)])):v;
const json=v=>JSON.stringify(sorted(v)),digest=v=>sha(json(v));
function key(){const p=generateKeyPairSync('ed25519');return {...p,pin:{publicKeyPem:p.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:sha(p.publicKey.export({type:'spki',format:'der'}))}};}
const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
let root,tls;
test.before(()=>{
 root=mkdtempSync(path.join(tmpdir(),'nx-observer-channel-'));
 const run=(...a)=>execFileSync('openssl',a,{cwd:root,stdio:'ignore'});
 run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=NX scoped LAB');
 for(const side of ['server','client']){
   run('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side);
   writeFileSync(path.join(root,side+'.ext'),side==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
   run('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext');
 }
 const read=p=>readFileSync(path.join(root,p),'utf8'),cert=read('server.pem');
 tls={caPem:read('ca.pem'),cert,key:read('server.key'),clientCertificatePem:read('client.pem'),clientKeyPem:read('client.key'),serverSpkiSha256:sha(new X509Certificate(cert).publicKey.export({type:'spki',format:'der'}))};
});
test.after(()=>{if(root)rmSync(root,{recursive:true,force:true});});

async function fixture(t,mode={}){
 const clock=createRecoveryRuntimeClock(),directory=key(),originalSigner=key(),ack=key(),restore=key(),consent=key(),effect=key(),observer=key(),foreign=key();
 const participants=Object.fromEntries(writers.map(w=>[w,w==='OWNER_DIRECTORY'?directory:key()]));
 const r={authorityId:uid(),storeId:uid(),ownerAccountId:uid(),ownerEpoch:'4',directoryHead:sha('dir'),deviceId:uid(),installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',directoryId:uid(),directoryGeneration:'11',restoreEpoch:uid(),registrationSha256:sha('reg'),installationId:uid(),enrollmentId:uid(),grantOwnerId:uid(),deviceEpoch:uid()};
 // Separate actual disposable files. These are NOT a product ledger, accepted
 // SQLite tree inventory, native HANDLE evidence or actual AI03 implementation.
 const dir=mkdtempSync(path.join(root,'fixture-')),ledger=path.join(dir,'ledger'),baseline=path.join(dir,'baseline');
 writeFileSync(ledger,'independent original ledger');writeFileSync(baseline,'independent offline baseline');
 const measure=()=>({ledger:sha(readFileSync(ledger)),baseline:sha(readFileSync(baseline)),
   evidence:digest(['LAB file observation',statSync(ledger).ino.toString(),sha(readFileSync(ledger)),statSync(baseline).ino.toString(),sha(readFileSync(baseline))])});
 const measured=measure(),file=sha('file-id'),files=Array.from({length:13},(_,i)=>sha('file-'+i));
 const original={action:'update',attemptId:uid(),operationNonce:sha('op'),registrationSha256:r.registrationSha256,fileIdentitySha256:file,
   ledgerEvidenceSha256:measured.ledger,policySha256:sha('policy'),releaseFileSha256:files,head:{sequence:'17',hash:sha('head')}};
 const {head,releaseFileSha256,...rest}=original,binding={...rest,releaseSetSha256:sha(Buffer.concat([Buffer.from('nexowire.installer.release-set.v1\0'),...files.map(x=>Buffer.from(x,'hex'))]))};
 const intentSha256=sha(Buffer.concat([Buffer.from('nexowire.installer.original-intent.v1\0'),Buffer.from([2]),Buffer.from(binding.attemptId,'ascii'),
  ...['operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256'].map(k=>Buffer.from(binding[k],'hex'))]));
 const operation={writer:'MANUAL',operationId:binding.attemptId,operationNonce:binding.operationNonce,intentSha256,head};
 const approved={runtime:{manifestSha256:sha('rollback'),sourceCommit:'a'.repeat(40),releaseSequence:8,reader:'sqlite-only',schemaVersion:1},
   helperPin:{sha256:sha('helper'),signerSha256:sha('helper-signer')},approvedStateSha256:sha('independently approved state'),sqliteTreeSha256:measured.baseline,sqliteRecords:7};
 const preparation={status:'INSTALLER_PRODUCT_EVIDENCE_REVIEWED_STATUS_ONLY',attemptId:binding.attemptId,intentSha256,
  releaseSetSha256:binding.releaseSetSha256,policySha256:binding.policySha256,ledgerEvidenceSha256:binding.ledgerEvidenceSha256,sqliteBaselineSha256:measured.baseline,
  targetRuntimeManifestSha256:sha('target'),rollbackRuntimeManifestSha256:approved.runtime.manifestSha256,releaseAuthorityId:uid(),releasePublisherSpkiSha256:sha('publisher'),
  acceptedReleaseSequence:8,acceptedReleaseManifestSha256:approved.runtime.manifestSha256,targetReleaseSequence:9,scheduledForwardSha256:sha('scheduled'),scheduledForwardExpiresAtMs:clock.now()+5000,
  reservationStarted:false,activationAuthorized:false,rollbackAuthorized:false,effectAuthorized:false,writerQuiescenceVerified:false,productionApproved:false};
 let calls=0,pipeBytes=0,prior,seen,closed=0;const failures=[];
 const server=createServer({ca:tls.caPem,cert:tls.cert,key:tls.key,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{
  try{
   assert.equal(req.socket.authorized,true);assert.equal(req.socket.getProtocol(),'TLSv1.3');
   assert.equal(sha(req.socket.getPeerCertificate().raw),sha(new X509Certificate(tls.clientCertificatePem).raw));
   assert.equal(req.url,'/v1/lifecycle/writer-evidence');assert.equal(req.method,'POST');
   const parts=[];for await(const b of req)parts.push(b);
   const raw=Buffer.concat(parts),q=JSON.parse(raw);assert.equal(raw.toString(),json(q));calls++;seen=q;
   assert.equal(q.domain,'nexowire.lifecycle.boundary.provider.v1');assert.equal(q.action,'READ_INSTALLER_OBSERVER_CORRESPONDENCE');
   assert.equal(q.authorityId,r.authorityId);assert.equal(q.storeId,r.storeId);
   const p=q.payload,c=p.challenge;assert.equal(p.writer,'MANUAL');assert.equal(p.observerSpkiSha256,observer.pin.spkiSha256);
   assert.equal(p.scope.registrationSha256,r.registrationSha256);assert.equal(p.scope.fileIdentitySha256,file);assert.equal(p.scope.operationId,operation.operationId);
   assert.equal(p.scope.intentSha256,operation.intentSha256);assert.deepEqual(c.operation,operation);assert.deepEqual(c.originalBinding,binding);
   assert.equal(c.deviceId,r.deviceId);assert.equal(c.authorityId,r.authorityId);assert.equal(c.storeId,r.storeId);
   assert.equal(c.preparation.sqliteBaselineSha256,measured.baseline);assert.notEqual(c.originalBinding.ledgerEvidenceSha256,c.preparation.sqliteBaselineSha256);
   mode.onRequest?.();
   if(mode.deny){res.writeHead(403);res.end();return;}
   if(mode.delay){res.once('close',()=>closed++);await new Promise(resolve=>setTimeout(resolve,mode.delay));if(res.destroyed)return;}
   const live=measure(),now=clock.now(),inner=json({domain:c.domain,decision:'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_STATUS_ONLY',
     nonce:c.nonce,requestSha256:digest(c),observerSpkiSha256:observer.pin.spkiSha256,observedLedgerEvidenceSha256:live.ledger,
     observedSqliteBaselineSha256:live.baseline,observedApprovedStateSha256:approved.approvedStateSha256,nativeObservationSha256:live.evidence,
     effectAuthorized:false,issuedMs:now,expiresMs:now+1000,...mode.inner});
   let result={payload:inner,proof:sign(null,Buffer.from(inner),(mode.wrongObserver?foreign:observer).privateKey).toString('base64url')};
   if(mode.replay&&prior)result=prior;prior=result;
   const outer=json({domain:q.domain,action:q.action,authorityId:r.authorityId,storeId:r.storeId,nonce:q.nonce,requestSha256:sha(raw),
     issuedMs:now,expiresMs:now+(mode.shortOuter?500:1500),result,...mode.outer});
   const body=Buffer.from(json({payload:Buffer.from(outer).toString('base64url'),signature:sign(null,Buffer.from(outer),(mode.wrongWriter?foreign:participants.MANUAL).privateKey).toString('base64url')}));
   res.writeHead(200,{'content-type':'application/json','content-length':body.length});res.end(body);
  }catch(e){failures.push(e);res.destroy();}
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.deepEqual(failures,[]);});
 const origin='https://127.0.0.1:'+server.address().port;
 const ep=(k,p)=>({...k.pin,caPem:tls.caPem,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,endpoint:origin+p});
 const witness=new ProtectedRecoveryWitnessReadback({...ep(restore,'/v1/lifecycle/readback'),authorityId:r.authorityId,storeId:r.storeId,
   witnessPublicKeyPem:restore.pin.publicKeyPem,witnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256});
 const inPipe=new PassThrough(),outPipe=new PassThrough();outPipe.on('data',b=>pipeBytes+=b.length);
 const pipe=new ProtectedSupervisorStatusPipe(inPipe,outPipe);t.after(()=>pipe.invalidate());
 const config={registration:r,sharedClock:clock,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:directory.pin,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness,
   participants:Object.fromEntries(writers.map(w=>[w,participants[w].pin])),originalAuthorizationSignerSpkiSha256:originalSigner.pin.spkiSha256,restoreWitnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256},
   originalSigner:originalSigner.pin,directory:ep(directory,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(writers.map(w=>[w,ep(participants[w],'/v1/lifecycle/writer-evidence')])),
   ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:{serviceIdentity:'fixture-ack',registrationReceiptSha256:sha('ack-reg'),custodyReceiptSha256:sha('ack-custody')},
   durableOperations:{tenantId:uid(),fileIdentitySha256:file,writer:ep(restore,'/v1/lifecycle/ordinary-writer'),issuance:ep(restore,'/v1/lifecycle/ack-issuance'),supervisorStatusPipe:pipe,
     ordinaryEffect:{consentKey:consent.pin,signerKey:effect.pin,installerIntent:{binding,original}}},
   installerObserver:{observer:observer.pin,approved}};
 if(mode.badTls)config.participants.MANUAL.serverSpkiSha256=sha('bad-tls');
 if(mode.noEnrollment)delete config.installerObserver;
 if(mode.sharedSigner)config.installerObserver.observer=participants.MANUAL.pin;
 const provider=new ProtectedRecoveryRuntimeAdmission(config);
 const forbidden=()=>assert.fail('legacy callback, writer or effect invoked'),db={host:'127.0.0.1',port:5432,database:'fixture',caPem:tls.caPem};
 const c={core:{authorityId:r.authorityId,recoveryWitness:witness,database:db,host:'127.0.0.1',port:15441,privateKeyPem:key().privateKey.export({type:'pkcs8',format:'pem'}).toString(),
   nativeCompletion:{observerPublicKeyPem:key().pin.publicKeyPem},verifyProvenance:forbidden,readProtectedBroker:forbidden,verifyOwnerRevocation:forbidden,verifyNativeDrain:forbidden,readNativeDrainProof:forbidden},
   transfer:{database:db,authority:{authorityId:r.authorityId,recoveryWitness:witness},server:{authorityId:r.authorityId,verifyIndependentProvenance:forbidden}},
   selection:{database:db,authority:{scope:{authorityId:r.authorityId,deviceId:r.deviceId,ownerId:r.grantOwnerId,deviceEpoch:r.deviceEpoch,sessionEpoch:r.sessionEpoch,ownerEpoch:Number(r.ownerEpoch),generation:Number(r.generation)},legacyWitness:witness,verifyProvenance:forbidden},nativeEvidence:{observerPublicKeyPem:key().pin.publicKeyPem}},
   rollbackGuard:{observerPublicKeyPem:observer.pin.publicKeyPem,approved:structuredClone(approved),requestProof:forbidden},
   transferHost:'127.0.0.1',transferPort:15442,selectionHost:'127.0.0.1',selectionPort:15443,startupScope:{ownerId:r.grantOwnerId,targetDeviceId:r.deviceId},verifyTransferRuntimeDrain:forbidden};
 const input={binding,original,operation,preparation};
 return {c,provider,input,config,ledger,baseline,mode,calls:()=>calls,pipeBytes:()=>pipeBytes,seen:()=>seen,closed:()=>closed};
}
const observe=(f,signal)=>prepareR6AuthenticatedInstallerObserverCorrespondence(f.c,f.provider,f.input,signal);
test('actual TLS 1.3 enrolled MANUAL route, two independent signatures, no caller callback or effect pipe',async t=>{
 const f=await fixture(t);
 const x=await observe(f);assert.equal(x.status,'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_MATCHED_STATUS_ONLY');
 assert.equal(x.ledgerEvidenceSha256,f.input.preparation.ledgerEvidenceSha256);assert.equal(x.sqliteBaselineSha256,f.input.preparation.sqliteBaselineSha256);
 for(const k of ['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'])assert.equal(x[k],false);
 assert.equal(f.calls(),1);assert.equal(f.pipeBytes(),0);assert.ok(!Object.hasOwn(x,'payload')&&!Object.hasOwn(x,'proof')&&!Object.hasOwn(x,'grant'));
 await assert.rejects(prepareR6InstallerObserverCorrespondence(f.c,f.provider,f.input,async()=>assert.fail('callback used')),/CALLBACK_DENIED/);
 await assert.rejects(startProtectedTransferAndCoreServices(bindR6ThreeListenerRuntimeConfiguration(f.c,f.provider)),/TRANSFER_R6_ANCHORED_WRITER_SUPERVISOR_REQUIRED/);
 assert.equal(f.calls(),1);assert.equal(f.pipeBytes(),0);
});
test('missing enrollment, substituted baseline and shared writer signer deny before RPC',async t=>{
 const f=await fixture(t,{noEnrollment:true});await assert.rejects(observe(f),/ENROLLMENT_DENIED/);assert.equal(f.calls(),0);
 const g=await fixture(t);g.c.rollbackGuard.approved.sqliteTreeSha256=sha('foreign');await assert.rejects(observe(g),/ENROLLMENT_DENIED/);assert.equal(g.calls(),0);
 await assert.rejects(fixture(t,{sharedSigner:true}),/ENROLLMENT_DENIED/);
});
test('wrong TLS pin, outer signer, inner signer, outer freshness cap, unavailable action deny without fallback',async t=>{
 for(const mode of [{badTls:true},{wrongWriter:true},{wrongObserver:true},{shortOuter:true},{deny:true},{outer:{nonce:sha('foreign')}}]){
   const f=await fixture(t,mode);await assert.rejects(observe(f),/DENIED/);assert.equal(f.pipeBytes(),0);
   assert.equal(f.calls(),mode.badTls?0:1);
 }
});
test('observer must report actual separate measured domains; changed file or replay cannot match',async t=>{
 const f=await fixture(t);writeFileSync(f.ledger,'different ledger');
 await assert.rejects(observe(f),/DENIED/);assert.equal(f.calls(),1);
 const g=await fixture(t,{replay:true});await observe(g);await assert.rejects(observe(g),/DENIED/);assert.equal(g.calls(),2);
});
test('shared clock cancellation and configuration drift discard authenticated response',async t=>{
 const f=await fixture(t,{delay:100});const ac=new AbortController();f.mode.onRequest=()=>ac.abort();
 await assert.rejects(observe(f,ac.signal),/DENIED/);assert.equal(f.pipeBytes(),0);
 const g=await fixture(t);g.mode.onRequest=()=>{g.c.rollbackGuard.approved.sqliteRecords++};
 await assert.rejects(observe(g),/R5_COMPOSITION_CHANGED_DURING_READBACK/);assert.equal(g.pipeBytes(),0);
});
