'use strict';
// Actual loopback TLS 1.3, pinned Ed25519 signatures, exact canonical verifier.
// Provider records and SQL lock are fixtures only; no durable-service custody.
const test=require('node:test'),assert=require('node:assert/strict');
const {createHash,generateKeyPairSync,randomUUID,sign,verify,X509Certificate}=require('node:crypto');
const {createServer}=require('node:https'),{execFileSync}=require('node:child_process');
const {mkdtempSync,readFileSync,writeFileSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os'),path=require('node:path'),Module=require('node:module'),ts=require('typescript');
function compile(p,imports={}){const f=path.resolve(__dirname,'../../src/security/'+p);const out=ts.transpileModule(readFileSync(f,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});assert.equal(out.diagnostics.length,0);const m=new Module(f,module);m.filename=f;const req=m.require.bind(m);m.require=id=>Object.hasOwn(imports,id)?imports[id]:req(id);m._compile(out.outputText,f);return m.exports;}
const installerIntentModule=compile('installer-ordinary-intent.ts');
const sharedClockModule=compile('recovery-runtime-clock.ts');
// TEST ONLY: the exact native addon is built by the Windows fixture workflow.
// No platform spoof, injected wall clock, production fallback or fake addon.
function fixtureClockConfig(){
 if(process.platform!=='win32')return undefined;
 const modulePath=process.env.NX_TEST_PRECISE_CLOCK_PATH;
 assert.ok(modulePath&&path.isAbsolute(modulePath),'build the native precise-clock fixture first');
 const canonical=require('node:fs').realpathSync.native(modulePath);
 const moduleSha256=createHash('sha256').update(readFileSync(canonical)).digest('hex');
 return Object.freeze({modulePath:canonical,moduleSha256});
}
function newFixtureClock(){return sharedClockModule.createRecoveryRuntimeClock(fixtureClockConfig());}

const witnessModule=compile('recovery-provider-readback.ts',{'./recovery-runtime-clock.js':sharedClockModule});
const legacy=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':witnessModule});
const verifier=compile('recovery-boundary-evidence.ts',{'./recovery-runtime-clock.js':sharedClockModule,'./recovery-provider-readback.js':witnessModule,'./recovery-legacy-admission.js':legacy});
const {ProtectedRecoveryRuntimeAdmission,prepareProtectedRecoveryRuntimeComposition,ProtectedSupervisorStatusPipe}=compile('recovery-provider-runtime-admission.ts',{'./installer-ordinary-intent.js':installerIntentModule,'./recovery-runtime-clock.js':sharedClockModule,'./recovery-provider-readback.js':witnessModule,'./recovery-boundary-evidence.js':verifier,'./recovery-legacy-admission.js':legacy});
const {ProtectedRecoveryWitnessReadback}=witnessModule;
const sha=x=>createHash('sha256').update(x).digest('hex'),h=x=>x.repeat(64),uid=randomUUID;
function sort(x){return Array.isArray(x)?x.map(sort):x!==null&&typeof x==='object'?Object.fromEntries(Object.entries(x).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>[k,sort(v)])):x;}
const json=x=>JSON.stringify(sort(x)),digest=x=>sha(json(x));
function key(){const k=generateKeyPairSync('ed25519');return {...k,pin:{publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:sha(k.publicKey.export({type:'spki',format:'der'}))}};}
function envelope(x,k){const b=Buffer.from(json(x));return {payload:b.toString('base64url'),signature:sign(null,b,k.privateKey).toString('base64url')};}
const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
let tls;
test.before(()=>{const dir=mkdtempSync(path.join(tmpdir(),'nx-runtime-proof-'));try{
 const run=(...a)=>execFileSync('openssl',a,{cwd:dir,stdio:'ignore'});run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=NX isolated fixture');
 for(const side of ['server','client']){run('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side);writeFileSync(path.join(dir,side+'.ext'),side==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');run('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext');}
 const read=p=>readFileSync(path.join(dir,p),'utf8'),cert=read('server.pem');tls={ca:read('ca.pem'),cert,key:read('server.key'),clientCertificatePem:read('client.pem'),clientKeyPem:read('client.key'),serverSpkiSha256:sha(new X509Certificate(cert).publicKey.export({type:'spki',format:'der'}))};
 }finally{rmSync(dir,{recursive:true,force:true});}});
async function fixture(t,mode={}){
 const fixtureClock=newFixtureClock(),fixtureNow=()=>fixtureClock.now();
 const original=key(),directory=key(),ack=key(),restore=key(),participant=Object.fromEntries(writers.map(w=>[w,w==='OWNER_DIRECTORY'?directory:key()]));
 const r={authorityId:uid(),storeId:uid(),ownerAccountId:uid(),ownerEpoch:'4',directoryHead:h('a'),deviceId:uid(),installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',directoryId:uid(),directoryGeneration:'11',restoreEpoch:uid(),registrationSha256:h('b'),installationId:uid(),enrollmentId:uid(),grantOwnerId:uid(),deviceEpoch:uid()};
 const a={serviceIdentity:'fixture-ack',registrationReceiptSha256:h('c'),custodyReceiptSha256:h('d')};
 const scopeFields=['authorityId','storeId','ownerAccountId','ownerEpoch','directoryHead','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','generation'];
 const signedScope={...Object.fromEntries(scopeFields.map(k=>[k,r[k]])),purpose:'rollback',transactionSha256:h('e'),authorizationId:uid(),attemptId:uid(),requestId:uid(),challenge:h('f'),requestSha256:h('1'),bindingSha256:h('2'),signerSpkiSha256:original.pin.spkiSha256,deadlineMs:fixtureNow()+20000};
 const raw=(changes={},signer=original,domain='nexowire.recovery.original-authorization.v1')=>Buffer.from(json(envelope({domain,scope:{...signedScope,...changes}},signer)));
 const auth=raw(),scope={...signedScope,envelopeSha256:sha(auth)};let head={sequence:'19',hash:h('3')},transitionSha256=h('4'),state='COMMITTED',ownerEpoch=r.ownerEpoch,history;
 const calls=[],closed=[],problems=[];let approvalExpiresMs;
 const reg=Object.fromEntries(['directoryId','directoryGeneration','restoreEpoch','registrationSha256','installationId','enrollmentId','grantOwnerId','deviceEpoch'].map(k=>[k,r[k]]));
 const ackIdentity={ackSpkiSha256:ack.pin.spkiSha256,ackServiceIdentity:a.serviceIdentity,ackRegistrationReceiptSha256:a.registrationReceiptSha256,ackCustodyReceiptSha256:a.custodyReceiptSha256};
 const snap=()=>({authorityId:r.authorityId,storeId:r.storeId,state,head,transitionSha256,ownerAccountId:r.ownerAccountId,ownerEpoch,directoryHead:r.directoryHead,issuedMs:fixtureNow(),expiresMs:fixtureNow()+4000});
 const server=createServer({key:tls.key,cert:tls.cert,ca:tls.ca,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{try{
  assert.equal(req.socket.authorized,true);assert.equal(req.socket.getProtocol(),'TLSv1.3');const chunks=[];for await(const ch of req)chunks.push(ch);const bytes=Buffer.concat(chunks),q=JSON.parse(bytes);assert.equal(bytes.toString(),json(q));assert.equal(q.authorityId,r.authorityId);assert.equal(q.storeId,r.storeId);calls.push(q.action);let out,k=directory;
  const time={issuedMs:fixtureNow(),expiresMs:fixtureNow()+3000},p=q.payload;
  if(q.action==='READBACK'||q.action==='READ_FROZEN'){k=restore;out={domain:q.domain,nonce:q.nonce,requestSha256:sha(bytes),snapshot:snap(),...(q.action==='READ_FROZEN'?{transition:history}: {})};}
  else {let result;
   if(q.action==='VERIFY_ORIGINAL_AUTHORIZATION'){
    assert.equal(req.url,'/v1/lifecycle/owner-directory');assert.equal(q.domain,'nexowire.lifecycle.runtime-admission.v1');assert.equal(sha(Buffer.from(p.authorization,'base64url')),p.scope.envelopeSha256);
    result={decision:'ADMISSION_EVIDENCE_ONLY',scopeSha256:digest(p.scope),envelopeSha256:p.scope.envelopeSha256,bindingSha256:p.scope.bindingSha256,...reg,ownerAccountId:r.ownerAccountId,ownerEpoch:r.ownerEpoch,directoryHead:r.directoryHead,...ackIdentity,...time,...mode.approval};
    if(mode.approvalTtl!==undefined)result.expiresMs=result.issuedMs+mode.approvalTtl;
    approvalExpiresMs=result.expiresMs;
    if(mode.rotateAfterAdmission)ownerEpoch='5';if(mode.changeTransitionAfterAdmission)transitionSha256=h('9');
   }else if(q.action==='ATTEST_SIGNER_CUSTODY'){
    assert.equal(req.url,'/v1/lifecycle/ack');k=ack;const proofBytes=Buffer.from(p.admissionReceipt.payload,'base64url');assert.ok(verify(null,proofBytes,directory.publicKey,Buffer.from(p.admissionReceipt.signature,'base64url')));const approved=JSON.parse(proofBytes);assert.equal(approved.result.scopeSha256,p.scopeSha256);assert.equal(approved.result.expiresMs,p.admissionExpiresMs);assert.equal(digest(p.admissionReceipt),p.admissionReceiptSha256);result={decision:'CUSTODY_ATTESTATION_ONLY',scopeSha256:p.scopeSha256,head:p.head,admissionReceiptSha256:p.admissionReceiptSha256,admissionExpiresMs:p.admissionExpiresMs,...ackIdentity,...time,expiresMs:Math.min(time.expiresMs,p.admissionExpiresMs),...mode.custody};if(mode.rotateAfterCustody)transitionSha256=h('8');
   }else if(q.action==='READ_V3_DIRECTORY_PROOF'||q.action==='READ_V3_WRITER_PROOF'){
    const s=p.scope,ch=p.challenge;assert.equal(p.authorizationEvidence,auth.toString('base64url'));assert.equal(ch.scopeSha256,digest(s));const common={nonce:ch.nonce,requestSha256:digest(ch),authorityId:r.authorityId,storeId:r.storeId,scopeSha256:ch.scopeSha256,...time};
    if(q.action==='READ_V3_DIRECTORY_PROOF'){result=envelope({...common,domain:'nexowire.lifecycle.owner-directory.v1',directoryId:r.directoryId,directoryGeneration:r.directoryGeneration,restoreEpoch:r.restoreEpoch,registrationSha256:r.registrationSha256,installationId:r.installationId,enrollmentId:r.enrollmentId,ownerAccountId:r.ownerAccountId,ownerEpoch:r.ownerEpoch,directoryHead:r.directoryHead,deviceId:r.deviceId,installationLineageId:r.installationLineageId,resourceId:r.resourceId,bootId:r.bootId,sessionEpoch:r.sessionEpoch,generation:r.generation,originalSignerSpkiSha256:original.pin.spkiSha256,state:'ACTIVE',...mode.innerDirectory},directory);}
    else{k=participant[p.writer];assert.ok(k);result=envelope({...common,domain:'nexowire.lifecycle.writer-fence.v1',writer:p.writer,state:'FENCED',head:ch.head,directoryHead:r.directoryHead,nativeFenceSha256:h('5'),evidenceSha256:h('6'),...(p.writer==='MANUAL'?mode.innerWriter:{})},p.writer==='MANUAL'&&mode.wrongInnerSigner?ack:k);}
   }else throw Error('unexpected provider action');
   out={domain:q.domain,action:q.action,authorityId:r.authorityId,storeId:r.storeId,nonce:mode.wrongNonce?h('0'):q.nonce,requestSha256:sha(bytes),issuedMs:fixtureNow(),expiresMs:fixtureNow()+4000,result};
  }
  if(mode.wrongSignature===q.action)k=original;
  const body=Buffer.from(json(envelope(out,k)));const send=()=>{if(!res.destroyed){res.writeHead(200,{'content-type':'application/json','content-length':body.length});res.end(body);}};
  if(mode.delay===q.action){res.once('close',()=>closed.push(q.action));setTimeout(send,mode.delayMs??400);}else send();
 }catch(e){problems.push(e);res.destroy();}});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.deepEqual(problems,[]);});
 const origin='https://127.0.0.1:'+server.address().port;
 const ep=(k,p)=>({...k.pin,endpoint:origin+p,caPem:tls.ca,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,timeoutMs:mode.timeout??2200});
 const w=new ProtectedRecoveryWitnessReadback({authorityId:r.authorityId,storeId:r.storeId,endpoint:origin+'/v1/lifecycle/readback',caPem:tls.ca,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,witnessPublicKeyPem:restore.pin.publicKeyPem,witnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256});
 const config={sharedClock:fixtureClock,registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:directory.pin,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness:w,participants:Object.fromEntries(writers.map(x=>[x,participant[x].pin])),originalAuthorizationSignerSpkiSha256:original.pin.spkiSha256,restoreWitnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256},originalSigner:original.pin,directory:ep(directory,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(writers.map(x=>[x,ep(participant[x],'/v1/lifecycle/writer-evidence')])),ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:a};
 const client=new ProtectedRecoveryRuntimeAdmission(config);
 let reads=0;const db={async query(sql,args){reads++;assert.match(sql,/lock_recovery_anchor/);assert.deepEqual(args,[r.authorityId]);return {rows:[{lifecycle_store_id:r.storeId,lifecycle_sequence:local.sequence,lifecycle_head:local.hash}]};},release(){assert.fail('caller owns tx');}};let local={...head};
 const composition={core:{authorityId:r.authorityId,recoveryWitness:w},transfer:{authority:{authorityId:r.authorityId,recoveryWitness:w},server:{authorityId:r.authorityId}},selection:{authority:{scope:{authorityId:r.authorityId,deviceId:r.deviceId,ownerId:r.grantOwnerId,deviceEpoch:r.deviceEpoch,sessionEpoch:r.sessionEpoch,ownerEpoch:Number(r.ownerEpoch),generation:Number(r.generation)},legacyWitness:w}},startupScope:{ownerId:r.grantOwnerId,targetDeviceId:r.deviceId}};
 const seedHistory=(changes={})=>{const originalScope={...scope,...changes},previous={...head},originalConsume={sequence:'17',hash:h('7')},terminal={outcome:'NO_EFFECT',evidenceSha256:h('8')},operator={ownerAccountId:r.ownerAccountId,ownerEpoch:r.ownerEpoch,directoryHead:r.directoryHead},leaseId=uid(),next={sequence:String(BigInt(previous.sequence)+1n),hash:sha(json(['nexowire.lifecycle.transition.v1',previous.sequence,previous.hash,String(BigInt(previous.sequence)+1n),['TERMINAL',originalScope,leaseId,originalConsume,terminal,operator]]))};history={kind:'TERMINAL',scope:originalScope,leaseId,previous,next,originalConsume,terminal,operator};head=next;state='FROZEN';transitionSha256=digest(['nexowire.lifecycle.pending.v1',history]);return {previous,next};};
 return {client,config,r,scope,auth,raw,original,ack,restore,head:()=>head,calls,closed,db,reads:()=>reads,composition,seedHistory,approvalExpiresMs:()=>approvalExpiresMs,setState:v=>state=v,setLocal:v=>local=v};
}
/* Reuse only the accepted fixture definitions, not their tests. No live startup. */
const never=new Proxy({}, {get(){throw Error('STARTUP_SIDE_EFFECT_IN_PREFLIGHT');}});
const startup=compile('protected-transfer-services-startup.ts',{
 './recovery-provider-readback.js':witnessModule,'./recovery-legacy-admission.js':legacy,
 './recovery-provider-runtime-admission.js':{ProtectedRecoveryRuntimeAdmission},
 './protected-transfer-service.js':never,'./protected-helper-selection-service.js':never,
 '../agent/protected-postgres-dispatch-pool.js':never,'./protected-helper-rollback-guard.js':never,
 './protected-helper-services-startup.js':never,'../agent/protected-broker-dispatch-service.js':never
});
const correspondence=compile('installer-observer-correspondence.ts',{'./recovery-runtime-clock.js':sharedClockModule,'./recovery-legacy-admission.js':legacy,'./installer-ordinary-intent.js':installerIntentModule});
const {prepareR5ThreeListenerComposition,bindR6ThreeListenerRuntimeConfiguration,prepareR6InstallerObserverCorrespondence}=compile('recovery-r5-runtime-composition.ts',{
 './protected-transfer-services-startup.js':startup,
 './installer-observer-correspondence.js':correspondence,
 './recovery-provider-runtime-admission.js':{ProtectedRecoveryRuntimeAdmission,prepareProtectedRecoveryRuntimeComposition}
});
function complete(f){
 const c=f.composition,d={host:'127.0.0.1',port:5432,database:'fixture',caPem:tls.ca};
 const deny=()=>{throw Error('PREFLIGHT_CALLBACK_INVOKED');};
 Object.assign(c.core,{host:'127.0.0.1',port:15443,database:{...d},privateKeyPem:key().privateKey.export({type:'pkcs8',format:'pem'}).toString(),
  nativeCompletion:{observerPublicKeyPem:key().pin.publicKeyPem},verifyProvenance:deny,readProtectedBroker:deny,
  verifyOwnerRevocation:deny,verifyNativeDrain:deny,readNativeDrainProof:deny});
 c.transfer.database={...d};c.selection.database={...d};c.transfer.server.verifyIndependentProvenance=deny;c.selection.authority.verifyProvenance=deny;
 c.selection.nativeEvidence={observerPublicKeyPem:key().pin.publicKeyPem};c.rollbackGuard={observerPublicKeyPem:key().pin.publicKeyPem};
 Object.assign(c,{transferHost:'127.0.0.1',transferPort:15444,selectionHost:'127.0.0.1',selectionPort:15445,verifyTransferRuntimeDrain:deny});
 return c;
}

test('bound anchored R6 configuration cannot fall through the actual legacy startup factory',async t=>{
 const f=await fixture(t),c=complete(f);
 const bound=bindR6ThreeListenerRuntimeConfiguration(c,f.client);
 assert.equal(bound.r6RuntimeAdmission,f.client);assert.ok(Object.isFrozen(bound));
 await assert.rejects(startup.startProtectedTransferAndCoreServices(bound),/TRANSFER_R6_ANCHORED_WRITER_SUPERVISOR_REQUIRED/);
 assert.equal(f.calls.length,0);assert.equal(f.reads(),0);
});
test('forged R6 provider and mismatched registered scope deny before any pool or listener',async t=>{
 const f=await fixture(t),c=complete(f);
 await assert.rejects(startup.startProtectedTransferAndCoreServices({...c,r6RuntimeAdmission:{assertComposition(){}}}),/TRANSFER_R6_PROVIDER_REQUIRED/);
 const bound=bindR6ThreeListenerRuntimeConfiguration(c,f.client);
 c.selection.authority.scope={...c.selection.authority.scope,deviceId:uid()};
 await assert.rejects(startup.startProtectedTransferAndCoreServices(bound),/COMPOSITION_SCOPE_DENIED/);
 assert.equal(f.calls.length,0);
});

/* New exact composition integration; real owner class and shared clock, signed
 * observer fixture only. No production observer, transaction or native launch. */
const {PassThrough}=require('node:stream');
async function installerFixture(t){
 const f=await fixture(t),c=complete(f),clock=f.client.runtimeClock(),observer=key(),consent=key(),issuer=key();
 const files=Array.from({length:13},(_,i)=>sha('file-'+i)),file=sha('fileIdentity');
 const original={action:'update',attemptId:uid(),operationNonce:sha('op'),registrationSha256:f.r.registrationSha256,
   fileIdentitySha256:file,ledgerEvidenceSha256:sha('ledger'),policySha256:sha('policy'),releaseFileSha256:files,head:f.head()};
 const {head,releaseFileSha256,...rest}=original;
 const binding={...rest,releaseSetSha256:sha(Buffer.concat([Buffer.from('nexowire.installer.release-set.v1\0'),...files.map(x=>Buffer.from(x,'hex'))]))};
 const intentSha256=sha(Buffer.concat([Buffer.from('nexowire.installer.original-intent.v1\0'),Buffer.from([2]),Buffer.from(binding.attemptId,'ascii'),
   ...['operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256'].map(k=>Buffer.from(binding[k],'hex'))]));
 const operation={writer:'MANUAL',operationId:binding.attemptId,operationNonce:binding.operationNonce,intentSha256,head};
 const writer={...f.config.ack,...f.restore.pin,endpoint:new URL('/v1/lifecycle/ordinary-writer',f.config.ack.endpoint).href};
 const pipe=new ProtectedSupervisorStatusPipe(new PassThrough(),new PassThrough());
 t.after(()=>pipe.invalidate());
 const provider=new ProtectedRecoveryRuntimeAdmission({...f.config,sharedClock:clock,durableOperations:{
   tenantId:uid(),fileIdentitySha256:file,writer,issuance:{...writer,endpoint:new URL('/v1/lifecycle/ack-issuance',writer.endpoint).href},
   supervisorStatusPipe:pipe,ordinaryEffect:{consentKey:consent.pin,signerKey:issuer.pin,installerIntent:{binding,original}}}});
 const preparation={status:'INSTALLER_PRODUCT_EVIDENCE_REVIEWED_STATUS_ONLY',attemptId:binding.attemptId,intentSha256,
   releaseSetSha256:binding.releaseSetSha256,policySha256:binding.policySha256,ledgerEvidenceSha256:binding.ledgerEvidenceSha256,
   sqliteBaselineSha256:sha('offline-tree'),targetRuntimeManifestSha256:sha('target'),rollbackRuntimeManifestSha256:sha('rollback'),
   releaseAuthorityId:uid(),releasePublisherSpkiSha256:sha('publisher'),acceptedReleaseSequence:8,
   acceptedReleaseManifestSha256:sha('rollback'),targetReleaseSequence:9,scheduledForwardSha256:sha('scheduled'),
   scheduledForwardExpiresAtMs:clock.now()+5000,reservationStarted:false,activationAuthorized:false,rollbackAuthorized:false,
   effectAuthorized:false,writerQuiescenceVerified:false,productionApproved:false};
 c.rollbackGuard={observerPublicKeyPem:observer.pin.publicKeyPem,approved:{
   runtime:{manifestSha256:preparation.rollbackRuntimeManifestSha256,sourceCommit:'a'.repeat(40),releaseSequence:8,reader:'sqlite-only',schemaVersion:1},
   helperPin:{sha256:sha('helper'),signerSha256:sha('helper-signer')},approvedStateSha256:sha('approved-state'),sqliteTreeSha256:preparation.sqliteBaselineSha256,sqliteRecords:7}};
 const requestProof=async(q)=>{
   assert.equal(q.authorityId,f.r.authorityId);assert.equal(q.storeId,f.r.storeId);assert.equal(q.deviceId,f.r.deviceId);
   assert.deepEqual(q.operation,operation);assert.deepEqual(q.originalBinding,binding);
   const now=clock.now(),payload=json({domain:q.domain,decision:'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_STATUS_ONLY',nonce:q.nonce,
     requestSha256:digest(q),observerSpkiSha256:observer.pin.spkiSha256,observedLedgerEvidenceSha256:q.originalBinding.ledgerEvidenceSha256,
     observedSqliteBaselineSha256:q.preparation.sqliteBaselineSha256,observedApprovedStateSha256:q.approvedStateSha256,
     nativeObservationSha256:sha('native-observation'),effectAuthorized:false,issuedMs:now,expiresMs:now+1000});
   return {payload,proof:sign(null,Buffer.from(payload),observer.privateKey).toString('base64url')};
 };
 return {f,c,provider,input:{binding,original,operation,preparation},requestProof};
}
test('new composition: exact enrolled installer intent, shared provider clock and existing independent observer; startup remains denied',async t=>{
 const x=await installerFixture(t);
 const result=await prepareR6InstallerObserverCorrespondence(x.c,x.provider,x.input,x.requestProof);
 assert.equal(result.status,'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_MATCHED_STATUS_ONLY');assert.equal(result.effectAuthorized,false);
 await assert.rejects(startup.startProtectedTransferAndCoreServices(bindR6ThreeListenerRuntimeConfiguration(x.c,x.provider)),/TRANSFER_R6_ANCHORED_WRITER_SUPERVISOR_REQUIRED/);
 assert.equal(x.f.calls.length,0);assert.equal(x.f.reads(),0);
});
test('new composition: drift during observation, different original intent and shared core observer pin denied',async t=>{
 const x=await installerFixture(t);
 await assert.rejects(prepareR6InstallerObserverCorrespondence(x.c,x.provider,x.input,async q=>{
   const r=await x.requestProof(q);x.c.rollbackGuard.approved.sqliteTreeSha256=sha('drift');return r;
 }),/R5_COMPOSITION_CHANGED_DURING_READBACK/);
 x.c.rollbackGuard.approved.sqliteTreeSha256=x.input.preparation.sqliteBaselineSha256;
 let calls=0;const no=async q=>{calls++;return x.requestProof(q);};
 await assert.rejects(prepareR6InstallerObserverCorrespondence(x.c,x.provider,{...x.input,operation:{...x.input.operation,operationNonce:sha('foreign')}},no),/INSTALLER_ORIGINAL_INTENT_DENIED/);
 x.c.rollbackGuard.observerPublicKeyPem=x.c.core.nativeCompletion.observerPublicKeyPem;
 await assert.rejects(prepareR6InstallerObserverCorrespondence(x.c,x.provider,x.input,no),/TRANSFER_RECOVERY_SIGNER_NOT_INDEPENDENT/);
 assert.equal(calls,0);assert.equal(x.f.calls.length,0);assert.equal(x.f.reads(),0);
});
