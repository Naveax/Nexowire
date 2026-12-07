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
 const original=key(),directory=key(),ack=key(),restore=key(),participant=Object.fromEntries(writers.map(w=>[w,w==='OWNER_DIRECTORY'?directory:key()]));
 const r={authorityId:uid(),storeId:uid(),ownerAccountId:uid(),ownerEpoch:'4',directoryHead:h('a'),deviceId:uid(),installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',directoryId:uid(),directoryGeneration:'11',restoreEpoch:uid(),registrationSha256:h('b'),installationId:uid(),enrollmentId:uid(),grantOwnerId:uid(),deviceEpoch:uid()};
 const a={serviceIdentity:'fixture-ack',registrationReceiptSha256:h('c'),custodyReceiptSha256:h('d')};
 const scopeFields=['authorityId','storeId','ownerAccountId','ownerEpoch','directoryHead','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','generation'];
 const signedScope={...Object.fromEntries(scopeFields.map(k=>[k,r[k]])),purpose:'rollback',transactionSha256:h('e'),authorizationId:uid(),attemptId:uid(),requestId:uid(),challenge:h('f'),requestSha256:h('1'),bindingSha256:h('2'),signerSpkiSha256:original.pin.spkiSha256,deadlineMs:Date.now()+20000};
 const raw=(changes={},signer=original,domain='nexowire.recovery.original-authorization.v1')=>Buffer.from(json(envelope({domain,scope:{...signedScope,...changes}},signer)));
 const auth=raw(),scope={...signedScope,envelopeSha256:sha(auth)};let head={sequence:'19',hash:h('3')},transitionSha256=h('4'),state='COMMITTED',ownerEpoch=r.ownerEpoch,history;
 const calls=[],closed=[],problems=[];let approvalExpiresMs;
 const reg=Object.fromEntries(['directoryId','directoryGeneration','restoreEpoch','registrationSha256','installationId','enrollmentId','grantOwnerId','deviceEpoch'].map(k=>[k,r[k]]));
 const ackIdentity={ackSpkiSha256:ack.pin.spkiSha256,ackServiceIdentity:a.serviceIdentity,ackRegistrationReceiptSha256:a.registrationReceiptSha256,ackCustodyReceiptSha256:a.custodyReceiptSha256};
 const snap=()=>({authorityId:r.authorityId,storeId:r.storeId,state,head,transitionSha256,ownerAccountId:r.ownerAccountId,ownerEpoch,directoryHead:r.directoryHead,issuedMs:Date.now(),expiresMs:Date.now()+4000});
 const server=createServer({key:tls.key,cert:tls.cert,ca:tls.ca,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{try{
  assert.equal(req.socket.authorized,true);assert.equal(req.socket.getProtocol(),'TLSv1.3');const chunks=[];for await(const ch of req)chunks.push(ch);const bytes=Buffer.concat(chunks),q=JSON.parse(bytes);assert.equal(bytes.toString(),json(q));assert.equal(q.authorityId,r.authorityId);assert.equal(q.storeId,r.storeId);calls.push(q.action);let out,k=directory;
  const time={issuedMs:Date.now(),expiresMs:Date.now()+3000},p=q.payload;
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
   out={domain:q.domain,action:q.action,authorityId:r.authorityId,storeId:r.storeId,nonce:mode.wrongNonce?h('0'):q.nonce,requestSha256:sha(bytes),issuedMs:Date.now(),expiresMs:Date.now()+4000,result};
  }
  if(mode.wrongSignature===q.action)k=original;
  const body=Buffer.from(json(envelope(out,k)));const send=()=>{if(!res.destroyed){res.writeHead(200,{'content-type':'application/json','content-length':body.length});res.end(body);}};
  if(mode.delay===q.action){res.once('close',()=>closed.push(q.action));setTimeout(send,mode.delayMs??400);}else send();
 }catch(e){problems.push(e);res.destroy();}});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.deepEqual(problems,[]);});
 const origin='https://127.0.0.1:'+server.address().port;
 const ep=(k,p)=>({...k.pin,endpoint:origin+p,caPem:tls.ca,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,timeoutMs:mode.timeout??2200});
 const w=new ProtectedRecoveryWitnessReadback({authorityId:r.authorityId,storeId:r.storeId,endpoint:origin+'/v1/lifecycle/readback',caPem:tls.ca,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,witnessPublicKeyPem:restore.pin.publicKeyPem,witnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256});
 const config={registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:directory.pin,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness:w,participants:Object.fromEntries(writers.map(x=>[x,participant[x].pin])),originalAuthorizationSignerSpkiSha256:original.pin.spkiSha256,restoreWitnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256},originalSigner:original.pin,directory:ep(directory,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(writers.map(x=>[x,ep(participant[x],'/v1/lifecycle/writer-evidence')])),ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:a};
 const client=new ProtectedRecoveryRuntimeAdmission(config);
 let reads=0;const db={async query(sql,args){reads++;assert.match(sql,/lock_recovery_anchor/);assert.deepEqual(args,[r.authorityId]);return {rows:[{lifecycle_store_id:r.storeId,lifecycle_sequence:local.sequence,lifecycle_head:local.hash}]};},release(){assert.fail('caller owns tx');}};let local={...head};
 const composition={core:{authorityId:r.authorityId,recoveryWitness:w},transfer:{authority:{authorityId:r.authorityId,recoveryWitness:w},server:{authorityId:r.authorityId}},selection:{authority:{scope:{authorityId:r.authorityId,deviceId:r.deviceId,ownerId:r.grantOwnerId,deviceEpoch:r.deviceEpoch,sessionEpoch:r.sessionEpoch,ownerEpoch:Number(r.ownerEpoch),generation:Number(r.generation)},legacyWitness:w}},startupScope:{ownerId:r.grantOwnerId,targetDeviceId:r.deviceId}};
 const seedHistory=(changes={})=>{const originalScope={...scope,...changes},previous={...head},originalConsume={sequence:'17',hash:h('7')},terminal={outcome:'NO_EFFECT',evidenceSha256:h('8')},operator={ownerAccountId:r.ownerAccountId,ownerEpoch:r.ownerEpoch,directoryHead:r.directoryHead},leaseId=uid(),next={sequence:String(BigInt(previous.sequence)+1n),hash:sha(json(['nexowire.lifecycle.transition.v1',previous.sequence,previous.hash,String(BigInt(previous.sequence)+1n),['TERMINAL',originalScope,leaseId,originalConsume,terminal,operator]]))};history={kind:'TERMINAL',scope:originalScope,leaseId,previous,next,originalConsume,terminal,operator};head=next;state='FROZEN';transitionSha256=digest(['nexowire.lifecycle.pending.v1',history]);return {previous,next};};
 return {client,config,r,scope,auth,raw,original,ack,restore,head:()=>head,calls,closed,db,reads:()=>reads,composition,seedHistory,approvalExpiresMs:()=>approvalExpiresMs,setState:v=>state=v,setLocal:v=>local=v};
}

// Synthetic signed wire fixtures ONLY. No native observer, provider commit,
// production provenance or actual rollback effect is asserted by this suite.
// Exact schema independently transcribed from AI03 installer_rollback.py.
const {PassThrough}=require('node:stream');
const purpose='INSTALLER_SAME_ATTEMPT_ROLLBACK';
async function rollbackFixture(t,phase,mutate,mutateEnrollment){
 const f=await fixture(t),c=f.config,r=f.r,clock=f.client.runtimeClock(),issuer=key(),consent=key(),file=h('f'),tenant=uid();
 const original={action:'update',attemptId:uid(),operationNonce:h('1'),registrationSha256:r.registrationSha256,fileIdentitySha256:file,ledgerEvidenceSha256:h('2'),policySha256:h('3'),releaseFileSha256:Array.from({length:13},(_,i)=>sha('file-'+i)),head:{sequence:'17',hash:h('4')}};
 const release=sha(Buffer.concat([Buffer.from('nexowire.installer.release-set.v1'),Buffer.from([0]),...original.releaseFileSha256.map(x=>Buffer.from(x,'hex'))]));
 const {head,releaseFileSha256,...rest}=original,binding={...rest,releaseSetSha256:release};
 const intent=sha(Buffer.concat([Buffer.from('nexowire.installer.original-intent.v1'),Buffer.from([0]),Buffer.from([2]),Buffer.from(original.attemptId,'ascii'),...['operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256'].map(k=>Buffer.from(binding[k],'hex'))]));
 const op={writer:'MANUAL',operationId:original.attemptId,operationNonce:original.operationNonce,intentSha256:intent,head};
 const forwardRecord={state:'CONSUMED',ticketSha256:sha('ticket'),principal:sha(new X509Certificate(tls.clientCertificatePem).raw),sessionBinding:h('7'),reservationBinding:sha('reservation binding'),reservationNonce:sha('reserve nonce'),consentSpkiSha256:consent.pin.spkiSha256,signerSpkiSha256:issuer.pin.spkiSha256,issuanceNonce:sha('issue nonce'),issuanceConsentSha256:sha('issue consent'),expiresMs:clock.now()+1000,consumptionNonce:sha('consume nonce'),consumptionConsentSha256:sha('consume consent'),consumptionBinding:sha('consume binding')};
 const rb={phase,forwardRecord,forwardConsumptionSha256:digest(forwardRecord),forwardTerminalEvidenceSha256:h('6'),forwardSessionBinding:h('7'),currentLedgerEvidenceSha256:h('8'),heldArtifactsSha256:h('9'),...(phase==='SETTLE'?{rollbackConsumptionSha256:sha('rollback'),rollbackSessionBinding:h('c'),rollbackOutcome:'NO_EFFECT',rollbackTerminalEvidenceSha256:sha('terminal')}: {})};
 if(mutateEnrollment)mutateEnrollment(rb,original);
 const inPipe=new PassThrough(),outPipe=new PassThrough(),pipe=new ProtectedSupervisorStatusPipe(inPipe,outPipe,phase==='CONSUME'?'rollback-consume':'rollback-settle');
 const writer={...c.ack,...f.restore.pin,endpoint:new URL('/v1/lifecycle/ordinary-writer',c.ack.endpoint).href};
 const cfg={...c,sharedClock:clock,durableOperations:{tenantId:tenant,fileIdentitySha256:file,writer,issuance:{...writer,endpoint:new URL('/v1/lifecycle/ack-issuance',writer.endpoint).href},supervisorStatusPipe:pipe,ordinaryEffect:{signerKey:issuer.pin,consentKey:consent.pin,installerIntent:{binding,original},installerRollback:rb}}};
 const requests=[],acks=[],proof=Buffer.alloc(32,5),errors=[];
 t.after(()=>{pipe.invalidate();assert.deepEqual(errors,[]);});
 const client=new ProtectedRecoveryRuntimeAdmission(cfg);
 let requestRaw,receiptRaw;
 outPipe.on('data',bytes=>{
  try{
   const q=JSON.parse(bytes);assert.equal(bytes.toString(),json(q)+'\n');
   if(q.command){acks.push(q);assert.equal(q.domain,'nexowire.native-supervisor.effect-pipe.v1');assert.equal(q.command,'ACK_CONSUMPTION');assert.equal(q.requestSha256,sha(requestRaw));assert.equal(q.receiptSha256,sha(receiptRaw));return;}
   requests.push(q);requestRaw=Buffer.from(bytes.subarray(0,bytes.length-1));const p=q.payload;
   assert.equal(q.action,phase==='CONSUME'?'CONSUME_INSTALLER_ROLLBACK':'SETTLE_INSTALLER_ROLLBACK');assert.equal(p.purpose,purpose);
   assert.deepEqual(Object.keys(p).sort(),['scope','reservationSha256','purpose','originalBinding','releaseFileSha256','forwardConsumptionSha256','forwardTerminalEvidenceSha256','currentLedgerEvidenceSha256','operatorEvidence',...(phase==='SETTLE'?['rollbackConsumptionSha256','rollbackOutcome','rollbackTerminalEvidenceSha256']:[])].sort());
   assert.deepEqual(p.originalBinding,binding);assert.deepEqual(p.releaseFileSha256,original.releaseFileSha256);assert.equal(p.reservationSha256,digest(p.scope));assert.equal(p.scope.intentSha256,intent);assert.equal(p.scope.writer,'MANUAL');assert.equal(p.forwardConsumptionSha256,rb.forwardConsumptionSha256);assert.equal(p.forwardTerminalEvidenceSha256,rb.forwardTerminalEvidenceSha256);assert.equal(p.currentLedgerEvidenceSha256,rb.currentLedgerEvidenceSha256);assert.equal(p.operatorEvidence,proof.toString('base64url'));
   const now=clock.now(),common={purpose,reservationSha256:p.reservationSha256,principal:sha(new X509Certificate(tls.clientCertificatePem).raw),sessionBinding:sha('fresh rollback session'),liveBinding:sha('live binding'),consumptionNonce:q.nonce,requestSha256:sha(requestRaw)};
   let result;
   if(phase==='CONSUME'){
    const record={...common,originalBinding:binding,releaseFileSha256:original.releaseFileSha256,forwardConsumptionSha256:rb.forwardConsumptionSha256,forwardTerminalEvidenceSha256:rb.forwardTerminalEvidenceSha256,currentLedgerEvidenceSha256:rb.currentLedgerEvidenceSha256,heldArtifactsSha256:rb.heldArtifactsSha256,consentSpkiSha256:consent.pin.spkiSha256,signerSpkiSha256:issuer.pin.spkiSha256,consentSha256:sha('consent'),nativeEvidenceSha256:sha('native proof'),fenceSha256:sha('fence')};
    const g={domain:'nexowire.provider.installer-rollback-consumed.v1',...common,scopeSha256:p.reservationSha256,attemptId:op.operationId,operationNonce:op.operationNonce,intentSha256:op.intentSha256,fileIdentitySha256:file,registrationSha256:r.registrationSha256,rollbackInventorySha256:original.releaseFileSha256[11],rollbackArchiveSha256:original.releaseFileSha256[8],rollbackConsumptionSha256:digest(record),consumption:record,checkpoint:{sequence:'42',hash:sha('checkpoint')},issuedMs:now,expiresMs:now+1500};
    if(mutate)mutate(g,record,rb);
    result={status:'ROLLBACK_CONSUMED_ONCE_UNKNOWN',reservationSha256:p.reservationSha256,purpose,effectAuthorized:true,grant:envelope(g,issuer)};
   }else{
    result={status:'SETTLED',reservationSha256:p.reservationSha256,purpose,effectAuthorized:false,rollbackState:'SETTLED',rollbackConsumptionSha256:rb.rollbackConsumptionSha256,rollbackOutcome:rb.rollbackOutcome,rollbackTerminalEvidenceSha256:rb.rollbackTerminalEvidenceSha256};
    if(mutate)mutate(result,null,rb);
   }
   const response={domain:q.domain,action:q.action,authorityId:q.authorityId,storeId:q.storeId,nonce:q.nonce,requestSha256:sha(requestRaw),issuedMs:now,expiresMs:now+1800,result};
   receiptRaw=Buffer.from(json(envelope(response,f.restore)));inPipe.write(Buffer.concat([receiptRaw,Buffer.from([10])]));
  }catch(e){errors.push(e);pipe.invalidate();}
 });
 return {client,pipe,op,proof,requests,acks,rb};
}
test('new rollback wire: separate consume action exact signed record and raw delivery ACK, no grant export',async t=>{
 const f=await rollbackFixture(t,'CONSUME');
 await assert.rejects(f.client.consumeInstallerEffectForProtectedHost(f.op,f.proof,f.proof),/EFFECT_CHAIN_DENIED/);
 await assert.rejects(f.client.settleInstallerRollback(f.op,f.proof),/INSTALLER_ROLLBACK_SETTLEMENT_DENIED/);
 await assert.rejects(f.client.consumeInstallerRollbackForProtectedHost({...f.op,operationNonce:h('2')},f.proof),/INSTALLER_ORIGINAL_INTENT_DENIED/);
 assert.equal(f.requests.length,0);
 const result=await f.client.consumeInstallerRollbackForProtectedHost(f.op,f.proof);
 assert.equal(result.status,'ROLLBACK_CONSUMPTION_OBSERVED_UNKNOWN');assert.equal(result.effectAuthorized,false);assert.equal(result.purpose,purpose);
 assert.deepEqual(Object.keys(result).sort(),['effectAuthorized','purpose','reservationSha256','rollbackConsumptionSha256','status']);assert.equal(f.acks.length,1);
 await assert.rejects(f.client.consumeInstallerRollbackForProtectedHost(f.op,f.proof),/INSTALLER_ROLLBACK_CHAIN_DENIED/);assert.equal(f.requests.length,1);
});
test('new rollback wire: forward grant/domain, old session, foreign ledger, wrong purpose/pin and expiry denied before ACK',async t=>{
 for(const change of [
  (g,c)=>{g.domain='nexowire.provider.ordinary-effect-consumed.v1';},
  (g,c,b)=>{g.sessionBinding=b.forwardSessionBinding;c.sessionBinding=b.forwardSessionBinding;g.rollbackConsumptionSha256=digest(c);},
  (g,c)=>{c.currentLedgerEvidenceSha256=h('a');g.rollbackConsumptionSha256=digest(c);},
  (g,c)=>{g.purpose='INSTALLER_FORWARD';},
  (g,c)=>{c.consentSpkiSha256=h('a');g.rollbackConsumptionSha256=digest(c);},
  (g,c)=>{c.heldArtifactsSha256=h('a');g.rollbackConsumptionSha256=digest(c);},
  (g,c)=>{g.rollbackConsumptionSha256=h('a');},
  (g,c)=>{g.expiresMs=g.issuedMs+2001;},
  (g,c)=>{g.expiresMs=g.issuedMs-1;}
 ]){
  const f=await rollbackFixture(t,'CONSUME',change);
  await assert.rejects(f.client.consumeInstallerRollbackForProtectedHost(f.op,f.proof),/RECOVERY_RUNTIME_/);
  assert.equal(f.acks.length,0);assert.equal(f.requests.length,1);
 }
});
test('new rollback wire: explicit separate NO_EFFECT settlement is terminal status only, never delivery ACK',async t=>{
 const f=await rollbackFixture(t,'SETTLE');
 await assert.rejects(f.client.consumeInstallerRollbackForProtectedHost(f.op,f.proof),/INSTALLER_ROLLBACK_CHAIN_DENIED/);
 const r=await f.client.settleInstallerRollback(f.op,f.proof);
 assert.equal(r.rollbackState,'SETTLED');assert.equal(r.rollbackOutcome,'NO_EFFECT');assert.equal(r.effectAuthorized,false);assert.equal(f.acks.length,0);
 await assert.rejects(f.client.settleInstallerRollback(f.op,f.proof),/INSTALLER_ROLLBACK_SETTLEMENT_DENIED/);assert.equal(f.requests.length,1);
});
test('new rollback wire: settlement cannot return grant or replace original rollback terminal result',async t=>{
 for(const change of [r=>{r.effectAuthorized=true;r.grant={};},r=>{r.rollbackOutcome='APPLIED';},r=>{r.rollbackConsumptionSha256=h('a');}]){
  const f=await rollbackFixture(t,'SETTLE',change);
  await assert.rejects(f.client.settleInstallerRollback(f.op,f.proof),/RECOVERY_RUNTIME_/);
  assert.equal(f.acks.length,0);
 }
});

test('owner union: malformed forward record, foreign pins, digest/session mismatch and repeated nonces fail before any RPC',async t=>{
 const changes=[
  b=>{delete b.forwardRecord;},
  b=>{b.forwardConsumptionSha256=h('a');},
  b=>{b.forwardSessionBinding=h('a');},
  b=>{b.forwardRecord.state='ISSUED';b.forwardConsumptionSha256=digest(b.forwardRecord);},
  b=>{b.forwardRecord.principal=h('a');b.forwardConsumptionSha256=digest(b.forwardRecord);},
  b=>{b.forwardRecord.consentSpkiSha256=h('a');b.forwardConsumptionSha256=digest(b.forwardRecord);},
  b=>{b.forwardRecord.signerSpkiSha256=h('a');b.forwardConsumptionSha256=digest(b.forwardRecord);},
  b=>{b.forwardRecord.reservationNonce=b.forwardRecord.issuanceNonce;b.forwardConsumptionSha256=digest(b.forwardRecord);},
  (b,o)=>{b.forwardRecord.consumptionNonce=o.operationNonce;b.forwardConsumptionSha256=digest(b.forwardRecord);},
  b=>{b.forwardRecord.expiresMs=0;b.forwardConsumptionSha256=digest(b.forwardRecord);},
  b=>{b.forwardRecord.ticketSha256=h('0');b.forwardConsumptionSha256=digest(b.forwardRecord);},
  b=>{b.forwardRecord.extra=true;b.forwardConsumptionSha256=digest(b.forwardRecord);}
 ];
 for(const phase of ['CONSUME','SETTLE'])for(const change of changes)await assert.rejects(rollbackFixture(t,phase,undefined,change),/RECOVERY_RUNTIME_/);
});
test('owner union: enrolled full forward record is snapshotted before RPC',async t=>{
 const f=await rollbackFixture(t,'CONSUME');
 f.rb.forwardRecord.sessionBinding=sha('caller mutation');
 f.rb.forwardRecord.consumptionNonce=sha('caller mutation nonce');
 const result=await f.client.consumeInstallerRollbackForProtectedHost(f.op,f.proof);
 assert.equal(result.effectAuthorized,false);assert.equal(f.acks.length,1);assert.equal(f.requests.length,1);
});
