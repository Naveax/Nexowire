'use strict';
// Real loopback TLS 1.3 + Ed25519 signatures. Remote state and SQL are
// deliberately synthetic, never durable-provider/native/production evidence.
const test=require('node:test');
const assert=require('node:assert/strict');
const {createHash,generateKeyPairSync,randomUUID,sign,X509Certificate}=require('node:crypto');
const {createServer}=require('node:https');
const {execFileSync}=require('node:child_process');
const {mkdtempSync,readFileSync,writeFileSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join}=require('node:path');
const {canonical,successor,transitionDigest}=require('../ai02/legacy-terminal-cas-orchestration-review.cjs');
const {reconcilePendingJob,reconstructPendingJob,successor:jobSuccessor,transitionDigest:jobDigest}=require('./transfer-pending-job-provider-review.cjs');
const sha=x=>createHash('sha256').update(x).digest('hex'),digest=x=>sha(canonical(x)),hex=n=>String(n).repeat(64);
const clone=x=>structuredClone(x),same=(a,b)=>canonical(a)===canonical(b);
const names=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
const terminalNames=['HELPER_RUNTIME','HELPER_DEPLOYMENT','CORE_WRITER','TRANSFER_SOURCE','TRANSFER_TARGET'];
const consent=Buffer.alloc(64,7);
let tls;
test.before(()=>{
 const root=mkdtempSync(join(tmpdir(),'nx-ai07-pending-mtls-'));try{
 const run=(...args)=>execFileSync('openssl',args,{cwd:root,stdio:'ignore'});
 run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=NX synthetic CA');
 for(const side of ['server','client']){
  run('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side);
  writeFileSync(join(root,side+'.ext'),side==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
  run('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext');
 }
 const read=p=>readFileSync(join(root,p),'utf8'),cert=read('server.pem');tls={ca:read('ca.pem'),cert,key:read('server.key'),clientCertificatePem:read('client.pem'),clientKeyPem:read('client.key'),serverSpkiSha256:sha(new X509Certificate(cert).publicKey.export({type:'spki',format:'der'}))};
 }finally{rmSync(root,{recursive:true,force:true});}
});

const spki=k=>sha(k.publicKey.export({type:'spki',format:'der'}));
const signed=(v,k)=>{const b=Buffer.from(canonical(v));return {payload:b.toString('base64url'),signature:sign(null,b,k.privateKey).toString('base64url')};};
const prev=t=>({sequence:t.previousSequence,hash:t.previousHash}),next=t=>({sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash});
function poolFor(before,mode={}){
 let durable=clone(before),stages=0,commits=0;const releases=[];
 const pool={async connect(){let local=clone(durable);return {async query(sql,args){
  if(sql==='BEGIN'||sql.startsWith('SET '))return {rows:[]};
  if(sql.includes('read_pending_transfer_job'))return {rows:[{record:clone(local)}]};
  if(sql.includes('stage_pending_transfer_job')){
   stages++;const tr=JSON.parse(args[0]),pl=JSON.parse(args[3]);assert.equal(args[1],local.job);assert.equal(args[2],local.claim);assert.equal(tr.jobSha256,sha(local.job));assert.equal(tr.claimSha256,sha(local.claim));assert.equal(tr.planSha256,sha(args[3]));assert.deepEqual(prev(tr),local.head);
   const j=JSON.parse(local.job);local={...local,head:next(tr),job:JSON.stringify({...j,pending_id:null,confirmed_offset:pl.offset,stage_created:pl.stageCreated,state:pl.state,final_receipt:pl.finalReceipt,final_commit:pl.finalCommit})};return {rows:[{head:tr.nextHash}]};
  }
  if(sql==='COMMIT'){commits++;if(mode.commit==='lost-before')throw Error('FIXTURE_COMMIT_UNKNOWN');durable=clone(local);if(mode.commit==='lost-after')throw Error('FIXTURE_COMMIT_UNKNOWN');return {rows:[]};}
  if(sql==='ROLLBACK')return {rows:[]};throw Error('unexpected SQL');
 },release(destroy){releases.push(destroy);}};}};
 return {pool,stages:()=>stages,commits:()=>commits,releases,record:()=>clone(durable)};
}
async function fixture(t,mode={}){
 const authorityId=randomUUID(),storeId=randomUUID(),ownerAccountId=randomUUID(),jobId=randomUUID(),requestId=randomUUID(),ownerId=randomUUID(),devices=[randomUUID(),randomUUID()],directoryId=randomUUID(),restoreEpoch=randomUUID();
 const ks=['witness','directory','TRANSFER_SOURCE','TRANSFER_TARGET','native','transfer'],keys=Object.fromEntries(ks.map(n=>[n,generateKeyPairSync('ed25519')]));
 const kind=mode.kind??'write',outcome=mode.outcome??'APPLIED',state=mode.state??'ACTIVE',targetPath='C:\\ProgramData\\Nexowire\\target\\file.bin';
 const b={id:jobId,ownerId,projectId:'fixture',sourceDeviceId:devices[0],targetDeviceId:devices[1],sourcePath:'C:\\ProgramData\\Nexowire\\source\\file.bin',targetPath,stagePath:targetPath+'.nexowire-upload-'+jobId+'.part',size:mode.empty?0:3,sha256:sha(mode.empty?'':'abc')};
 const p={kind,requestId,epoch:1,offset:kind==='publish'?b.size:0,length:kind==='publish'?0:b.size,sha256:b.sha256,dispatched:true};
 const j={id:jobId,authority_id:authorityId,owner_id:ownerId,project_id:b.projectId,source_device_id:devices[0],target_device_id:devices[1],target_path_key:targetPath.toLowerCase(),binding:b,epoch:mode.rotated?2:1,lease_hash:mode.rotated?hex(9):hex(1),confirmed_offset:p.offset,stage_created:kind==='publish',pending_id:requestId,state,final_receipt:null,final_commit:null};
 const c0={request_id:requestId,job_id:jobId,claim_id:randomUUID(),epoch:1,lease_hash:hex(1),intent_hash:hex(2),intent:p,state:'UNKNOWN',legacy_terminal:null};
 const term={authorityId,storeId,kind:'TRANSFER_CLAIM',rowId:requestId,originalSha256:sha(JSON.stringify(c0)),jobSha256:sha(JSON.stringify(j)),originalState:'UNKNOWN',previousSequence:'3',previousHash:hex(3),outcome,evidenceSha256:hex(4),ownerAccountId,ownerEpoch:'1',directoryHead:hex(5),frozenWitnessSha256:hex(6)};
 term.nextHash=successor(term);
 const record={authorityId,storeId,head:next(term),job:JSON.stringify(j),claim:JSON.stringify({...c0,state:outcome,legacy_terminal:term}),devices};
 const plan={outcome,offset:j.confirmed_offset,stageCreated:j.stage_created,state,finalReceipt:null,finalCommit:null};
 if(outcome==='APPLIED'){
  if(kind==='write'){plan.offset+=p.length;plan.stageCreated=true;}
  else{
   const {finalTransferSigningBytes}=await import('../../src/agent/native-transfer-publisher.ts');
   const r={jobId,requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
   plan.finalReceipt={...r,proof:sign(null,finalTransferSigningBytes(b,r),keys.native.privateKey).toString('base64url')};plan.finalCommit={jobId,requestId,epoch:p.epoch,sha256:b.sha256,commitId:randomUUID()};plan.state='COMPLETE';
  }
 }
 const beforeHash=hex(7),afterHash=outcome==='NO_EFFECT'?beforeHash:hex(8);
 const archive=()=>{
  if(kind!=='publish'||outcome!=='APPLIED'||mode.missingArchive)return null;
  const action=mode.archiveAction??'recover-commit',d='nexowire.large-transfer-authority.v1',nonce=hex(3);
  const scope={ownerId:b.ownerId,projectId:b.projectId,sourceDeviceId:b.sourceDeviceId,targetDeviceId:b.targetDeviceId};
  const args=action==='recover-commit'?{binding:b,intent:p}:{binding:b,intent:p,receipt:plan.finalReceipt};
  const request=JSON.stringify({domain:d,authorityId,role:'hub',scope,action,nonce,args});
  const cm=mode.badArchivedCommit?{...plan.finalCommit,commitId:randomUUID()}:plan.finalCommit;
  const result=action==='recover-commit'?{receipt:plan.finalReceipt,commit:cm}:cm;
  const payload=JSON.stringify({domain:d,authorityId,nonce,action,requestSha256:mode.badArchiveRequest?hex(0):sha(request),result});
  return {request,response:{payload,proof:sign(null,Buffer.from(payload,'utf8'),keys[mode.badArchiveSigner?'native':'transfer'].privateKey).toString('base64url')}};
 };
 const originalArchive=archive();
 function nativeReceipt(pl=plan){return outcome==='NO_EFFECT'?null:signed({domain:'nexowire.native-transfer.pending-durable.v1',authorityId,storeId,jobId,requestId,claimId:c0.claim_id,epoch:c0.epoch,leaseHash:c0.lease_hash,intentSha256:c0.intent_hash,offset:p.offset,length:p.length,sha256:p.sha256,plan:pl,durableStateSha256:afterHash},keys[mode.badNativeSignature?'directory':'native']);}
 const actions=[],config={authorityId,storeId,directoryId,directoryGeneration:'7',restoreEpoch,registrationSha256:hex(3),originalSignerSpkiSha256:hex(4),recoveryAckSpkiSha256:hex(5),originalNativeSpkiSha256:spki(keys.native),originalNativePublicKeyPem:keys.native.publicKey.export({type:'spki',format:'pem'}).toString(),originalTransferAuthoritySpkiSha256:spki(keys.transfer),originalTransferAuthorityPublicKeyPem:keys.transfer.publicKey.export({type:'spki',format:'pem'}).toString()};
 let head=clone(record.head),pending,appended,history,freeze=false,owner=ownerAccountId,ownerEpoch='1',directoryHead=hex(5);
 const snapshot=()=>({authorityId,storeId,head,state:'FROZEN',ownerAccountId:owner,ownerEpoch,directoryHead,frozenWitnessSha256:appended?jobDigest(appended):legacyDigest(),expiresMs:Date.now()+4000});
 function legacyDigest(){return transitionDigest(term);}
 const receipt=(tr,state)=>({state,transitionSha256:jobDigest(tr),head:state==='FROZEN_PENDING'?prev(tr):next(tr)});
 const server=createServer({key:tls.key,cert:tls.cert,ca:tls.ca,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{
  try{
   assert.equal(req.socket.authorized,true);assert.equal(req.socket.getProtocol(),'TLSv1.3');const chunks=[];for await(const x of req)chunks.push(x);const raw=Buffer.concat(chunks),q=JSON.parse(raw);assert.equal(q.authorityId,authorityId);assert.equal(q.storeId,storeId);assert.equal(raw.toString(),canonical(q));actions.push(q.action);
   const {action,payload:v}=q;let result,key='witness';
   if(action==='READ_FROZEN_PENDING_JOB_STATE')result=snapshot();
   else if(action==='READ_PENDING_TERMINAL_CLAIM'){result={challengeSha256:digest(v.challenge),currentHead:head,terminal:term,receipt:{state:'FROZEN_APPENDED',transitionSha256:legacyDigest(),head:next(term)}};if(mode.badTerminal)result.receipt.transitionSha256=hex(0);}
   else if(action==='VERIFY_PENDING_JOB_MUTATION'||action==='VERIFY_PENDING_JOB_RECONSTRUCTION'){
    key='directory';const ch=v.challenge;assert.equal(v.operatorEvidence,consent.toString('base64url'));
    result={decision:action.endsWith('RECONSTRUCTION')?'PENDING_JOB_RECONSTRUCTION_ONLY':'PENDING_JOB_MUTATION_ONLY',challengeSha256:digest(ch),directoryId,directoryGeneration:'7',restoreEpoch,registrationSha256:hex(3),ownerAccountId:owner,ownerEpoch,directoryHead,devices:ch.devices,originalNativeSpkiSha256:config.originalNativeSpkiSha256,originalTransferAuthoritySpkiSha256:config.originalTransferAuthoritySpkiSha256,expiresMs:Date.now()+3000};
    if(mode.badDecision)result.decision='TERMINAL_STATUS_ONLY';
   }else if(action==='READ_PENDING_JOB_FENCE'){
    key=v.writer;const pl=clone(plan);if(mode.badOffset)pl.offset++;if(mode.badPublication)pl.finalReceipt={...pl.finalReceipt,proof:'A'.repeat(86)};if(mode.disagree&&key==='TRANSFER_TARGET')pl.offset++;
    const evidence={plan:pl,nativeReceipt:mode.missingNative?null:nativeReceipt(pl),archivedCommit:originalArchive};
    result={challengeSha256:digest(v.challenge),writer:v.writer,deviceId:v.deviceId,permanentlyFenced:mode.noFence!==v.writer,intentSha256:c0.intent_hash,offset:p.offset,length:p.length,sha256:p.sha256,beforeSha256:beforeHash,afterSha256:mode.changedNoEffect?hex(0):afterHash,noWriteOrPublication:outcome==='NO_EFFECT',planSha256:digest(pl),nativeReceiptSha256:digest(evidence.nativeReceipt),archivedCommitSha256:digest(originalArchive),evidence:key==='TRANSFER_TARGET'||mode.sourceCarriesEvidence?evidence:null,expiresMs:Date.now()+3000};
    if(mode.tamperedEvidence&&key==='TRANSFER_TARGET')result.evidence={...evidence,plan:{...pl,offset:pl.offset+1}};
    if(mode.wrongDevice===v.writer)result.deviceId=randomUUID();
   }else if(action==='PREPARE_FROZEN_PENDING_JOB'){
    assert.equal(pending,undefined);assert.equal(v.originalJob,record.job);assert.equal(v.originalClaim,record.claim);assert.equal(v.transition.nextHash,jobSuccessor(v.transition));assert.equal(v.transition.evidenceSha256,digest(v.proofs));
    pending=clone(v.transition);history={transition:pending,originalJob:v.originalJob,originalClaim:v.originalClaim,challenge:v.challenge,proofs:v.proofs};result=receipt(pending,'FROZEN_PENDING');if(mode.lostPrepare){req.socket.destroy();return;}
   }else if(action==='APPEND_FROZEN_PENDING_JOB'){
    assert.deepEqual(v.transition,pending);appended=clone(pending);head=next(appended);result=receipt(appended,'FROZEN_APPENDED');if(mode.lostAppend){req.socket.destroy();return;}
   }else if(action==='FREEZE_PENDING_JOB_UNKNOWN'){
    freeze=true;assert.deepEqual(v.transition,pending);result={state:'FROZEN_UNKNOWN',transitionSha256:jobDigest(pending),head};
   }else if(action==='READ_FROZEN_PENDING_JOB_HISTORY'){
    assert.ok(appended);result={...clone(history),snapshot:snapshot(),receipt:receipt(appended,'FROZEN_APPENDED')};
    if(mode.badHistory)result.originalJob=result.originalJob.replace('"confirmed_offset":0','"confirmed_offset":1');
    if(mode.oversizedHistory)result.padding='x'.repeat(33000);
   }else throw Error('unexpected provider action '+action);
   const body={domain:q.domain,action,authorityId,storeId,nonce:q.nonce,requestSha256:sha(raw),issuedMs:Date.now(),expiresMs:Date.now()+4500,result};
   const env=signed(body,keys[mode.wrongSigner===action?'directory':key]),out=Buffer.from(JSON.stringify(env));res.writeHead(200,{'content-type':'application/json','content-length':out.length});res.end(out);
  }catch(e){res.destroy(e);}
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>{server.closeAllConnections();server.close(resolve);}));
 const origin='https://127.0.0.1:'+server.address().port;
 const endpoint=(n,path)=>({endpoint:origin+path,caPem:tls.ca,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,publicKeyPem:keys[n].publicKey.export({type:'spki',format:'pem'}).toString(),signerSpkiSha256:spki(keys[n])});
 config.witness=endpoint('witness','/v1/lifecycle/transition');config.directory=endpoint('directory','/v1/lifecycle/owner-directory');config.participants=Object.fromEntries(['TRANSFER_SOURCE','TRANSFER_TARGET'].map(n=>[n,endpoint(n,'/v1/lifecycle/writer-evidence')]));
 return {record,config,plan,actions,term,bindPostgresOriginal(job,claim){assert.equal(pending,undefined);record.job=job;term.jobSha256=sha(job);term.originalSha256=sha(claim);term.nextHash=successor(term);record.head=next(term);head=clone(record.head);},bindPostgresTerminal(claim){assert.deepEqual(JSON.parse(claim).legacy_terminal,term);record.claim=claim;},freeze:()=>freeze,run:(p,s)=>reconcilePendingJob(p.pool,config,jobId,requestId,consent,s),reconstruct:(p,s)=>reconstructPendingJob(p.pool,config,jobId,requestId,consent,s),rotate(){owner=randomUUID();ownerEpoch='2';directoryHead=hex(9);}};
}
test('APPLIED original write and both signed fences reconcile only job progress on same frozen head',async t=>{
 const f=await fixture(t),p=poolFor(f.record);const r=await f.run(p);assert.equal(r.status,'PENDING_JOB_RECORDED_FROZEN');assert.equal(p.stages(),1);assert.equal(p.commits(),1);assert.equal(JSON.parse(p.record().job).confirmed_offset,3);assert.equal(JSON.parse(p.record().job).pending_id,null);assert.equal(p.record().claim,f.record.claim);assert.equal(f.actions.filter(a=>a==='APPEND_FROZEN_PENDING_JOB').length,1);
});
test('NO_EFFECT leaves durable fields unchanged; empty write has stage creation only',async t=>{
 for(const mode of [{outcome:'NO_EFFECT'},{empty:true},{rotated:true}]){
  const f=await fixture(t,mode),p=poolFor(f.record);await f.run(p);const before=JSON.parse(f.record.job),after=JSON.parse(p.record().job);
  assert.deepEqual(after,{...before,pending_id:null,confirmed_offset:f.plan.offset,stage_created:f.plan.stageCreated,state:f.plan.state,final_receipt:null,final_commit:null});assert.equal(p.record().claim,f.record.claim);
 }
});
test('publication accepts exact original enrolled native signature and original commit',async t=>{
 const f=await fixture(t,{kind:'publish'}),p=poolFor(f.record);await f.run(p);const j=JSON.parse(p.record().job);assert.equal(j.state,'COMPLETE');assert.deepEqual(j.final_receipt,f.plan.finalReceipt);assert.deepEqual(j.final_commit,f.plan.finalCommit);
 const x=await fixture(t,{kind:'publish',badPublication:true}),bad=poolFor(x.record);await assert.rejects(x.run(bad),/PUBLICATION.*DENIED/);assert.equal(bad.stages(),0);assert.ok(!x.actions.includes('PREPARE_FROZEN_PENDING_JOB'));
});
test('publication requires exact archived authority response, separate signer and original commit ID',async t=>{
 for(const mode of [{missingArchive:true},{badArchiveSigner:true},{badArchiveRequest:true},{badArchivedCommit:true}]){
  const f=await fixture(t,{kind:'publish',...mode}),p=poolFor(f.record);await assert.rejects(f.run(p),/ARCHIVED_COMMIT.*DENIED/);assert.equal(p.stages(),0);assert.deepEqual(p.record(),f.record);assert.ok(!f.actions.includes('PREPARE_FROZEN_PENDING_JOB'));
 }
 const f=await fixture(t,{kind:'publish',archiveAction:'commit-recovered'}),p=poolFor(f.record);await f.run(p);assert.deepEqual(JSON.parse(p.record().job).final_commit,f.plan.finalCommit);
});
test('terminal claim alone, absent durable proof, invalid signer and wrong offset cannot stage',async t=>{
 for(const [mode,re] of [[{badTerminal:true},/TERMINAL_RECEIPT_DENIED/],[{missingNative:true},/SIGNATURE_DENIED/],[{badNativeSignature:true},/SIGNATURE_DENIED/],[{badOffset:true},/WRITE_DENIED/],[{badDecision:true},/DIRECTORY_DENIED/]]){
  const f=await fixture(t,mode),p=poolFor(f.record);await assert.rejects(f.run(p),re);assert.equal(p.stages(),0);assert.deepEqual(p.record(),f.record);assert.ok(!f.actions.includes('PREPARE_FROZEN_PENDING_JOB'));
 }
});
test('both endpoints, exact device, permanent fence and unchanged NO_EFFECT durable bytes required',async t=>{
 for(const [mode,re] of [[{noFence:'TRANSFER_SOURCE'},/FENCE_DENIED/],[{noFence:'TRANSFER_TARGET'},/FENCE_DENIED/],[{wrongDevice:'TRANSFER_TARGET'},/FENCE_DENIED/],[{disagree:true},/ENDPOINT_DISAGREEMENT/],[{outcome:'NO_EFFECT',changedNoEffect:true},/FENCE_DENIED/],[{wrongSigner:'READ_PENDING_JOB_FENCE'},/SIGNATURE_DENIED/]]){
  const f=await fixture(t,mode),p=poolFor(f.record);await assert.rejects(f.run(p),re);assert.equal(p.stages(),0);assert.ok(!f.actions.includes('PREPARE_FROZEN_PENDING_JOB'));
 }
});
test('compact independent digests are mandatory; oversize history retains transport limit and rolls back',async t=>{
 for(const [mode,re] of [[{sourceCarriesEvidence:true},/EVIDENCE_SHAPE_DENIED/],[{tamperedEvidence:true},/EVIDENCE_DIGEST_DENIED/]]){
  const f=await fixture(t,mode),p=poolFor(f.record);await assert.rejects(f.run(p),re);assert.equal(p.stages(),0);assert.deepEqual(p.record(),f.record);assert.ok(!f.actions.includes('PREPARE_FROZEN_PENDING_JOB'));
 }
 const f=await fixture(t,{kind:'publish',oversizedHistory:true}),p=poolFor(f.record);await assert.rejects(f.run(p),/HTTP_DENIED/);assert.equal(p.commits(),0);assert.equal(f.freeze(),true);assert.deepEqual(p.record(),f.record);
});
test('lost prepare remains frozen without SQL stage or automatic retry',async t=>{
 const f=await fixture(t,{lostPrepare:true}),p=poolFor(f.record);await assert.rejects(f.run(p));assert.equal(p.stages(),0);assert.equal(f.freeze(),true);assert.deepEqual(p.record(),f.record);assert.equal(f.actions.filter(a=>a==='PREPARE_FROZEN_PENDING_JOB').length,1);
});
test('witness-ahead after lost append reconstructs exact historical SQL only; already-next is read-only',async t=>{
 const f=await fixture(t,{lostAppend:true}),p=poolFor(f.record);await assert.rejects(f.run(p));assert.equal(f.freeze(),true);assert.deepEqual(p.record(),f.record);const pre=f.actions.length;
 const r=await f.reconstruct(p);assert.equal(r.reconstructed,true);assert.equal(JSON.parse(p.record().job).pending_id,null);assert.equal(p.commits(),1);assert.equal(p.stages(),2);assert.equal(p.record().claim,f.record.claim);
 assert.ok(!f.actions.slice(pre).some(a=>['PREPARE_FROZEN_PENDING_JOB','APPEND_FROZEN_PENDING_JOB','READ_PENDING_JOB_FENCE'].includes(a)));
 const before=p.stages();assert.equal((await f.reconstruct(p)).reconstructed,false);assert.equal(p.stages(),before);assert.equal(p.commits(),1);
});
test('ambiguous COMMIT before/after persistence destroys connection and reconstructs without second external append',async t=>{
 for(const commit of ['lost-before','lost-after']){
  const f=await fixture(t),p=poolFor(f.record,{commit});await assert.rejects(f.run(p),/COMMIT_UNKNOWN/);assert.ok(p.releases.includes(true));assert.equal(f.freeze(),true);
  const fresh=poolFor(p.record()),pre=f.actions.length;const result=await f.reconstruct(fresh);assert.equal(result.reconstructed,commit==='lost-before');assert.equal(JSON.parse(fresh.record().job).pending_id,null);assert.equal(fresh.stages(),commit==='lost-before'?1:0);assert.ok(!f.actions.slice(pre).some(a=>a.startsWith('PREPARE')||a.startsWith('APPEND')));
 }
});
test('changed historical job or tampered current pointer fails closed, current owner rotation requires new consent',async t=>{
 const bad=await fixture(t,{badHistory:true}),p=poolFor(bad.record);await assert.rejects(bad.run(p));assert.deepEqual(p.record(),bad.record);assert.equal(bad.freeze(),true);
 const f=await fixture(t,{lostAppend:true}),q=poolFor(f.record);await assert.rejects(f.run(q));const altered=clone(f.record);altered.job=JSON.stringify({...JSON.parse(altered.job),pending_id:randomUUID()});const wrong=poolFor(altered);await assert.rejects(f.reconstruct(wrong),/HISTORY_DIVERGED/);assert.equal(wrong.stages(),0);
 f.rotate();const result=await f.reconstruct(q);assert.equal(result.reconstructed,true);assert.equal(q.record().claim,f.record.claim);
});
test('aborted operation and signing domain reuse deny before database or transport',async t=>{
 const f=await fixture(t),p=poolFor(f.record),ac=new AbortController();ac.abort();await assert.rejects(f.run(p,ac.signal),/CANCELLED/);assert.equal(f.actions.length,0);
 const j=JSON.parse(f.record.job),c=JSON.parse(f.record.claim);await assert.rejects(reconcilePendingJob(p.pool,{...f.config,recoveryAckSpkiSha256:f.config.originalNativeSpkiSha256},j.id,c.request_id,consent),/SIGNER_SEPARATION/);assert.equal(p.stages(),0);assert.equal(f.actions.length,0);
});

test('CANCELLED job remains immutable for every outcome and intent',async t=>{
 for(const kind of ['write','publish'])for(const outcome of ['APPLIED','NO_EFFECT']){
  const f=await fixture(t,{kind,outcome,state:'CANCELLED'}),p=poolFor(f.record);
  await assert.rejects(f.run(p),/PENDING_JOB_ORIGINAL_DENIED/);assert.equal(p.stages(),0);assert.equal(f.actions.length,0);
 }
});

const realPG=process.env.NEXOWIRE_AI07_PENDING_REAL_PG==='1';
test('real PostgreSQL plus authenticated pending job reconciliation and historical-only recovery',{skip:!realPG?'disposable non-root PostgreSQL fixture not requested':false,timeout:120000},async t=>{
 assert.notEqual(process.getuid(),0);assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
 const {Pool}=require('pg'),root=mkdtempSync(join(tmpdir(),'nx07-pending-real-pg-')),sock=join(root,'sock'),data=join(root,'data'),port=55498;
 require('node:fs').mkdirSync(sock,{mode:0o700});
 const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';
 const pg=(cmd,...args)=>execFileSync(cmd,args,{env,stdio:'pipe',timeout:30000});
 let admin,recon,started=false;
 try{
  pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');
  pg('pg_ctl','-D',data,'-l',join(root,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+sock+"' -p "+port,'-w','start');started=true;
  const conn={host:sock,port,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:2};
  admin=new Pool({...conn,user:'nx_fixture_admin'});recon=new Pool({...conn,user:'nx_fixture_reconcile'});
  const repo=join(__dirname,'../..');
  const files={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','sql/helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866','sql/legacy-terminal-cas-review.sql':'fb6746cb1a81ff4894033df6bb8d36be36c1bf5d','sql/transfer-pending-job-reconciliation-review.sql':'1918c2d98f5b55d00140451fd946ae281580ed42'};
  const apply=async name=>{const bytes=readFileSync(join(repo,name));assert.equal(createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex'),files[name]);await admin.query(bytes.toString('utf8'));};
  for(const name of Object.keys(files).slice(0,5))await apply(name);
  await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_reconcile LOGIN; GRANT nx_lifecycle_reconcile TO nx_fixture_reconcile');
  for(const name of Object.keys(files).slice(5))await apply(name);
  await admin.query('GRANT EXECUTE ON FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text),helper_selection.stage_pending_transfer_job(jsonb,text,text,text),helper_selection.read_pending_transfer_job(uuid,uuid,uuid) TO nx_lifecycle_reconcile');
  const read=async f=>{const j=JSON.parse(f.record.job),c=JSON.parse(f.record.claim);return (await recon.query('SELECT helper_selection.read_pending_transfer_job($1,$2,$3) AS record',[f.record.authorityId,j.id,c.request_id])).rows[0].record;};
  async function seed(mode){
   const f=await fixture(t,mode),r=f.record,j=JSON.parse(r.job),c=JSON.parse(r.claim),b=j.binding,epoch=randomUUID(),session=randomUUID(),broker=randomUUID();
   await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,1)',[r.authorityId]);
   for(const dev of r.devices)await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,1,1,$6,'ACTIVE')",[r.authorityId,dev,j.owner_id,epoch,session,broker]);
   await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,$6,$7,1,1,$8,$9,$10,'ACTIVE',1)",[r.authorityId,j.owner_id,j.project_id,j.source_device_id,j.target_device_id,epoch,session,'C:\\ProgramData\\Nexowire\\source','C:\\ProgramData\\Nexowire\\target',f.config.originalNativePublicKeyPem]);
   await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,$14)",[j.id,r.authorityId,j.owner_id,j.project_id,j.source_device_id,j.target_device_id,j.target_path_key,JSON.stringify(b),j.epoch,j.lease_hash,j.confirmed_offset,j.stage_created,j.pending_id,j.state]);
   await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,'UNKNOWN')",[c.request_id,j.id,c.claim_id,c.epoch,c.lease_hash,c.intent_hash,JSON.stringify(c.intent)]);
   // Fixture genesis only; never run against another authority cluster.
   await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
   await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$1,lifecycle_sequence=$2,lifecycle_head=$3 WHERE authority_id=$4',[r.storeId,f.term.previousSequence,f.term.previousHash,r.authorityId]);
   await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');
   const job=(await admin.query('SELECT row_to_json(j)::text AS raw FROM transfer_authority.jobs j WHERE id=$1',[j.id])).rows[0].raw;
   const claim=(await admin.query('SELECT row_to_json(c)::text AS raw FROM transfer_authority.claims c WHERE request_id=$1',[c.request_id])).rows[0].raw;
   f.bindPostgresOriginal(job,claim);
   const result=await recon.query('SELECT helper_selection.stage_legacy_terminal($1::jsonb,$2,$3) AS head',[JSON.stringify(f.term),claim,job]);assert.equal(result.rows[0].head,f.term.nextHash);
   const actual=await read(f);f.bindPostgresTerminal(actual.claim);assert.deepEqual(actual,f.record);
   return f;
  }
  async function verified(f){
   const r=await read(f),before=JSON.parse(f.record.job),p=f.plan;
   assert.deepEqual(JSON.parse(r.job),{...before,pending_id:null,confirmed_offset:p.offset,stage_created:p.stageCreated,state:p.state,final_receipt:p.finalReceipt,final_commit:p.finalCommit});
   assert.equal(r.claim,f.record.claim);
   for(const dev of r.devices){const db=await admin.connect();try{await db.query('BEGIN');await db.query('SET LOCAL ROLE nx_lifecycle_sql_owner');await db.query('SELECT helper_selection.assert_recovery_writer_drained($1,$2)',[r.authorityId,dev]);await db.query('ROLLBACK');}finally{db.release();}}
   return r;
  }
  for(const mode of [{},{outcome:'NO_EFFECT',kind:'publish'},{rotated:true}]){
   const f=await seed(mode);assert.equal((await f.run({pool:recon})).status,'PENDING_JOB_RECORDED_FROZEN');await verified(f);assert.equal((await f.reconstruct({pool:recon})).reconstructed,false);
   t.diagnostic('REAL_PG_PENDING_PROVIDER '+(mode.outcome??'APPLIED')+' '+(mode.rotated?'rotated-lease':mode.kind??'write')+' PASS');
  }
  const publication=await seed({kind:'publish',lostAppend:true});await assert.rejects(publication.run({pool:recon}));assert.equal(publication.freeze(),true);assert.deepEqual(await read(publication),publication.record);
  let i=publication.actions.length;assert.equal((await publication.reconstruct({pool:recon})).reconstructed,true);await verified(publication);
  assert.ok(!publication.actions.slice(i).some(a=>a.startsWith('PREPARE')||a.startsWith('APPEND')||a==='READ_PENDING_JOB_FENCE'));
  t.diagnostic('REAL_PG_PENDING_PROVIDER publication witness-ahead PASS');
  const lost=await seed({});let destroyed=false;
  const wrapped={async connect(){const db=await recon.connect();return {async query(s,v){const result=await db.query(s,v);if(s==='COMMIT')throw Error('FIXTURE_REAL_PG_LOST_COMMIT');return result;},release(d){destroyed||=d;db.release(d);}};}};
  await assert.rejects(lost.run({pool:wrapped}),/FIXTURE_REAL_PG_LOST_COMMIT/);assert.equal(destroyed,true);assert.equal(lost.freeze(),true);await verified(lost);
  i=lost.actions.length;assert.equal((await lost.reconstruct({pool:recon})).reconstructed,false);assert.ok(!lost.actions.slice(i).some(a=>a.startsWith('PREPARE')||a.startsWith('APPEND')));
  t.diagnostic('REAL_PG_PENDING_PROVIDER actual post-COMMIT lost acknowledgement PASS');
  const deny=await seed({outcome:'NO_EFFECT',noFence:'TRANSFER_TARGET'});await assert.rejects(deny.run({pool:recon}),/FENCE_DENIED/);assert.deepEqual(await read(deny),deny.record);
  for(const dev of deny.record.devices){const db=await admin.connect();try{await db.query('BEGIN');await db.query('SET LOCAL ROLE nx_lifecycle_sql_owner');await assert.rejects(db.query('SELECT helper_selection.assert_recovery_writer_drained($1,$2)',[deny.record.authorityId,dev]),/LIFECYCLE_WRITER_DRAIN_REQUIRED/);await db.query('ROLLBACK');}finally{db.release();}}
  t.diagnostic('REAL_PG_PENDING_PROVIDER signed target denial retains both endpoint blockers PASS');
  const cancelled=await seed({state:'CANCELLED'});
  await assert.rejects(cancelled.run({pool:recon}),/PENDING_JOB_ORIGINAL_DENIED/);assert.equal(cancelled.actions.length,0);assert.deepEqual(await read(cancelled),cancelled.record);
  for(const dev of cancelled.record.devices){const db=await admin.connect();try{await db.query('BEGIN');await db.query('SET LOCAL ROLE nx_lifecycle_sql_owner');await assert.rejects(db.query('SELECT helper_selection.assert_recovery_writer_drained($1,$2)',[cancelled.record.authorityId,dev]),/LIFECYCLE_WRITER_DRAIN_REQUIRED/);await db.query('ROLLBACK');}finally{db.release();}}
  t.diagnostic('REAL_PG_PENDING_PROVIDER cancelled job unchanged and both endpoint blockers PASS');
 }finally{await recon?.end();await admin?.end();if(started)pg('pg_ctl','-D',data,'-m','immediate','-w','stop');rmSync(root,{recursive:true,force:true});}
});
