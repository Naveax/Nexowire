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
 const ks=['witness','directory','TRANSFER_SOURCE','TRANSFER_TARGET','native'],keys=Object.fromEntries(ks.map(n=>[n,generateKeyPairSync('ed25519')]));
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
 function nativeReceipt(pl=plan){return outcome==='NO_EFFECT'?null:signed({domain:'nexowire.native-transfer.pending-durable.v1',authorityId,storeId,jobId,requestId,claimId:c0.claim_id,epoch:c0.epoch,leaseHash:c0.lease_hash,intentSha256:c0.intent_hash,offset:p.offset,length:p.length,sha256:p.sha256,plan:pl,durableStateSha256:afterHash},keys[mode.badNativeSignature?'directory':'native']);}
 const actions=[],config={authorityId,storeId,directoryId,directoryGeneration:'7',restoreEpoch,registrationSha256:hex(3),originalSignerSpkiSha256:hex(4),recoveryAckSpkiSha256:hex(5),originalNativeSpkiSha256:spki(keys.native),originalNativePublicKeyPem:keys.native.publicKey.export({type:'spki',format:'pem'}).toString()};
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
    result={decision:action.endsWith('RECONSTRUCTION')?'PENDING_JOB_RECONSTRUCTION_ONLY':'PENDING_JOB_MUTATION_ONLY',challengeSha256:digest(ch),directoryId,directoryGeneration:'7',restoreEpoch,registrationSha256:hex(3),ownerAccountId:owner,ownerEpoch,directoryHead,devices:ch.devices,originalNativeSpkiSha256:config.originalNativeSpkiSha256,expiresMs:Date.now()+3000};
    if(mode.badDecision)result.decision='TERMINAL_STATUS_ONLY';
   }else if(action==='READ_PENDING_JOB_FENCE'){
    key=v.writer;const pl=clone(plan);if(mode.badOffset)pl.offset++;if(mode.badPublication)pl.finalReceipt={...pl.finalReceipt,proof:'A'.repeat(86)};if(mode.disagree&&key==='TRANSFER_TARGET')pl.offset++;
    result={challengeSha256:digest(v.challenge),writer:v.writer,deviceId:v.deviceId,permanentlyFenced:mode.noFence!==v.writer,intentSha256:c0.intent_hash,offset:p.offset,length:p.length,sha256:p.sha256,beforeSha256:beforeHash,afterSha256:mode.changedNoEffect?hex(0):afterHash,noWriteOrPublication:outcome==='NO_EFFECT',plan:pl,nativeReceipt:mode.missingNative?null:nativeReceipt(pl),expiresMs:Date.now()+3000};
    if(mode.wrongDevice===v.writer)result.deviceId=randomUUID();
   }else if(action==='PREPARE_FROZEN_PENDING_JOB'){
    assert.equal(pending,undefined);assert.equal(v.originalJob,record.job);assert.equal(v.originalClaim,record.claim);assert.equal(v.transition.nextHash,jobSuccessor(v.transition));assert.equal(v.transition.evidenceSha256,digest(v.proofs));
    pending=clone(v.transition);history={transition:pending,originalJob:v.originalJob,originalClaim:v.originalClaim,plan:v.plan,challenge:v.challenge,proofs:v.proofs};result=receipt(pending,'FROZEN_PENDING');if(mode.lostPrepare){req.socket.destroy();return;}
   }else if(action==='APPEND_FROZEN_PENDING_JOB'){
    assert.deepEqual(v.transition,pending);appended=clone(pending);head=next(appended);result=receipt(appended,'FROZEN_APPENDED');if(mode.lostAppend){req.socket.destroy();return;}
   }else if(action==='FREEZE_PENDING_JOB_UNKNOWN'){
    freeze=true;assert.deepEqual(v.transition,pending);result={state:'FROZEN_UNKNOWN',transitionSha256:jobDigest(pending),head};
   }else if(action==='READ_FROZEN_PENDING_JOB_HISTORY'){
    assert.ok(appended);result={...clone(history),snapshot:snapshot(),receipt:receipt(appended,'FROZEN_APPENDED')};
    if(mode.badHistory)result.originalJob=result.originalJob.replace('"confirmed_offset":0','"confirmed_offset":1');
   }else throw Error('unexpected provider action '+action);
   const body={domain:q.domain,action,authorityId,storeId,nonce:q.nonce,requestSha256:sha(raw),issuedMs:Date.now(),expiresMs:Date.now()+4500,result};
   const env=signed(body,keys[mode.wrongSigner===action?'directory':key]),out=Buffer.from(JSON.stringify(env));res.writeHead(200,{'content-type':'application/json','content-length':out.length});res.end(out);
  }catch(e){res.destroy(e);}
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>{server.closeAllConnections();server.close(resolve);}));
 const origin='https://127.0.0.1:'+server.address().port;
 const endpoint=(n,path)=>({endpoint:origin+path,caPem:tls.ca,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,publicKeyPem:keys[n].publicKey.export({type:'spki',format:'pem'}).toString(),signerSpkiSha256:spki(keys[n])});
 config.witness=endpoint('witness','/v1/lifecycle/transition');config.directory=endpoint('directory','/v1/lifecycle/owner-directory');config.participants=Object.fromEntries(['TRANSFER_SOURCE','TRANSFER_TARGET'].map(n=>[n,endpoint(n,'/v1/lifecycle/writer-evidence')]));
 return {record,config,plan,actions,freeze:()=>freeze,run:(p,s)=>reconcilePendingJob(p.pool,config,jobId,requestId,consent,s),reconstruct:(p,s)=>reconstructPendingJob(p.pool,config,jobId,requestId,consent,s),rotate(){owner=randomUUID();ownerEpoch='2';directoryHead=hex(9);}};
}
test('APPLIED original write and both signed fences reconcile only job progress on same frozen head',async t=>{
 const f=await fixture(t),p=poolFor(f.record);const r=await f.run(p);assert.equal(r.status,'PENDING_JOB_RECORDED_FROZEN');assert.equal(p.stages(),1);assert.equal(p.commits(),1);assert.equal(JSON.parse(p.record().job).confirmed_offset,3);assert.equal(JSON.parse(p.record().job).pending_id,null);assert.equal(p.record().claim,f.record.claim);assert.equal(f.actions.filter(a=>a==='APPEND_FROZEN_PENDING_JOB').length,1);
});
test('NO_EFFECT leaves durable fields unchanged; empty write has stage creation only',async t=>{
 for(const mode of [{outcome:'NO_EFFECT'},{empty:true},{state:'CANCELLED',rotated:true}]){
  const f=await fixture(t,mode),p=poolFor(f.record);await f.run(p);const before=JSON.parse(f.record.job),after=JSON.parse(p.record().job);
  assert.deepEqual(after,{...before,pending_id:null,confirmed_offset:f.plan.offset,stage_created:f.plan.stageCreated,state:f.plan.state,final_receipt:null,final_commit:null});assert.equal(p.record().claim,f.record.claim);
 }
});
test('publication accepts exact original enrolled native signature and original commit; cancelled publication denies',async t=>{
 const f=await fixture(t,{kind:'publish'}),p=poolFor(f.record);await f.run(p);const j=JSON.parse(p.record().job);assert.equal(j.state,'COMPLETE');assert.deepEqual(j.final_receipt,f.plan.finalReceipt);assert.deepEqual(j.final_commit,f.plan.finalCommit);
 for(const mode of [{kind:'publish',state:'CANCELLED'},{kind:'publish',badPublication:true}]){const x=await fixture(t,mode),p=poolFor(x.record);await assert.rejects(x.run(p),/PUBLICATION.*DENIED/);assert.equal(p.stages(),0);assert.ok(!x.actions.includes('PREPARE_FROZEN_PENDING_JOB'));}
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
