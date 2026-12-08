import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,X509Certificate} from 'node:crypto';
import {createServer} from 'node:https';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,mkdirSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {PassThrough} from 'node:stream';
import pg from 'pg';
import * as fs from 'node:fs/promises';
import * as evidence from '../../src/security/transfer-custody-evidence.js';
import {inspectHeldTransferSource,inspectHeldTransferTargetStage,NATIVE_DEFAULT_HASH_POLICY_BYTES} from '../../src/agent/native-transfer-io.js';
import {finalTransferSigningBytes} from '../../src/agent/native-transfer-publisher.js';
import {ProtectedTransferReceiptStore} from '../../src/agent/protected-transfer-receipt-store.js';
import {ProtectedRecoveryRuntimeAdmission,ProtectedSupervisorStatusPipe} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
// Exact AI07 / AI05 sources are copied in the disposable runner only.
import {reviewTransferOperationLocked,reviewTransferDiscoveryLocked,reviewTransferSourceReadbackLocked,reviewTransferOperation} from '../../src/security/transfer-operation-intent.js';
import {transferNativeClaimDigest} from '../../src/security/protected-transfer-authority.js';
const {Pool}=pg,uid=randomUUID,sha=x=>createHash('sha256').update(x).digest('hex');
const sorted=v=>Array.isArray(v)?v.map(sorted):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,sorted(x)])):v;
const canonical=v=>Buffer.from(JSON.stringify(sorted(v)));
const key=()=>{const k=generateKeyPairSync('ed25519'),der=k.publicKey.export({type:'spki',format:'der'});return {...k,der:der.toString('base64'),pin:{publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:sha(der)}};};
const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
const restore=key(),snapshots=new Map(),seen=[],pipes=[];
let root,admin,server,origin,certs,started=false,pgEnv,port=55487;
const runPg=(cmd,...args)=>execFileSync(cmd,args,{env:pgEnv,timeout:30000,stdio:'pipe'});
const sql=name=>readFileSync(new URL('../../sql/'+name,import.meta.url),'utf8');
const noCall=()=>assert.fail('must not enter legacy callback/pool/effect');
const flags=x=>{for(const k of ['runtimeAuthorized','effectAuthorized','settlementAuthorized','nativeCustodyVerified'])assert.equal(x[k],false);};
test.before(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');assert.notEqual(process.getuid(),0);
 root=mkdtempSync(path.join(os.tmpdir(),'nx-anchored-product-review-'));
 const openssl=(...args)=>execFileSync('openssl',args,{cwd:root,stdio:'ignore'});
 openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=NX scoped LAB');
 for(const side of ['server','source','target']){
  openssl('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side);
  writeFileSync(path.join(root,side+'.ext'),side==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
  openssl('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext');
 }
 const read=name=>readFileSync(path.join(root,name),'utf8'),ca=read('ca.pem'),srv=read('server.pem');
 certs=Object.fromEntries(['source','target'].map(side=>[side,{caPem:ca,clientCertificatePem:read(side+'.pem'),clientKeyPem:read(side+'.key'),serverSpkiSha256:sha(new X509Certificate(srv).publicKey.export({type:'spki',format:'der'}))}]));
 const allowed=new Set(Object.values(certs).map(c=>sha(new X509Certificate(c.clientCertificatePem).raw)));
 server=createServer({ca,cert:srv,key:read('server.key'),requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{
  try{
   assert.equal(req.socket.authorized,true);assert.ok(allowed.has(sha(req.socket.getPeerCertificate().raw)));assert.equal(req.socket.getProtocol(),'TLSv1.3');
   assert.equal(req.url,'/v1/lifecycle/readback');assert.equal(req.method,'POST');
   const parts=[];for await(const part of req)parts.push(part);const raw=Buffer.concat(parts),q=JSON.parse(raw);
   assert.equal(q.action,'READBACK');assert.equal(q.domain,'nexowire.lifecycle.witness.readback.v1');assert.deepEqual(raw,canonical(q));
   const s=snapshots.get(q.authorityId);assert.ok(s);assert.equal(q.storeId,s.storeId);seen.push(q.authorityId);
   const now=Date.now(),payload=canonical({domain:q.domain,nonce:q.nonce,requestSha256:sha(raw),snapshot:{...s,issuedMs:now,expiresMs:now+2400}});
   const body=canonical({payload:payload.toString('base64url'),signature:sign(null,payload,restore.privateKey).toString('base64url')});
   res.writeHead(200,{'content-type':'application/json','content-length':body.length});res.end(body);
  }catch(e){seen.push(e);res.destroy();}
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));origin='https://127.0.0.1:'+server.address().port;
 const socket=path.join(root,'sock'),data=path.join(root,'pg');mkdirSync(socket,{mode:0o700});
 pgEnv=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));pgEnv.LC_ALL='C';
 runPg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');
 runPg('pg_ctl','-D',data,'-l',path.join(root,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+socket+"' -p "+port,'-w','start');started=true;
 admin=new Pool({host:socket,port,database:'postgres',user:'nx_fixture_admin',ssl:false,connectionTimeoutMillis:3000,max:4});
 for(const file of ['core-broker-dispatch-authority.sql','helper-selection-authority.sql','core-broker-dispatch-credentials.sql','core-broker-dispatch-credential-fence.sql','large-transfer-authority.sql'])await admin.query(sql(file));
 await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN');
 await admin.query(sql('helper-selection-lifecycle-review.sql'));
});
test.after(async()=>{for(const p of pipes)p.invalidate();await admin?.end();if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}if(started)runPg('pg_ctl','-D',path.join(root,'pg'),'-m','immediate','-w','stop');if(root)rmSync(root,{recursive:true,force:true});assert.ok(seen.every(x=>typeof x==='string'),'unexpected witness request');});
function authority(){
 const v={authorityId:uid(),storeId:uid(),ownerAccountId:uid(),ownerEpoch:'4',directoryHead:sha(uid()),directoryId:uid(),directoryGeneration:'3',restoreEpoch:uid(),grantOwnerId:uid(),tenantId:uid(),head:{sequence:'12',hash:sha(uid())}};
 snapshots.set(v.authorityId,{authorityId:v.authorityId,storeId:v.storeId,ownerAccountId:v.ownerAccountId,ownerEpoch:v.ownerEpoch,directoryHead:v.directoryHead,head:v.head,state:'COMMITTED',transitionSha256:sha(uid())});
 return v;
}
function device(a,side){
 const {tenantId,head,...shared}=a,r={...shared,deviceId:uid(),installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',registrationSha256:sha(uid()),installationId:uid(),enrollmentId:uid(),deviceEpoch:uid()};
 const directory=key(),issuer=key(),ack=key(),consent=key(),effect=key(),participants=Object.fromEntries(writers.map(w=>[w,w==='OWNER_DIRECTORY'?directory:key()]));
 const ep=(k,p)=>({...k.pin,...certs[side],endpoint:origin+p});
 const witness=new ProtectedRecoveryWitnessReadback({...ep(restore,'/v1/lifecycle/readback'),authorityId:r.authorityId,storeId:r.storeId,witnessPublicKeyPem:restore.pin.publicKeyPem,witnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256});
 const inPipe=new PassThrough(),outPipe=new PassThrough();let pipeBytes=0;outPipe.on('data',b=>pipeBytes+=b.length);
 const pipe=new ProtectedSupervisorStatusPipe(inPipe,outPipe);pipes.push(pipe);
 const config={registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:directory.pin,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness,participants:Object.fromEntries(writers.map(w=>[w,participants[w].pin])),originalAuthorizationSignerSpkiSha256:issuer.pin.spkiSha256,restoreWitnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256},originalSigner:issuer.pin,directory:ep(directory,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(writers.map(w=>[w,ep(participants[w],'/v1/lifecycle/writer-evidence')])),ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:{serviceIdentity:'lab-ack',registrationReceiptSha256:sha('registration'),custodyReceiptSha256:sha('custody')},durableOperations:{tenantId,fileIdentitySha256:sha(uid()),writer:ep(restore,'/v1/lifecycle/ordinary-writer'),issuance:ep(restore,'/v1/lifecycle/ack-issuance'),supervisorStatusPipe:pipe,ordinaryEffect:{consentKey:consent.pin,signerKey:effect.pin}}};
 const provider=new ProtectedRecoveryRuntimeAdmission(config),brokerId=uid(),principal=sha(new X509Certificate(certs[side].clientCertificatePem).raw);
 const participant=role=>({registration:structuredClone(r),tenantId,principalSha256:principal,participantSignerSpkiSha256:participants[role].pin.spkiSha256});
 const endpoint=role=>({...participant(role),brokerId,nativeIdentitySha256:sha('LAB custody reference '+r.deviceId)});
 const scope={authorityId:r.authorityId,deviceId:r.deviceId,ownerId:r.grantOwnerId,deviceEpoch:r.deviceEpoch,sessionEpoch:r.sessionEpoch,ownerEpoch:4,generation:7,brokerId};
 return {r,provider,witness,participant,endpoint,brokerId,scope,participants,pipeBytes:()=>pipeBytes};
}
async function seedAuthority(a,devices){
 await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,$2)',[a.authorityId,Date.now()-100]);
 for(const d of devices){const s=d.scope;await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state,core_enabled) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'ACTIVE',true)",[s.authorityId,s.deviceId,s.ownerId,s.deviceEpoch,s.sessionEpoch,s.ownerEpoch,s.generation,s.brokerId]);}
}
async function anchor(a){
 // Deliberately contaminated LAB anchor, not a real genesis or migration.
 await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
 try{await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$1,lifecycle_sequence=$2,lifecycle_head=$3 WHERE authority_id=$4',[a.storeId,a.head.sequence,a.head.hash,a.authorityId]);}
 finally{await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');}
}
const req=d=>({requestId:uid(),fingerprint:sha(uid()),capability:'LAB.operation',scope:{ownerId:d.r.grantOwnerId,deviceId:d.r.deviceId,deviceEpoch:d.r.deviceEpoch,sessionEpoch:d.r.sessionEpoch,ownerEpoch:4,expectedGeneration:7,requiredPrivilege:'CORE'}});
async function locked(a,d,work,extra=async()=>{},coreRole=false){
 const db=await admin.connect(),other=await admin.connect();
 try{await db.query('BEGIN');if(coreRole)await db.query('SET LOCAL ROLE nx_fixture_core_review');await db.query('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[a.authorityId]);await db.query('SELECT device_id FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[a.authorityId,d.r.deviceId]);await extra(db);await assert.rejects(other.query('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE NOWAIT',[a.authorityId]),e=>e.code==='55P03');await work(db,other);await db.query('ROLLBACK');}
 finally{try{await db.query('ROLLBACK');}finally{db.release();other.release();}}
}
const rawRow=async(sql,params)=>(await admin.query(sql,params)).rows;

const nonauth=v=>{assert.equal(v.effectAuthorized,false);assert.equal(v.settlementAuthorized,false);};
const sv=s=>[s.authorityId,s.storeId,s.tenantId,s.deviceId,s.registrationSha256,s.principalSha256,s.nativeIdentitySha256,s.participantSignerSpkiSha256,s.head.sequence,s.head.hash];
const sc=(a,e)=>({authorityId:a.authorityId,storeId:a.storeId,tenantId:a.tenantId,deviceId:e.registration.deviceId,registrationSha256:e.registration.registrationSha256,principalSha256:e.principalSha256,nativeIdentitySha256:e.nativeIdentitySha256,participantSignerSpkiSha256:e.participantSignerSpkiSha256,head:a.head});
const sf=(x,k)=>['nexowire.transfer.source-evidence.v1','TRANSFER_SOURCE',sv(x.scope),k.pin.spkiSha256,x.kind,x.operationId,x.operationNonce,x.operationIntentSha256,x.sourcePath,x.jobId,x.epoch,x.leaseSha256,x.versionSha256,x.size,x.offset,x.length,x.sha256,x.prefixSha256,x.pendingSha256,x.extent,x.maxHashBytes];
const tf=(x,k)=>[sv(x.scope),k.pin.spkiSha256,x.operationNonce,x.operationIntentSha256,x.binding.id,x.intent.requestId,x.claim.claimId,x.claim.intentSha256,x.lease.epoch,sha(x.lease.token),x.binding.stagePath,x.binding.targetPath,x.intent.kind,x.intent.offset,x.intent.length,x.intent.sha256,x.sourceEvidenceSha256,x.sourceVersionSha256,x.targetReceiptSignerSpkiSha256,x.namespaceIdentitySha256,x.receiptNamespaceIdentitySha256,x.stageIdentitySha256,x.targetReadbackSha256];
const stf=(x,k)=>['nexowire.transfer.stage-readback.v1','TRANSFER_TARGET',sv(x.scope),k.pin.spkiSha256,x.operationId,x.operationNonce,x.operationIntentSha256,x.binding.id,x.binding.stagePath,x.lease.epoch,sha(x.lease.token),x.namespaceIdentitySha256,x.stageIdentitySha256,x.extent,x.sha256,x.sourceEvidenceSha256];
const env=(k,fields,now,expires=now+1500,issued=now)=>{const bytes=Buffer.from(JSON.stringify([...fields,issued,expires]));return {payload:bytes.toString('base64url'),signature:sign(null,bytes,k.privateKey).toString('base64url')};};
const digest=e=>sha(Buffer.from(e.payload,'base64url'));
const scopeOf=b=>({ownerId:b.ownerId,projectId:b.projectId,sourceDeviceId:b.sourceDeviceId,targetDeviceId:b.targetDeviceId});
const verifyCandidate=v=>{nonauth(v);assert.equal(v.runtimeAuthorized,false);};
const sourceExpectation=(a,src,b,l,c,measurement,kind)=>({scope:sc(a,src),operationId:c.operationId,operationNonce:c.operationNonce,operationIntentSha256:c.intentSha256,kind,sourcePath:b.sourcePath,jobId:kind==='DISCOVERY'?null:b.id,epoch:kind==='DISCOVERY'?null:l.epoch,leaseSha256:kind==='DISCOVERY'?null:sha(l.token),versionSha256:measurement.versionSha256,size:measurement.size,offset:measurement.offset,length:measurement.length,sha256:measurement.sha256,prefixSha256:measurement.prefixSha256,pendingSha256:measurement.pendingSha256,extent:kind==='RECOVERY_PREFIX'?measurement.extent:null,maxHashBytes:kind==='DISCOVERY'?NATIVE_DEFAULT_HASH_POLICY_BYTES:null});
async function context(d,role,ep,a,db){const v=await d.provider.reviewAnchoredOperationContextLocked(db,role,ep,a.head,d.witness);flags(v);return v;}
function stable(before,after,d){assert.equal(before.transactionIdentity,after.transactionIdentity);assert.equal(before.transitionSha256,after.transitionSha256);assert.ok(before.expiresMs>d.provider.runtimeClock().now());assert.ok(after.expiresMs>d.provider.runtimeClock().now());}
async function allRows(a){return rawRow("SELECT row_to_json(a)::text AS authority,(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.id) FROM transfer_authority.jobs j WHERE j.authority_id=a.authority_id) AS jobs,(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.request_id) FROM transfer_authority.claims c JOIN transfer_authority.jobs j ON j.id=c.job_id WHERE j.authority_id=a.authority_id) AS claims FROM core_dispatch.authorities a WHERE a.authority_id=$1",[a.authorityId]);}
test('latest exact Transfer joint: seven original-operation scopes, held readback and signed evidence; no execution',async()=>{
 const a=authority(),s=device(a,'source'),d=device(a,'target');await seedAuthority(a,[s,d]);
 const source=s.endpoint('TRANSFER_SOURCE'),target=d.endpoint('TRANSFER_TARGET'),sk=s.participants.TRANSFER_SOURCE,tk=d.participants.TRANSFER_TARGET,rk=key(),project='nx-latest-custody';
 const base={authorityId:a.authorityId,storeId:a.storeId,tenantId:a.tenantId,head:a.head,source,target,targetReceiptSignerSpkiSha256:rk.pin.spkiSha256};
 const actor=e=>({actorDeviceId:e.registration.deviceId,actorPrincipalSha256:e.principalSha256,actorNativeIdentitySha256:e.nativeIdentitySha256});
 await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,4,7,$8,$9,4,7,$10,$11,$12,'ACTIVE',$13)",[a.authorityId,a.grantOwnerId,project,s.r.deviceId,d.r.deviceId,s.r.deviceEpoch,s.r.sessionEpoch,d.r.deviceEpoch,d.r.sessionEpoch,'C:\\ProgramData\\Nexowire\\source','C:\\ProgramData\\Nexowire\\target',rk.pin.publicKeyPem,Date.now()+120000]);
 const cases=[];
 for(const kind of ['DISCOVERY','EMPTY','RECOVERY_PREFIX','RANGE','VERIFY','WRITE','PUBLISH']){
  const bytes=Buffer.from(kind==='EMPTY'?'':'abc'),id=uid(),targetPath='C:\\ProgramData\\Nexowire\\target\\'+id+'.bin',binding={ownerId:a.grantOwnerId,projectId:project,sourceDeviceId:s.r.deviceId,targetDeviceId:d.r.deviceId,id,sourcePath:'C:\\ProgramData\\Nexowire\\source\\file.bin',targetPath,stagePath:targetPath+'.nexowire-upload-'+id+'.part',size:bytes.length,sha256:sha(bytes)};
  const lease={epoch:2,token:sha(uid())},full=kind==='VERIFY'||kind==='PUBLISH',isTarget=kind==='WRITE'||kind==='PUBLISH',prefix=kind==='RECOVERY_PREFIX';
  const intent={kind:kind==='PUBLISH'?'publish':'write',requestId:uid(),epoch:2,offset:full?bytes.length:0,length:full?0:bytes.length,sha256:binding.sha256,dispatched:true};
  const claim=isTarget?{claimId:uid(),jobId:id,requestId:intent.requestId,epoch:2,intentSha256:transferNativeClaimDigest(binding,lease,intent)}:null;
  let pending=null;
  if(prefix){const originalLease={epoch:1,token:sha(uid())},p={kind:'write',requestId:uid(),epoch:1,offset:1,length:2,sha256:sha('bc'),dispatched:true};pending={originalLease,intent:p,claim:{claimId:uid(),jobId:id,requestId:p.requestId,epoch:1,intentSha256:transferNativeClaimDigest(binding,originalLease,p)}};}
  let preclaimRaw=null;
  if(kind!=='DISCOVERY'){
   await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,2,$9,$10,$11,NULL,'ACTIVE')",[id,a.authorityId,a.grantOwnerId,project,s.r.deviceId,d.r.deviceId,targetPath.toLowerCase(),JSON.stringify(binding),sha(lease.token),full?bytes.length:prefix?1:0,full||prefix]);
   // Record the actual pre-claim row before seeding the later original claim.
   // This is fixture history, not an independently authenticated anchored history.
   preclaimRaw=(await rawRow('SELECT row_to_json(j)::text AS raw FROM transfer_authority.jobs j WHERE id=$1',[id]))[0].raw;
   if(isTarget||prefix){
    const p=prefix?pending.intent:intent,c=prefix?pending.claim:claim,l=prefix?pending.originalLease:lease;
    await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8)",[p.requestId,id,c.claimId,l.epoch,sha(l.token),c.intentSha256,JSON.stringify(p),prefix?'SEALED':'ACTIVE']);
    await admin.query('UPDATE transfer_authority.jobs SET pending_id=$2 WHERE id=$1',[id,p.requestId]);
   }
  }
  cases.push({kind,bytes,binding,lease,intent,claim,pending,preclaimRaw});
 }
 await anchor(a);
 assert.equal(NATIVE_DEFAULT_HASH_POLICY_BYTES,4294967296);
 for(const c of cases){
  const {kind,bytes,binding:b,lease:l,intent:p,claim,pending,preclaimRaw}=c,isTarget=kind==='WRITE'||kind==='PUBLISH';
  const dir=await fs.mkdtemp(path.join(root,'held-')),sourceFile=path.join(dir,'source.bin'),stageFile=path.join(dir,'stage.bin');
  await fs.writeFile(sourceFile,bytes);await fs.writeFile(stageFile,bytes);
  const fd=await fs.open(sourceFile,'r'),stageFd=await fs.open(stageFile,'r');
  try{
   // POSIX fixture descriptors, Windows paths are logical PG bindings only.
   // Full observation is not an authority freshness interval.
   const baseline=await inspectHeldTransferSource(fd,sourceFile,{kind:'DISCOVERY',maxHashBytes:NATIVE_DEFAULT_HASH_POLICY_BYTES},NATIVE_DEFAULT_HASH_POLICY_BYTES);
   const ioKind=kind==='WRITE'?'RANGE':kind==='PUBLISH'?'VERIFY':kind;
   const read=ioKind==='DISCOVERY'?{kind:'DISCOVERY',maxHashBytes:NATIVE_DEFAULT_HASH_POLICY_BYTES}:ioKind==='RANGE'?{kind:'RANGE',size:b.size,versionSha256:baseline.versionSha256,offset:0,length:b.size}:ioKind==='RECOVERY_PREFIX'?{kind:ioKind,size:b.size,versionSha256:baseline.versionSha256,sha256:b.sha256,extent:3,pending:{offset:1,length:2,sha256:sha('bc')}}:{kind:ioKind,size:b.size,versionSha256:baseline.versionSha256,sha256:b.sha256};
   const measurement=await inspectHeldTransferSource(fd,sourceFile,read,NATIVE_DEFAULT_HASH_POLICY_BYTES);
   const stageMeasurement=kind==='RECOVERY_PREFIX'||kind==='PUBLISH'?await inspectHeldTransferTargetStage(stageFd,stageFile,{extent:b.size,sha256:b.sha256},NATIVE_DEFAULT_HASH_POLICY_BYTES):null;
   const original=await allRows(a),role=isTarget?'TRANSFER_TARGET':'TRANSFER_SOURCE',owner=isTarget?d:s,ep=isTarget?target:source;
   await locked(a,s,async(db,other)=>{
    const sb=await context(s,'TRANSFER_SOURCE',source,a,db),tb=await context(d,'TRANSFER_TARGET',target,a,db);
    assert.equal(sb.transactionIdentity,tb.transactionIdentity);assert.equal(sb.transitionSha256,tb.transitionSha256);
    const opId=uid(),nonce=sha(uid());let result,srcCandidate,expected,proof;
    if(kind==='DISCOVERY'){
     const input={...base,...actor(source),scope:scopeOf(b),sourcePath:b.sourcePath,targetPath:b.targetPath,maxHashBytes:NATIVE_DEFAULT_HASH_POLICY_BYTES,operationId:opId,operationNonce:nonce};
     result=await reviewTransferDiscoveryLocked(db,input);srcCandidate=result.operationCandidate;
     assert.equal((await db.query('SELECT id FROM transfer_authority.jobs WHERE id=$1',[b.id])).rows.length,0);
    }else if(kind==='EMPTY'||kind==='RECOVERY_PREFIX'){
     result=await reviewTransferSourceReadbackLocked(db,{...base,...actor(source),binding:b,lease:l,operationId:opId,operationNonce:nonce,kind:kind==='EMPTY'?'SOURCE_EMPTY':'SOURCE_RECOVERY_PREFIX',pending});
     assert.equal(result.extent,kind==='EMPTY'?0:3);srcCandidate=result.operationCandidate;
     if(pending)await assert.rejects(reviewTransferSourceReadbackLocked(db,{...base,...actor(source),binding:b,lease:l,operationId:opId,operationNonce:nonce,kind:'SOURCE_RECOVERY_PREFIX',pending:{...pending,originalLease:{...pending.originalLease,token:sha('wrong old lease')}}}));
    }else if(!isTarget){
     const operation={kind:kind==='RANGE'?'SOURCE_RANGE':'SOURCE_VERIFY',operationId:opId,operationNonce:nonce,...(kind==='RANGE'?{offset:0,length:b.size}:{})};
     result=await reviewTransferOperationLocked(db,{...base,...actor(source),binding:b,lease:l,operation});srcCandidate=result.operationCandidate;
    }else{
     // The target must bind the independent original source operation, not
     // its own request ID. Historical pre-claim row is a saved LAB fixture.
     const one=async(q,v)=>(await db.query(q,v)).rows[0];
     const auth=await one("SELECT to_jsonb(a)||jsonb_build_object('lifecycle_sequence',a.lifecycle_sequence::text,'max_seen_ms',a.max_seen_ms::text) AS row FROM core_dispatch.authorities a WHERE authority_id=$1",[a.authorityId]);
     const tg=await one("SELECT to_jsonb(g) AS row FROM transfer_authority.grants g WHERE authority_id=$1 AND project_id=$2",[a.authorityId,project]);
     const sg=await one("SELECT to_jsonb(g) AS row FROM core_dispatch.grants g WHERE authority_id=$1 AND device_id=$2",[a.authorityId,s.r.deviceId]),dg=await one("SELECT to_jsonb(g) AS row FROM core_dispatch.grants g WHERE authority_id=$1 AND device_id=$2",[a.authorityId,d.r.deviceId]);
     const op={kind:kind==='WRITE'?'SOURCE_RANGE':'SOURCE_VERIFY',operationId:opId,operationNonce:nonce,...(kind==='WRITE'?{offset:0,length:b.size}:{})};
     const v=reviewTransferOperation({...base,...actor(source),authority:auth.row,transferGrant:tg.row,sourceGrant:sg.row,targetGrant:dg.row,checkedAtMs:sb.checkedAtMs,originalJob:preclaimRaw,binding:b,lease:l,operation:op});
     verifyCandidate(v);srcCandidate=v.operationCandidate;
    }
    assert.equal(srcCandidate.writer,'TRANSFER_SOURCE');
    const m={...measurement,...(kind==='RECOVERY_PREFIX'?{extent:3}:{})};
    expected=sourceExpectation(a,source,b,l,srcCandidate,m,ioKind);
    const now=s.provider.runtimeClock().now();proof=env(sk,sf(expected,sk),now);
    nonauth(evidence.verifyTransferSourceEvidence(proof,sk.pin,expected,now));
    assert.throws(()=>evidence.verifyTransferSourceEvidence(proof,tk.pin,expected,now));
    assert.throws(()=>evidence.verifyTransferSourceEvidence(proof,sk.pin,{...expected,operationNonce:sha('foreign')},now));
    assert.throws(()=>evidence.verifyTransferSourceEvidence(proof,sk.pin,expected,now+1500));
    assert.throws(()=>evidence.verifyTransferSourceEvidence(env(sk,sf(expected,sk),now,now+2001),sk.pin,expected,now));
    if(kind==='RECOVERY_PREFIX'||kind==='PUBLISH'){
     assert.equal(stageMeasurement.extent,b.size);assert.equal(stageMeasurement.sha256,b.sha256);assert.equal(stageMeasurement.nativeCustodyVerified,false);
    }
    const ns=sha('LAB namespace '+b.id),stageId=sha('LAB native stage '+b.id);
    let stage=null;
    if(stageMeasurement){
     const se={scope:sc(a,target),operationId:uid(),operationNonce:sha(uid()),operationIntentSha256:sha('LAB independent stage challenge '+b.id),binding:b,lease:l,namespaceIdentitySha256:ns,stageIdentitySha256:stageId,extent:stageMeasurement.extent,sha256:stageMeasurement.sha256,sourceEvidenceSha256:digest(proof)};
     assert.notEqual(se.stageIdentitySha256,stageMeasurement.fileVersionSha256);
     stage={expected:se,evidence:env(tk,stf(se,tk),now)};
     nonauth(evidence.verifyTransferStageReadback(stage.evidence,tk.pin,se,now));
     if(kind==='RECOVERY_PREFIX'){
      const v=evidence.verifyTransferRecoveryPrefixEvidence({source:expected,sourceSigner:sk.pin,sourceEvidence:proof,stage:se,stageSigner:tk.pin,stageEvidence:stage.evidence},now);nonauth(v);
     }
    }
    if(isTarget){
     const operation={kind:kind==='WRITE'?'TARGET_WRITE':'TARGET_PUBLISH',operationId:p.requestId,operationNonce:sha(uid()),intent:p,claim,sourceEvidenceSha256:digest(proof),targetReadbackSha256:stage?digest(stage.evidence):null};
     const input={...base,...actor(target),binding:b,lease:l,operation};result=await reviewTransferOperationLocked(db,input);
     const tc=result.operationCandidate;
     const targetExpected={scope:sc(a,target),operationNonce:tc.operationNonce,operationIntentSha256:tc.intentSha256,binding:b,lease:l,intent:p,claim,sourceEvidenceSha256:digest(proof),sourceVersionSha256:expected.versionSha256,targetReceiptSignerSpkiSha256:rk.pin.spkiSha256,namespaceIdentitySha256:ns,receiptNamespaceIdentitySha256:sha('LAB receipt namespace '+b.id),stageIdentitySha256:stage?stageId:null,targetReadbackSha256:stage?digest(stage.evidence):null};
     const before=env(tk,['nexowire.transfer.target-before.v1','TRANSFER_TARGET',tf(targetExpected,tk),'TARGET_ABSENT','RECEIPT_ABSENT'],now);
     const bundle={target:targetExpected,targetSigner:tk.pin,before,source:expected,sourceSigner:sk.pin,sourceEvidence:proof,stage};
     nonauth(evidence.verifyTransferTargetBeforeBundle(bundle,now));
     assert.throws(()=>evidence.verifyTransferTargetBeforeBundle({...bundle,target:{...targetExpected,sourceEvidenceSha256:sha('wrong digest')}},now));
     if(kind==='WRITE'){
      const after=env(tk,['nexowire.transfer.target-write.v1','TRANSFER_TARGET',tf(targetExpected,tk),stageId,b.size,'TARGET_ABSENT','RECEIPT_ABSENT','FILE_FLUSHED','STAGE_NAMESPACE_FLUSHED'],now);
      nonauth(evidence.verifyTransferTargetWriteEvidence(after,tk.pin,targetExpected,stageId,now));
     }else{
      // Receipt persistence in disposable LAB only, not real publication.
      const receipt={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
      receipt.proof=sign(null,finalTransferSigningBytes(b,receipt),rk.privateKey).toString('base64url');
      const receiptDir=path.join(dir,'receipts');await fs.mkdir(receiptDir);
      const store=new ProtectedTransferReceiptStore(receiptDir,rk.publicKey,async dir=>{const f=await fs.open(dir,'r');try{await f.sync();}finally{await f.close();}});
      await store.persist(b,p,receipt);const persisted=await store.lookup(b,p);assert.deepEqual(persisted,receipt);
      const receiptHash=sha(JSON.stringify(['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'].map(k=>receipt[k])));
      const pub=env(tk,['nexowire.transfer.target-publication.v1','TRANSFER_TARGET',tf(targetExpected,tk),stageId,'STAGE_ABSENT','TARGET_SAME_FILE','TARGET_FLUSHED','ORIGINAL_RECEIPT_FLUSHED',rk.pin.spkiSha256,receiptHash],now);
      nonauth(evidence.verifyTransferPublicationEvidence(pub,tk.pin,rk.pin,targetExpected,receipt,persisted,now));
      assert.throws(()=>evidence.verifyTransferPublicationEvidence(pub,tk.pin,rk.pin,targetExpected,receipt,undefined,now));
     }
    }
    verifyCandidate(result);assert.equal(result.operationCandidate.writer,role);
    await assert.rejects(owner.provider.consumeOrdinaryEffectForProtectedHost(result.operationCandidate,Buffer.alloc(32,1),Buffer.alloc(32,2)),/OPERATION_SPECIFIC_NATIVE_AUTHORITY_REQUIRED/);
    await assert.rejects(owner.provider.reviewAnchoredOperationContextLocked(db,role,isTarget?source:target,a.head,owner.witness),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
    const sa=await context(s,'TRANSFER_SOURCE',source,a,db),ta=await context(d,'TRANSFER_TARGET',target,a,db);
    stable(sb,sa,s);stable(tb,ta,d);assert.equal(sa.transactionIdentity,ta.transactionIdentity);
    // Receipt freshness is rechecked after all readbacks, never reset by the witness.
    nonauth(evidence.verifyTransferSourceEvidence(proof,sk.pin,expected,s.provider.runtimeClock().now()));
    if(kind!=='DISCOVERY')await assert.rejects(other.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE NOWAIT',[b.id]),e=>e.code==='55P03');
    if(isTarget||pending)await assert.rejects(other.query('SELECT request_id FROM transfer_authority.claims WHERE request_id=$1 FOR UPDATE NOWAIT',[pending?pending.intent.requestId:p.requestId]),e=>e.code==='55P03');
   },async db=>{
    await db.query('SELECT device_id FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[a.authorityId,d.r.deviceId]);
    if(kind!=='DISCOVERY')await db.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE',[b.id]);
    if(isTarget||pending)await db.query('SELECT request_id FROM transfer_authority.claims WHERE request_id=$1 FOR UPDATE',[pending?pending.intent.requestId:p.requestId]);
   });
   assert.deepEqual(await allRows(a),original);assert.equal((await fd.stat()).size,b.size);assert.equal((await stageFd.stat()).size,b.size);
   console.log('NX02_LATEST_TRANSFER_'+kind+' PASS');
  }finally{await fd.close();await stageFd.close();await fs.rm(dir,{recursive:true,force:true});}
 }
 assert.equal(s.pipeBytes()+d.pipeBytes(),0);
});
