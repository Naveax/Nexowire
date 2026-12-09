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
import {ProtectedRecoveryRuntimeAdmission,ProtectedSupervisorStatusPipe} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import {PostgresBrokerDispatchAuthority} from '../../src/agent/postgres-broker-dispatch-authority.js';
import {PostgresHelperSelectionAuthority} from '../../src/security/postgres-helper-selection-authority.js';
// Exact AI07 / AI05 sources are copied in the disposable runner only.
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
 return {r,provider,witness,participant,endpoint,brokerId,scope,pipeBytes:()=>pipeBytes};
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

test('CORE configured credential fence matches participant certificate and original reservation, locks revocation',async()=>{
 const a=authority(),d=device(a,'target');await seedAuthority(a,[d]);
 const participant=d.participant('CORE_WRITER'),request=req(d),now=Date.now(),beginNonce=sha(uid()),dispatchId=uid(),commitNonce=sha(uid()),credential={credentialSha256:sha(uid()),certificateSha256:participant.principalSha256};
 await admin.query("INSERT INTO core_dispatch.broker_credentials(authority_id,credential_sha256,certificate_sha256,broker_id,owner_id,device_id,installation_id,device_epoch,session_epoch,state,not_before_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'ACTIVE',$10,$11)",[a.authorityId,credential.credentialSha256,credential.certificateSha256,d.brokerId,d.r.grantOwnerId,d.r.deviceId,d.r.installationId,d.r.deviceEpoch,d.r.sessionEpoch,now-1000,now+120000]);
 await admin.query("INSERT INTO core_dispatch.claims(request_id,authority_id,device_id,dispatch_id,broker_id,request,sequence,reserved_at_ms,reserve_expires_ms,begin_nonce,state) VALUES($1,$2,$3,$4,$5,$6::jsonb,1,$7,$8,$9,'RESERVED')",[request.requestId,a.authorityId,d.r.deviceId,dispatchId,d.brokerId,JSON.stringify(request),now,now+120000,beginNonce]);
 await admin.query("INSERT INTO core_dispatch.claim_credentials(authority_id,request_id,credential_sha256,certificate_sha256) VALUES($1,$2,$3,$4)",[a.authorityId,request.requestId,credential.credentialSha256,credential.certificateSha256]);
 await admin.query('CREATE ROLE nx_fixture_core_review NOLOGIN; GRANT USAGE ON SCHEMA core_dispatch TO nx_fixture_core_review; GRANT SELECT ON core_dispatch.authorities,core_dispatch.grants,core_dispatch.claims,core_dispatch.claim_credentials TO nx_fixture_core_review; GRANT UPDATE(max_seen_ms) ON core_dispatch.authorities TO nx_fixture_core_review; GRANT UPDATE(state) ON core_dispatch.grants,core_dispatch.claims TO nx_fixture_core_review; GRANT EXECUTE ON FUNCTION core_dispatch.lock_active_broker_credential(uuid,text,text,uuid,uuid,uuid,uuid,uuid) TO nx_fixture_core_review');
 await anchor(a);
 const core=new PostgresBrokerDispatchAuthority({authorityId:a.authorityId,pool:{connect:noCall},privateKeyPem:key().privateKey.export({type:'pkcs8',format:'pem'}).toString(),verifyProvenance:noCall,readProtectedBroker:noCall,verifyOwnerRevocation:noCall,verifyNativeDrain:noCall,recoveryWitness:d.witness,requireCredentialFence:true});
 const input={participant,head:a.head,phase:'COMMIT',request,brokerId:d.brokerId,beginNonce,dispatchId,commitNonce,authenticatedCredential:credential};
 const original=await rawRow('SELECT * FROM core_dispatch.claims WHERE request_id=$1',[request.requestId]);
 await locked(a,d,async(db,other)=>{
  flags(await core.reviewAnchoredCoreOperationLocked(db,d.provider,input));
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,authenticatedCredential:undefined}),{code:'DISPATCH_STORE_AUTHENTICATED_CREDENTIAL_REQUIRED'});
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,authenticatedCredential:{...credential,certificateSha256:sha('foreign')}}),{code:'DISPATCH_ANCHORED_OPERATION_REVIEW_DENIED'});
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,authenticatedCredential:{...credential,credentialSha256:sha('foreign')}}),{code:'DISPATCH_STORE_CREDENTIAL_REVOKED_OR_STALE'});
  await assert.rejects(other.query('SELECT credential_sha256 FROM core_dispatch.broker_credentials WHERE authority_id=$1 AND credential_sha256=$2 FOR UPDATE NOWAIT',[a.authorityId,credential.credentialSha256]),e=>e.code==='55P03');
 },db=>db.query('SELECT request_id FROM core_dispatch.claims WHERE request_id=$1 FOR UPDATE',[request.requestId]),true);
 assert.deepEqual(await rawRow('SELECT * FROM core_dispatch.claims WHERE request_id=$1',[request.requestId]),original);
 await assert.rejects(admin.query("UPDATE core_dispatch.broker_credentials SET state='REVOKED' WHERE authority_id=$1 AND credential_sha256=$2",[a.authorityId,credential.credentialSha256]),/LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED/);
 const a2=authority(),d2=device(a2,'target');await seedAuthority(a2,[d2]);
 const part2=d2.participant('CORE_WRITER'),cred2={credentialSha256:sha(uid()),certificateSha256:part2.principalSha256};
 await admin.query("INSERT INTO core_dispatch.broker_credentials(authority_id,credential_sha256,certificate_sha256,broker_id,owner_id,device_id,installation_id,device_epoch,session_epoch,state,not_before_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'ACTIVE',$10,$11)",[a2.authorityId,cred2.credentialSha256,cred2.certificateSha256,d2.brokerId,d2.r.grantOwnerId,d2.r.deviceId,d2.r.installationId,d2.r.deviceEpoch,d2.r.sessionEpoch,now-1000,now+120000]);
 await admin.query("UPDATE core_dispatch.broker_credentials SET state='REVOKED' WHERE authority_id=$1 AND credential_sha256=$2",[a2.authorityId,cred2.credentialSha256]);
 await anchor(a2);
 const core2=new PostgresBrokerDispatchAuthority({authorityId:a2.authorityId,pool:{connect:noCall},privateKeyPem:key().privateKey.export({type:'pkcs8',format:'pem'}).toString(),verifyProvenance:noCall,readProtectedBroker:noCall,verifyOwnerRevocation:noCall,verifyNativeDrain:noCall,recoveryWitness:d2.witness,requireCredentialFence:true});
 await locked(a2,d2,db=>assert.rejects(core2.reviewAnchoredCoreOperationLocked(db,d2.provider,{participant:part2,head:a2.head,phase:'BEGIN',request:req(d2),brokerId:d2.brokerId,beginNonce:sha(uid()),authenticatedCredential:cred2}),{code:'DISPATCH_STORE_CREDENTIAL_REVOKED_OR_STALE'}),async()=>{},true);
 assert.equal(d.pipeBytes(),0);console.log('NX02_CORE_ORIGINAL_CREDENTIAL_FENCE PASS');
});
test('Helper exact committed original deployment and runtime row reread after signed witness rejects drift',async()=>{
 const a=authority(),d=device(a,'target');await seedAuthority(a,[d]);
 const expected={revision:uid(),pin:{sha256:sha(uid()),signerSha256:sha(uid())}},desired={sha256:sha(uid()),signerSha256:sha(uid())},current={revision:uid(),pin:desired},request={requestId:uid(),operation:'upgrade',expected,desired,sourcePath:'C:\\ProgramData\\Nexowire\\helper.exe'};
 const lease={id:uid(),requestId:request.requestId,kind:'DEPLOYMENT',expectedRevision:expected.revision},z=d.scope;
 await admin.query('INSERT INTO helper_selection.selections(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,revision,sha256,signer_sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)',[z.authorityId,z.deviceId,z.ownerId,z.deviceEpoch,z.sessionEpoch,z.ownerEpoch,z.generation,z.brokerId,current.revision,desired.sha256,desired.signerSha256]);
 await admin.query("INSERT INTO helper_selection.leases(id,request_id,authority_id,device_id,kind,request_hash,expected_revision,state,committed_revision) VALUES($1,$2,$3,$4,'DEPLOYMENT',$5,$6,'COMMITTED',$7)",[lease.id,lease.requestId,a.authorityId,d.r.deviceId,sha(JSON.stringify(request)),lease.expectedRevision,current.revision]);
 await anchor(a);
 const backend=new PostgresHelperSelectionAuthority({pool:{connect:noCall},scope:d.scope,legacyWitness:d.witness,verifyProvenance:noCall,verifyEvidence:noCall});
 const input={participant:d.participant('HELPER_DEPLOYMENT'),head:a.head,phase:'RELEASE',lease,expectedSelection:current,request};
 const orig=await rawRow('SELECT * FROM helper_selection.leases WHERE id=$1',[lease.id]);
 await locked(a,d,async(db,other)=>{
  flags(await backend.reviewAnchoredHelperOperationLocked(db,d.provider,input));
  // A real raw legacy mutation is rejected even on this anchored tx.
  await db.query('SAVEPOINT fixture_denial');
  await assert.rejects(db.query("UPDATE helper_selection.leases SET state='RELEASED' WHERE id=$1",[lease.id]),/LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED/);
  await db.query('ROLLBACK TO SAVEPOINT fixture_denial');
  // Inject only a defective reader's changed row on final re-read. No SQL
  // guard is disabled; all actual database rows remain unchanged.
  let reads=0,changed=false;
  const wrapped={query:async(q,v)=>{const result=await db.query(q,v);if(q.includes('SELECT * FROM helper_selection.leases WHERE id=')&&++reads===2){changed=true;return {...result,rows:result.rows.map(row=>({...row,state:'RELEASED'}))};}return result;}};
  await assert.rejects(backend.reviewAnchoredHelperOperationLocked(wrapped,d.provider,input),/HELPER_ANCHORED_OPERATION_REVIEW_DENIED/);assert.equal(changed,true);
  await assert.rejects(other.query('SELECT id FROM helper_selection.leases WHERE id=$1 FOR UPDATE NOWAIT',[lease.id]),e=>e.code==='55P03');
 },async db=>{await db.query('SELECT revision FROM helper_selection.selections WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[a.authorityId,d.r.deviceId]);await db.query('SELECT id FROM helper_selection.leases WHERE id=$1 FOR UPDATE',[lease.id]);});
 assert.deepEqual(await rawRow('SELECT * FROM helper_selection.leases WHERE id=$1',[lease.id]),orig);assert.equal(d.pipeBytes(),0);console.log('NX02_HELPER_COMMITTED_ROW_RECHECK PASS');
});
