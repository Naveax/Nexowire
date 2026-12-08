import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,X509Certificate} from 'node:crypto';
import {createServer} from 'node:https';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,mkdirSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {PassThrough} from 'node:stream';
import {DatabaseSync} from 'node:sqlite';
import pg from 'pg';
import {ProtectedRecoveryRuntimeAdmission,ProtectedSupervisorStatusPipe} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import {PostgresBrokerDispatchAuthority} from '../../src/agent/postgres-broker-dispatch-authority.js';
import {PostgresHelperSelectionAuthority} from '../../src/security/postgres-helper-selection-authority.js';
// Exact AI07 / AI05 sources are copied in the disposable runner only.
import {reviewTransferOperationLocked} from '../../src/security/transfer-operation-intent.js';
import {transferNativeClaimDigest} from '../../src/security/protected-transfer-authority.js';
import {bindRegisteredScheduledAgentV6Use} from '../../src/agent/windows-scheduled-v6-registered-use.js';
import {ScheduledAgentV6UseLedger} from '../../src/agent/windows-scheduled-v6-use-ledger.js';
import {scheduledAgentV6ForwardSigningBytes,scheduledAgentV6ReleaseSigningBytes,scheduledAgentV6ForwardEnvelopeSha256} from '../../src/agent/windows-scheduled-v6-evidence.js';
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
test('registered participant pins, generic product effect denial, and existing scheduled-use ledger composition',async t=>{
 const a=authority(),d=device(a,'target'),foreign=device(a,'source'),p=d.provider;
 const roleNames=['CORE_WRITER','HELPER_RUNTIME','HELPER_DEPLOYMENT','TRANSFER_SOURCE','TRANSFER_TARGET','SCHEDULER_FORWARD','SCHEDULER_RELEASE'];
 for(const role of roleNames){
  assert.equal(p.assertOperationParticipantReviewIdentity(role,d.participant(role)),undefined);
  assert.throws(()=>p.assertOperationParticipantReviewIdentity(role,foreign.participant(role)),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
  await assert.rejects(p.consumeOrdinaryEffectForProtectedHost({writer:role,operationId:uid(),operationNonce:sha(uid()),intentSha256:sha(uid()),head:a.head},Buffer.alloc(32,1),Buffer.alloc(32,2)),/OPERATION_SPECIFIC_NATIVE_AUTHORITY_REQUIRED/);
 }
 assert.equal(d.pipeBytes(),0);assert.throws(()=>p.assertOperationParticipantReviewIdentity('CORE_WRITER',d.participant('HELPER_RUNTIME')),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
 const binding={deviceId:d.r.deviceId,installationId:d.r.installationId,bootEpoch:uid(),attemptId:uid(),sourceCommit:'a'.repeat(40),fenceGeneration:1,fenceSha256:sha('fence'),taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:sha('task'),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:sha('runtime'),launcherSha256:sha('launcher'),helperSha256:sha('helper'),launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:4:4:5'};
 const {attemptId,fenceGeneration,fenceSha256,...registered}=binding;
 const f=key(),rel=key(),pins={forwardSpkiBase64:f.der,forwardSpkiSha256:f.pin.spkiSha256,releaseSpkiBase64:rel.der,releaseSpkiSha256:rel.pin.spkiSha256};
 const file=path.join(root,'scheduled-'+uid()+'.sqlite');let db=new DatabaseSync(file);t.after(()=>{if(db.isOpen)db.close();});
 db.exec(sql('scheduled-agent-v6-use-ledger.sql'));db.prepare('INSERT INTO scheduled_v6_metadata(singleton,authority_id,store_id,forward_pin,release_pin) VALUES(1,?,?,?,?)').run(a.authorityId,a.storeId,pins.forwardSpkiSha256,pins.releaseSpkiSha256);
 const bind=()=>bindRegisteredScheduledAgentV6Use(new ScheduledAgentV6UseLedger(db,{authorityId:a.authorityId,storeId:a.storeId,pins}),registered);
 assert.throws(()=>p.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_FORWARD',d.r,registered,d.participant('SCHEDULER_RELEASE')),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
 assert.equal(db.prepare('SELECT count(*) AS n FROM scheduled_v6_uses').get().n,0);
 p.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_FORWARD',d.r,registered,d.participant('SCHEDULER_FORWARD'));
 const forward={kind:'nexowire.scheduled-agent-v6.forward.v1',binding,issuedAtMs:Date.now()-10,expiresAtMs:Date.now()+120000};
 const fi={observed:binding,forwardEnvelope:{payload:forward,signature:sign(null,scheduledAgentV6ForwardSigningBytes(forward),f.privateKey).toString('base64url')}};
 const result=bind().consumeForward(fi);assert.equal(result.forwardConsumed,true);assert.equal(result.activationAuthorized,false);
 db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');
 p.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_RELEASE',d.r,registered,d.participant('SCHEDULER_RELEASE'));
 const assignment={rootPid:100,rootCreationFiletime:'133000000000000001',guardianPid:99,guardianCreationFiletime:'133000000000000000',sessionId:0};
 const release={kind:'nexowire.scheduled-agent-v6.release.v1',binding,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(fi.forwardEnvelope),issuedAtMs:Date.now(),expiresAtMs:Date.now()+20000};
 const ri={...fi,observedAssignment:assignment,releaseEnvelope:{payload:release,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(release),rel.privateKey).toString('base64url')}};
 assert.throws(()=>bind().consumeRelease({...ri,observedAssignment:{...assignment,rootCreationFiletime:'133000000000000002'}}),/ASSIGNMENT_MISMATCH/);
 const x=bind().consumeRelease(ri);assert.equal(x.releaseConsumed,true);assert.equal(x.nativeCustodyVerified,false);assert.equal(x.releaseAuthorized,false);
 assert.throws(()=>bind().consumeRelease(ri),/REPLAY|DENIED/);assert.equal(d.pipeBytes(),0);
});
test('CORE actual original PG claim review and signed witness, no permit/claim mutation',async()=>{
 const a=authority(),d=device(a,'target');await seedAuthority(a,[d]);
 const request=req(d),beginNonce=sha(uid()),dispatchId=uid(),commitNonce=sha(uid()),now=Date.now();
 await admin.query("INSERT INTO core_dispatch.claims(request_id,authority_id,device_id,dispatch_id,broker_id,request,sequence,reserved_at_ms,reserve_expires_ms,begin_nonce,state) VALUES($1,$2,$3,$4,$5,$6::jsonb,1,$7,$8,$9,'RESERVED')",[request.requestId,a.authorityId,d.r.deviceId,dispatchId,d.brokerId,JSON.stringify(request),now,now+120000,beginNonce]);
 // Existing operator schema and independent completion reader: test-only
 // provisioned proof writer and restricted caller. No new codec or ledger.
 await admin.query(sql('core-broker-native-completion.sql'));
 const observer=key(),committed=req(d),missing=req(d),committedId=uid(),missingId=uid(),committedBegin=sha(uid()),missingBegin=sha(uid()),committedNonce=sha(uid()),missingNonce=sha(uid());
 for(const [op,id,bn,cn,seq] of [[committed,committedId,committedBegin,committedNonce,2],[missing,missingId,missingBegin,missingNonce,3]])
  await admin.query("INSERT INTO core_dispatch.claims(request_id,authority_id,device_id,dispatch_id,broker_id,request,sequence,reserved_at_ms,reserve_expires_ms,begin_nonce,commit_nonce,commit_expires_ms,state) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12,'COMMITTED')",[op.requestId,a.authorityId,d.r.deviceId,id,d.brokerId,JSON.stringify(op),seq,now,now+120000,bn,cn,now+120000]);
 await admin.query('INSERT INTO core_dispatch.native_completion_policy(authority_id,signer_spki_sha256) VALUES($1,$2)',[a.authorityId,observer.pin.spkiSha256]);
 const proof={version:1,kind:'core_native_effect_completion_v1',authorityId:a.authorityId,dispatchId:committedId,brokerId:d.brokerId,commitNonce:committedNonce,request:committed,outcome:'TERMINAL_DRAINED',evidenceKind:'NATIVE_OPERATION_TERMINAL',evidenceSha256:sha('LAB independent terminal evidence'),completedAtMs:Date.now()};
 const proofBytes=Buffer.from(JSON.stringify(proof));
 await admin.query('INSERT INTO core_dispatch.native_effect_completions(request_id,authority_id,dispatch_id,commit_nonce,payload,signature) VALUES($1,$2,$3,$4,$5,$6)',[committed.requestId,a.authorityId,committedId,committedNonce,proofBytes.toString('base64url'),sign(null,proofBytes,observer.privateKey).toString('base64url')]);
 await admin.query('CREATE ROLE nx_fixture_core_review NOLOGIN; GRANT USAGE ON SCHEMA core_dispatch TO nx_fixture_core_review; GRANT SELECT ON core_dispatch.authorities,core_dispatch.grants,core_dispatch.claims,core_dispatch.native_completion_policy,core_dispatch.native_effect_completions TO nx_fixture_core_review; GRANT UPDATE(max_seen_ms) ON core_dispatch.authorities TO nx_fixture_core_review; GRANT UPDATE(state) ON core_dispatch.grants,core_dispatch.claims TO nx_fixture_core_review');
 await anchor(a);
 const core=new PostgresBrokerDispatchAuthority({authorityId:a.authorityId,pool:{connect:noCall},privateKeyPem:key().privateKey.export({type:'pkcs8',format:'pem'}).toString(),verifyProvenance:noCall,readProtectedBroker:noCall,verifyOwnerRevocation:noCall,verifyNativeDrain:noCall,recoveryWitness:d.witness,requireNativeCompletion:true,nativeCompletion:{observerPublicKeyPem:observer.pin.publicKeyPem,evidenceByCapability:{'LAB.operation':'NATIVE_OPERATION_TERMINAL'},clock:d.provider.runtimeClock()}});
 const input={participant:d.participant('CORE_WRITER'),head:a.head,phase:'COMMIT',request,brokerId:d.brokerId,beginNonce,dispatchId,commitNonce};
 const query='SELECT row_to_json(c)::text AS raw FROM core_dispatch.claims c WHERE request_id=$1',original=await rawRow(query,[request.requestId]);
 await locked(a,d,async(db,other)=>{
  flags(await core.reviewAnchoredCoreOperationLocked(db,d.provider,input));
  flags(await core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,phase:'RELEASE',commitNonce:undefined}));
  const fresh={...input,phase:'BEGIN',request:req(d),beginNonce:sha(uid()),dispatchId:undefined,commitNonce:undefined};
  flags(await core.reviewAnchoredCoreOperationLocked(db,d.provider,fresh));
  flags(await core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,phase:'RELEASE',request:committed,dispatchId:committedId,beginNonce:committedBegin,commitNonce:committedNonce}));
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,phase:'RELEASE',request:missing,dispatchId:missingId,beginNonce:missingBegin,commitNonce:missingNonce}),{code:'DISPATCH_ANCHORED_OPERATION_REVIEW_DENIED'});
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,phase:'RELEASE',request:committed,dispatchId:committedId,beginNonce:committedBegin,commitNonce:sha('foreign completion nonce')}),{code:'DISPATCH_ANCHORED_OPERATION_REVIEW_DENIED'});
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,beginNonce:sha('wrong')}),{code:'DISPATCH_ANCHORED_OPERATION_REVIEW_DENIED'});
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,participant:d.participant('HELPER_RUNTIME')}),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
  await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,{...input,request:{...request,fingerprint:sha('foreign')}}),{code:'DISPATCH_ANCHORED_OPERATION_REVIEW_DENIED'});
  await assert.rejects(other.query('SELECT request_id FROM core_dispatch.claims WHERE request_id=$1 FOR UPDATE NOWAIT',[request.requestId]),e=>e.code==='55P03');
  const s=snapshots.get(a.authorityId);s.state='FROZEN';try{await assert.rejects(core.reviewAnchoredCoreOperationLocked(db,d.provider,input),/OPERATION_REVIEW_ANCHOR_DENIED/);}finally{s.state='COMMITTED';}
 },async db=>{for(const op of [request,committed,missing])await db.query('SELECT request_id FROM core_dispatch.claims WHERE request_id=$1 FOR UPDATE',[op.requestId]);},true);
 assert.deepEqual(await rawRow(query,[request.requestId]),original);
 await assert.rejects(core.reviewAnchoredCoreOperationLocked(admin,d.provider,input),/OPERATION_REVIEW_TRANSACTION_DENIED/);
 assert.equal(d.pipeBytes(),0);
});
test('Helper actual original selection and lease, runtime vs deployment and committed-phase boundaries',async()=>{
 const a=authority(),s=device(a,'source'),d=device(a,'target');await seedAuthority(a,[s,d]);
 const selections=new Map();
 for(const v of [s,d]){
  const sel={revision:uid(),pin:{sha256:sha(uid()),signerSha256:sha(uid())}},z=v.scope;selections.set(v.r.deviceId,sel);
  await admin.query('INSERT INTO helper_selection.selections(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,revision,sha256,signer_sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)',[z.authorityId,z.deviceId,z.ownerId,z.deviceEpoch,z.sessionEpoch,z.ownerEpoch,z.generation,z.brokerId,sel.revision,sel.pin.sha256,sel.pin.signerSha256]);
 }
 const expected=selections.get(d.r.deviceId),request={requestId:uid(),operation:'upgrade',expected,desired:{sha256:sha(uid()),signerSha256:sha(uid())},sourcePath:'C:\\ProgramData\\Nexowire\\helper.exe'};
 const lease={id:uid(),requestId:request.requestId,kind:'DEPLOYMENT',expectedRevision:expected.revision};
 await admin.query("INSERT INTO helper_selection.leases(id,request_id,authority_id,device_id,kind,request_hash,expected_revision,state) VALUES($1,$2,$3,$4,'DEPLOYMENT',$5,$6,'ACTIVE')",[lease.id,lease.requestId,a.authorityId,d.r.deviceId,sha(JSON.stringify(request)),lease.expectedRevision]);
 await anchor(a);
 const backend=v=>new PostgresHelperSelectionAuthority({pool:{connect:noCall},scope:v.scope,legacyWitness:v.witness,verifyProvenance:noCall,verifyEvidence:noCall});
 const b=backend(d),input={participant:d.participant('HELPER_DEPLOYMENT'),head:a.head,phase:'COMMIT',lease,expectedSelection:expected,request};
 const query='SELECT row_to_json(l)::text AS raw FROM helper_selection.leases l WHERE id=$1',original=await rawRow(query,[lease.id]);
 await locked(a,d,async(db,other)=>{
  for(const phase of ['COMMIT','READ','RELEASE'])flags(await b.reviewAnchoredHelperOperationLocked(db,d.provider,{...input,phase}));
  await assert.rejects(b.reviewAnchoredHelperOperationLocked(db,d.provider,{...input,participant:d.participant('HELPER_RUNTIME')}),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
  await assert.rejects(b.reviewAnchoredHelperOperationLocked(db,d.provider,{...input,request:{...request,desired:{...request.desired,sha256:sha('foreign')}}}),/HELPER_ANCHORED_OPERATION_REVIEW_DENIED/);
  await assert.rejects(b.reviewAnchoredHelperOperationLocked(db,d.provider,{...input,lease:{...lease,id:uid()}}),/HELPER_ANCHORED_OPERATION_REVIEW_DENIED/);
  await assert.rejects(other.query('SELECT id FROM helper_selection.leases WHERE id=$1 FOR UPDATE NOWAIT',[lease.id]),e=>e.code==='55P03');
 },async db=>{await db.query('SELECT revision FROM helper_selection.selections WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[a.authorityId,d.r.deviceId]);await db.query('SELECT id FROM helper_selection.leases WHERE id=$1 FOR UPDATE',[lease.id]);});
 const b2=backend(s),sel=selections.get(s.r.deviceId),begin={participant:s.participant('HELPER_RUNTIME'),head:a.head,phase:'BEGIN_RUNTIME',lease:{id:uid(),requestId:uid(),kind:'RUNTIME',expectedRevision:sel.revision},expectedSelection:sel};
 await locked(a,s,async db=>{
  flags(await b2.reviewAnchoredHelperOperationLocked(db,s.provider,begin));
  const req2={...request,requestId:uid(),expected:sel},deployment={...begin,participant:s.participant('HELPER_DEPLOYMENT'),phase:'BEGIN_DEPLOYMENT',lease:{id:uid(),requestId:req2.requestId,kind:'DEPLOYMENT',expectedRevision:sel.revision},request:req2};
  flags(await b2.reviewAnchoredHelperOperationLocked(db,s.provider,deployment));
  await assert.rejects(b2.reviewAnchoredHelperOperationLocked(db,s.provider,{...begin,phase:'COMMIT'}),/HELPER_ANCHORED_OPERATION_REVIEW_DENIED/);
 },db=>db.query('SELECT revision FROM helper_selection.selections WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[a.authorityId,s.r.deviceId]));
 assert.deepEqual(await rawRow(query,[lease.id]),original);assert.equal(d.pipeBytes()+s.pipeBytes(),0);
});
test('exact AI07 adapter under original source/target PG transaction and distinct enrolled role/peer pins; no generic consume',async()=>{
 const a=authority(),s=device(a,'source'),d=device(a,'target');await seedAuthority(a,[s,d]);
 const source=s.endpoint('TRANSFER_SOURCE'),target=d.endpoint('TRANSFER_TARGET'),receipt=key(),project='nx-role-review';
 await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,4,7,$8,$9,4,7,$10,$11,$12,'ACTIVE',$13)",[a.authorityId,a.grantOwnerId,project,s.r.deviceId,d.r.deviceId,s.r.deviceEpoch,s.r.sessionEpoch,d.r.deviceEpoch,d.r.sessionEpoch,'C:\\ProgramData\\Nexowire\\source','C:\\ProgramData\\Nexowire\\target',receipt.pin.publicKeyPem,Date.now()+120000]);
 const cases=[];
 for(const kind of ['SOURCE_RANGE','TARGET_WRITE']){
  const id=uid(),targetPath='C:\\ProgramData\\Nexowire\\target\\'+id+'.bin',binding={ownerId:a.grantOwnerId,projectId:project,sourceDeviceId:s.r.deviceId,targetDeviceId:d.r.deviceId,id,sourcePath:'C:\\ProgramData\\Nexowire\\source\\file.bin',targetPath,stagePath:targetPath+'.nexowire-upload-'+id+'.part',size:3,sha256:sha('abc')};
  const lease={epoch:2,token:sha(uid())},requestId=uid(),intent={kind:'write',requestId,epoch:2,offset:0,length:3,sha256:binding.sha256,dispatched:true};
  const claim={claimId:uid(),jobId:id,requestId,epoch:2,intentSha256:transferNativeClaimDigest(binding,lease,intent)},isSource=kind==='SOURCE_RANGE',operation=isSource?{kind,operationId:uid(),operationNonce:sha(uid()),offset:0,length:3}:{kind,operationId:requestId,operationNonce:sha(uid()),intent,claim,sourceEvidenceSha256:sha('LAB source proof reference'),targetReadbackSha256:null};
  await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,2,$9,0,false,$10,'ACTIVE')",[id,a.authorityId,a.grantOwnerId,project,s.r.deviceId,d.r.deviceId,targetPath.toLowerCase(),JSON.stringify(binding),sha(lease.token),isSource?null:requestId]);
  if(!isSource)await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,2,$4,$5,$6::jsonb,'ACTIVE')",[requestId,id,claim.claimId,sha(lease.token),claim.intentSha256,JSON.stringify(intent)]);
  cases.push({binding,lease,operation,source,target,actorDeviceId:isSource?s.r.deviceId:d.r.deviceId,actorPrincipalSha256:isSource?source.principalSha256:target.principalSha256,actorNativeIdentitySha256:isSource?source.nativeIdentitySha256:target.nativeIdentitySha256,targetReceiptSignerSpkiSha256:receipt.pin.spkiSha256,authorityId:a.authorityId,storeId:a.storeId,tenantId:a.tenantId,head:a.head});
 }
 await anchor(a);
 for(const input of cases){
  const isSource=input.operation.kind==='SOURCE_RANGE',actor=isSource?s:d,otherActor=isSource?d:s,role=isSource?'TRANSFER_SOURCE':'TRANSFER_TARGET',participant=isSource?source:target;
  const query='SELECT row_to_json(j)::text AS raw FROM transfer_authority.jobs j WHERE id=$1',original=await rawRow(query,[input.binding.id]);
  await locked(a,actor,async(db,other)=>{
   const before=await actor.provider.reviewAnchoredOperationContextLocked(db,role,participant,a.head,actor.witness);flags(before);
   const reviewed=await reviewTransferOperationLocked(db,input);assert.equal(reviewed.operationCandidate.writer,role);assert.equal(reviewed.effectAuthorized,false);assert.equal(reviewed.runtimeAuthorized,false);assert.equal(reviewed.settlementAuthorized,false);
   const after=await actor.provider.reviewAnchoredOperationContextLocked(db,role,participant,a.head,actor.witness);
   assert.equal(before.transactionIdentity,after.transactionIdentity);assert.equal(before.transitionSha256,after.transitionSha256);
   await assert.rejects(otherActor.provider.reviewAnchoredOperationContextLocked(db,role,participant,a.head,otherActor.witness),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
   await assert.rejects(actor.provider.consumeOrdinaryEffectForProtectedHost(reviewed.operationCandidate,Buffer.alloc(32,1),Buffer.alloc(32,2)),/OPERATION_SPECIFIC_NATIVE_AUTHORITY_REQUIRED/);
   await assert.rejects(other.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE NOWAIT',[input.binding.id]),e=>e.code==='55P03');
  },async db=>{await db.query('SELECT device_id FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[a.authorityId,otherActor.r.deviceId]);await db.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE',[input.binding.id]);if(!isSource)await db.query('SELECT request_id FROM transfer_authority.claims WHERE request_id=$1 FOR UPDATE',[input.operation.claim.requestId]);});
  assert.deepEqual(await rawRow(query,[input.binding.id]),original);
 }
 assert.equal(s.pipeBytes()+d.pipeBytes(),0);
});
