// Real disposable PG + existing signed HTTPS protocol; all keys/evidence LAB only.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,randomUUID,randomBytes,generateKeyPairSync,sign,verify,X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,realpathSync} from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import {request} from 'node:https';
import {checkServerIdentity} from 'node:tls';
import {scheduledAgentV6ForwardSigningBytes} from '../../src/agent/windows-scheduled-v6-evidence.js';
import {finalTransferSigningBytes} from '../../src/agent/native-transfer-publisher.js';
import {reviewTransferOperationLocked} from '../../src/security/transfer-operation-intent.js';
import {transferNativeClaimDigest} from '../../src/security/protected-transfer-authority.js';
import {PostgresLifecycleWitness,createLifecycleWitnessServer} from '../../src/security/postgres-lifecycle-witness.js';
import {ProtectedRecoveryWitnessReadback,createRecoveryCommitReadback,witnessCanonicalJson as json} from '../../src/security/recovery-provider-readback.js';
import {stageConsume,stageTerminal} from '../../src/security/recovery-anchored-authority-review.js';
import {PostgresMonotonicWitness} from '../../src/agent/postgres-monotonic-witness.js';
const uid=randomUUID,sha=v=>createHash('sha256').update(v).digest('hex'),h=c=>c.repeat(64),pin=k=>sha(k.export({type:'spki',format:'der'}));
const digest=t=>sha(json(['nexowire.lifecycle.pending.v1',t])),genesis={sequence:'0',hash:h('0')};
const evidence=generateKeyPairSync('ed25519'),wkey=generateKeyPairSync('ed25519'),ack=generateKeyPairSync('ed25519');
const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
function transition(s,previous=genesis,leaseId=uid(),terminal,operator,originalConsume){
 const kind=terminal?'TERMINAL':'CONSUME',sequence=(BigInt(previous.sequence)+1n).toString();
 const body=terminal?[kind,s,leaseId,originalConsume,terminal,operator]:[kind,s,leaseId];
 return {kind,scope:s,leaseId,previous,next:{sequence,hash:sha(json(['nexowire.lifecycle.transition.v1',previous.sequence,previous.hash,sequence,body]))},...(terminal?{terminal,operator,originalConsume}:{})};
}
function certificates(dir){
 const run=(...a)=>execFileSync('openssl',a,{cwd:dir,stdio:'ignore',timeout:15000});
 run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-subj','/CN=NX03 test CA','-days','1');
 for(const n of ['server','client','wrong']){
  run('req','-newkey','rsa:2048','-nodes','-keyout',n+'.key','-out',n+'.csr','-subj','/CN='+n);
  writeFileSync(path.join(dir,n+'.ext'),n==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
  run('x509','-req','-in',n+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',n+'.pem','-days','1','-extfile',n+'.ext');
 }
 return n=>readFileSync(path.join(dir,n),'utf8');
}
test('real PG witness, existing CAS and restore divergence',async()=>{
 const root=realpathSync(process.env.NX03_DISPOSABLE_ROOT??'/nonexistent');
 assert.equal(readFileSync(path.join(root,'fixture.marker'),'utf8'),'NX03_DISPOSABLE_ONLY\n');
 const cfg=(cluster,user='nx_fixture_admin',database='postgres')=>({host:path.join(root,cluster,'sock'),port:cluster==='external'?55484:55483,user,database,connectionTimeoutMillis:2000,max:8});
 const ext=new pg.Pool(cfg('external')),admin=new pg.Pool(cfg('primary')),consume=new pg.Pool(cfg('primary','nx_fixture_consume')),reconcile=new pg.Pool(cfg('primary','nx_fixture_reconcile'));
 const ackPool=new pg.Pool(cfg('primary','nx_fixture_ack'));
 const pools=[ext,admin,consume,reconcile,ackPool],servers=[],tls=certificates(mkdtempSync(path.join(root,'tls-')));
 let passed=0;const ok=name=>{passed++;console.log('NX03_PASS '+name);};
 async function seed(primary=false,ackRoute=false){
  const authorityId=uid(),storeId=uid(),ownerAccountId=uid(),deviceId=uid(),deviceEpoch=uid(),sessionEpoch=uid(),directoryHead=h('a');
  const s={authorityId,storeId,ownerAccountId,ownerEpoch:'1',directoryHead,deviceId,installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch,generation:'1',purpose:'rollback',transactionSha256:sha(uid()),authorizationId:uid(),attemptId:uid(),requestId:uid(),challenge:h('b'),requestSha256:h('c'),bindingSha256:h('d'),envelopeSha256:h('e'),signerSpkiSha256:pin(evidence.publicKey),deadlineMs:Date.now()+25000};
  await ext.query("INSERT INTO witness_devices(device_id,owner_id,epoch,generation,state) VALUES($1,$2,$3,1,'active')",[deviceId,ownerAccountId,deviceEpoch]);
  await ext.query("INSERT INTO witness_delegations(device_id,owner_id,epoch,session_epoch,generation,max_seen_ms) VALUES($1,$2,$3,$4,1,0)",[deviceId,ownerAccountId,deviceEpoch,sessionEpoch]);
  await ext.query("INSERT INTO witness_lifecycle(authority_id,store_id,owner_account_id,owner_epoch,directory_head,sequence,head,state,transition_sha256) VALUES($1,$2,$3,1,$4,0,$5,'COMMITTED',$6)",[authorityId,storeId,ownerAccountId,directoryHead,genesis.hash,h('1')]);
  if(primary){
   await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
   try{await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms,lifecycle_store_id,lifecycle_sequence,lifecycle_head) VALUES($1,1,$2,0,$3)',[authorityId,storeId,genesis.hash]);}
   finally{await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');}
  }
  const proofs=new Map(),authorize=t=>{proofs.set(digest(t),sign(null,Buffer.from(json(t)),evidence.privateKey));return t;};
  const provenance=async()=>({verified:true,authorityId,validUntil:Date.now()+20000});
  const backend=new PostgresLifecycleWitness({pool:ext,authorityId,storeId,verifyProvenance:provenance,verifyFrozenHistoryLocked:async(_db,t,local,proof)=>{if(!verify(null,Buffer.from(json([t,local])),evidence.publicKey,proof))throw Error('HISTORY_PROOF_DENIED');},verifyTransitionLocked:async(_db,t,_peer,signal)=>{
   signal.throwIfAborted();const proof=proofs.get(digest(t));if(!proof||!verify(null,Buffer.from(json(t)),evidence.publicKey,proof))throw Error('FIXTURE_EVIDENCE_DENIED');
  }});
  const server=createLifecycleWitnessServer(backend,{tls:{ca:tls('ca.pem'),cert:tls('server.pem'),key:tls('server.key')},peerSpkiSha256:pin(new X509Certificate(tls('client.pem')).publicKey),signer:wkey.privateKey,signerSpkiSha256:pin(wkey.publicKey),...(ackRoute?{ackIssuance:{peerSpkiSha256:pin(new X509Certificate(tls('client.pem')).publicKey),config:{primary:ackPool,signer:ack.privateKey,signerSpkiSha256:pin(ack.publicKey),witnessSpkiSha256:pin(wkey.publicKey),originalAuthorizationSpkiSha256:pin(evidence.publicKey),verifyNativeLocked:async(_db,expected)=>{assert.deepEqual(expected.scope,s);}}}}:{})});
  servers.push(server);let drop=false;
  server.prependListener('request',(req,res)=>{if(drop){drop=false;res.end=()=>{req.socket.destroy();return res;};}});
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const c={authorityId,storeId,endpoint:'https://127.0.0.1:'+server.address().port+'/v1/lifecycle/readback',caPem:tls('ca.pem'),clientCertificatePem:tls('client.pem'),clientKeyPem:tls('client.key'),serverSpkiSha256:pin(new X509Certificate(tls('server.pem')).publicKey),witnessPublicKeyPem:wkey.publicKey.export({type:'spki',format:'pem'}).toString(),witnessSpkiSha256:pin(wkey.publicKey),recoveryAckSpkiSha256:pin(ack.publicKey)};
  const w=new ProtectedRecoveryWitnessReadback(c),op={ownerAccountId,ownerEpoch:'1',directoryHead};
  const row=async()=>(await ext.query('SELECT * FROM witness_lifecycle WHERE authority_id=$1',[authorityId])).rows[0];
  const uses=async()=>(await ext.query('SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1',[authorityId])).rows;
  const boundary=pool=>({admit:async()=>s,verifyLocked:async(_db,scope,head)=>{assert.deepEqual(scope,s);const v=await w.current();assert.equal(v.state,'COMMITTED');assert.deepEqual(v.head,head);return {authorityId,storeId,deviceId,installationLineageId:s.installationLineageId,resourceId:s.resourceId,bootId:s.bootId,generation:s.generation,directoryHead,head,nativeFenceSha256:h('8'),expiresMs:Math.min(s.deadlineMs,Date.now()+5000),participants:writers.map(writer=>({writer,state:'DRAINED',evidenceSha256:h('9')}))};},
   preparePending:t=>w.preparePending(t),compareAndAppend:t=>w.compareAndAppend(t),freezeUnknown:(t,r)=>w.freezeUnknown(t,r),
   verifyTerminalLocked:async(_db,t,terminal,proof)=>{if(!verify(null,Buffer.from(json([t,terminal])),evidence.publicKey,proof))throw Error('FIXTURE_TERMINAL_SIGNATURE_DENIED');return op;},
   readback:t=>createRecoveryCommitReadback(pool,w).readback(t)});
  return {s,deviceEpoch,w,c,authorize,row,uses,op,boundary,provenance,backend,drop:()=>{drop=true;}};
 }
 try{
  const signal=()=>new AbortController().signal,tk=generateKeyPairSync('ed25519'),rk=generateKeyPairSync('ed25519');
  const signer=k=>({publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:pin(k.publicKey)});
  const f=await seed(),s=f.s,headT={sequence:'0',hash:sha(uid())};
  await ext.query('UPDATE witness_lifecycle SET head=$2 WHERE authority_id=$1',[s.authorityId,headT.hash]);
  const b={ownerId:s.ownerAccountId,projectId:'lab',sourceDeviceId:uid(),targetDeviceId:s.deviceId,id:uid(),sourcePath:'C:\\source\\file',targetPath:'C:\\ProgramData\\file',size:0,sha256:sha('')};
  b.stagePath=b.targetPath+'.nexowire-upload-'+b.id+'.part';
  const l={epoch:1,token:sha(uid())},p={kind:'publish',requestId:uid(),epoch:1,offset:0,length:0,sha256:b.sha256,dispatched:true};
  const c={claimId:uid(),jobId:b.id,requestId:p.requestId,epoch:1,intentSha256:transferNativeClaimDigest(b,l,p)};
  const scope={authorityId:s.authorityId,storeId:s.storeId,tenantId:uid(),deviceId:s.deviceId,registrationSha256:sha(uid()),principalSha256:sha(uid()),nativeIdentitySha256:sha(uid()),participantSignerSpkiSha256:pin(tk.publicKey),head:headT};
  const target={scope,operationNonce:sha(uid()),operationIntentSha256:sha(uid()),binding:b,lease:l,intent:p,claim:c,sourceEvidenceSha256:sha(uid()),sourceVersionSha256:sha(uid()),targetReceiptSignerSpkiSha256:pin(rk.publicKey),namespaceIdentitySha256:sha(uid()),receiptNamespaceIdentitySha256:sha(uid()),stageIdentitySha256:sha(uid()),targetReadbackSha256:sha(uid())};
  const o={operation:{writer:'TRANSFER_TARGET',operationId:p.requestId,operationNonce:target.operationNonce,intentSha256:target.operationIntentSha256,head:headT},target,installationId:uid(),installationLineageId:s.installationLineageId,owner:{...f.op,deviceEpoch:f.deviceEpoch,sessionEpoch:s.sessionEpoch,delegationGeneration:'1'},reservationSha256:sha(uid()),nativeOwnerSha256:scope.nativeIdentitySha256,nativeOperationSha256:sha(uid())};
  const common={authorityId:s.authorityId,storeId:s.storeId,ownerAccountId:s.ownerAccountId,ownerEpoch:'1',directoryHead:s.directoryHead,directoryId:uid(),directoryGeneration:'1',restoreEpoch:uid(),grantOwnerId:b.ownerId,generation:'1'};
  const reg={...common,deviceId:s.deviceId,deviceEpoch:f.deviceEpoch,sessionEpoch:s.sessionEpoch,installationLineageId:o.installationLineageId,installationId:o.installationId,registrationSha256:scope.registrationSha256,resourceId:uid(),bootId:uid(),enrollmentId:uid()};
  const sourceReg={...common,deviceId:b.sourceDeviceId,deviceEpoch:uid(),sessionEpoch:uid(),installationLineageId:uid(),installationId:uid(),registrationSha256:sha(uid()),resourceId:uid(),bootId:uid(),enrollmentId:uid()};
  const te={registration:reg,tenantId:scope.tenantId,brokerId:uid(),principalSha256:scope.principalSha256,nativeIdentitySha256:scope.nativeIdentitySha256,participantSignerSpkiSha256:pin(tk.publicKey)};
  const se={registration:sourceReg,tenantId:scope.tenantId,brokerId:uid(),principalSha256:sha(uid()),nativeIdentitySha256:sha(uid()),participantSignerSpkiSha256:pin(evidence.publicKey)};
  await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,1)',[s.authorityId]);
  for(const e of [se,te])await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,1,1,$6,'ACTIVE')",[s.authorityId,e.registration.deviceId,b.ownerId,e.registration.deviceEpoch,e.registration.sessionEpoch,e.brokerId]);
  await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,$8,$9,1,1,$10,$11,$12,'ACTIVE',$13)",[s.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId,sourceReg.deviceEpoch,sourceReg.sessionEpoch,reg.deviceEpoch,reg.sessionEpoch,'C:\\source','C:\\ProgramData',signer(rk).publicKeyPem,Date.now()+120000]);
  await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,1,$9,0,true,NULL,'ACTIVE')",[b.id,s.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId,b.targetPath.toLowerCase(),JSON.stringify(b),sha(l.token)]);
  await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,1,$4,$5,$6::jsonb,'ACTIVE')",[p.requestId,b.id,c.claimId,sha(l.token),c.intentSha256,JSON.stringify(p)]);
  await admin.query('UPDATE transfer_authority.jobs SET pending_id=$2 WHERE id=$1',[b.id,p.requestId]);
  await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
  try{await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$2,lifecycle_sequence=0,lifecycle_head=$3 WHERE authority_id=$1',[s.authorityId,s.storeId,headT.hash]);}finally{await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');}
  const review={authorityId:s.authorityId,storeId:s.storeId,tenantId:scope.tenantId,head:headT,binding:b,lease:l,source:se,target:te,actorDeviceId:b.targetDeviceId,actorPrincipalSha256:te.principalSha256,actorNativeIdentitySha256:te.nativeIdentitySha256,targetReceiptSignerSpkiSha256:pin(rk.publicKey),operation:{kind:'TARGET_PUBLISH',operationId:p.requestId,operationNonce:target.operationNonce,intent:p,claim:c,sourceEvidenceSha256:target.sourceEvidenceSha256,targetReadbackSha256:target.targetReadbackSha256}};
  async function primary(work,pool=admin){const db=await pool.connect();try{await db.query('BEGIN');await db.query('SELECT pg_current_xact_id()');return await work(db);}finally{await db.query('ROLLBACK');db.release();}}
  const original=await primary(db=>reviewTransferOperationLocked(db,review));
  o.operation=original.operationCandidate;target.operationIntentSha256=o.operation.intentSha256;
  const originalSig=sign(null,Buffer.from(json(o)),evidence.privateKey);
  let terminalProof,confirmProof;
  const provider=f.backend.bindTransferPublication({targetSigner:signer(tk),receiptSigner:signer(rk),
    verifyOriginalLocked:async(_db,original)=>{if(!verify(null,Buffer.from(json(original)),evidence.publicKey,originalSig))throw Error('LAB_ORIGINAL_DENIED');},
    verifyTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(terminal)),evidence.publicKey,proof))throw Error('LAB_TERMINAL_DENIED');},
    confirmTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(['CONFIRM',terminal])),evidence.publicKey,proof))throw Error('LAB_CONFIRM_DENIED');}
  });
  await assert.rejects(primary(db=>provider.reserveReviewed(db,review,{...o,installationId:uid()},signal())),/PRIMARY_CORRESPONDENCE/);
  const backup=path.join(root,'transfer-before.dump'),pgArgs=['-h',path.join(root,'primary','sock'),'-p','55483','-U','nx_fixture_admin'];
  execFileSync('pg_dump',[...pgArgs,'-d','postgres','-Fc','-f',backup],{timeout:30000});
  const results=await Promise.allSettled([primary(db=>provider.reserveReviewed(db,review,o,signal())),primary(db=>provider.reserveReviewed(db,review,o,signal()))]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);ok('real locked primary grant/job/claim, installation and concurrent single winner');
  await assert.rejects(f.w.current());const t=f.authorize(transition(s,headT));await assert.rejects(f.w.preparePending(t));ok('transfer pending denies V3 over actual mTLS');
  await admin.query('CREATE DATABASE transfer_restored');
  execFileSync('pg_restore',[...pgArgs,'-d','transfer_restored','--exit-on-error',backup],{timeout:30000});
  const restored=new pg.Pool(cfg('primary','nx_fixture_admin','transfer_restored'));pools.push(restored);
  await assert.rejects(primary(db=>provider.reserveReviewed(db,review,o,signal()),restored),/TRANSFER_WITNESS_OCCUPIED/);
  assert.equal((await f.uses())[0].state,'PENDING');ok('primary PostgreSQL backup restore cannot erase external transfer reservation');
  const task={deviceId:s.deviceId,installationId:o.installationId,bootEpoch:uid(),sourceCommit:'f53fb66f9de2defaeca6a7f9e4df74b5fbaef4c0',taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:sha(uid()),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:sha(uid()),launcherSha256:sha(uid()),helperSha256:sha(uid()),launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:3:4:6'};
  const der=k=>k.publicKey.export({format:'der',type:'spki'}).toString('base64');
  const scheduled=f.backend.bindScheduledV6({...o.owner,task,pins:{forwardSpkiBase64:der(tk),forwardSpkiSha256:pin(tk.publicKey),releaseSpkiBase64:der(rk),releaseSpkiSha256:pin(rk.publicKey)}},{
    verifyForwardLocked:async()=>({reservationSha256:sha(uid()),nativeEvidenceSha256:sha(uid())}),
    verifyReleaseLocked:async()=>{throw Error('UNUSED');},verifyTerminalLocked:async()=>{throw Error('UNUSED');}
  });
  const observed={...task,attemptId:uid(),fenceGeneration:1,fenceSha256:sha(uid())},sn=Date.now(),forward={kind:'nexowire.scheduled-agent-v6.forward.v1',binding:observed,issuedAtMs:sn-5,expiresAtMs:sn+60000};
  const forwardInput={observed,forwardEnvelope:{payload:forward,signature:sign(null,scheduledAgentV6ForwardSigningBytes(forward),tk.privateKey).toString('base64url')}};
  await assert.rejects(scheduled.consumeForward(forwardInput,signal()),/RECOVERY_WITNESS_OCCUPIED/);
  ok('transfer pending denies valid signed NWJOB6 forward');

  const rec={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
  rec.proof=sign(null,finalTransferSigningBytes(b,rec),rk.privateKey).toString('base64url');
  const raw=Buffer.from(JSON.stringify(rec)),sv=[scope.authorityId,scope.storeId,scope.tenantId,scope.deviceId,scope.registrationSha256,scope.principalSha256,scope.nativeIdentitySha256,scope.participantSignerSpkiSha256,scope.head.sequence,scope.head.hash];
  const tf=[sv,pin(tk.publicKey),target.operationNonce,target.operationIntentSha256,b.id,p.requestId,c.claimId,c.intentSha256,l.epoch,sha(l.token),b.stagePath,b.targetPath,p.kind,p.offset,p.length,p.sha256,target.sourceEvidenceSha256,target.sourceVersionSha256,target.targetReceiptSignerSpkiSha256,target.namespaceIdentitySha256,target.receiptNamespaceIdentitySha256,target.stageIdentitySha256,target.targetReadbackSha256];
  const receiptSemanticSha256=sha(JSON.stringify(['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'].map(k=>rec[k])));
  const now=Date.now(),payload=Buffer.from(JSON.stringify(['nexowire.transfer.target-publication.v1','TRANSFER_TARGET',tf,target.stageIdentitySha256,'STAGE_ABSENT','TARGET_SAME_FILE','TARGET_FLUSHED','ORIGINAL_RECEIPT_FLUSHED',pin(rk.publicKey),receiptSemanticSha256,now,now+2000]));
  const pub={payload:payload.toString('base64url'),signature:sign(null,payload,tk.privateKey).toString('base64url')};
  const nativeReceiptIdentitySha256=sha(uid());
  const terminal={outcome:'APPLIED',reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,receiptBytesSha256:sha(raw),receiptSemanticSha256,publicationEvidenceSha256:sha(payload),nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256,nativeReceiptIdentitySha256,stageIdentitySha256:target.stageIdentitySha256};
  terminalProof=sign(null,Buffer.from(json(terminal)),evidence.privateKey);
  const archived={...terminal,signedTerminalSha256:sha(terminalProof)};
  confirmProof=sign(null,Buffer.from(json(['CONFIRM',archived])),evidence.privateKey);
  await assert.rejects(provider.prepareTerminal(o,pub,Buffer.from(JSON.stringify(rec,null,2)),nativeReceiptIdentitySha256,terminalProof,signal()),/RECEIPT_BYTES/);
  await assert.rejects(provider.prepareTerminal(o,pub,raw,nativeReceiptIdentitySha256,Buffer.alloc(64),signal()),/LAB_TERMINAL_DENIED/);ok('raw receipt bytes and native terminal signature denial');
  const result=await provider.prepareTerminal(o,pub,raw,nativeReceiptIdentitySha256,terminalProof,signal());assert.equal(result.status,'PENDING_TERMINAL');assert.equal(result.effectAuthorized,false);assert.equal((await f.uses())[0].state,'CONSUMED');
  // Simulate caller loss of prepared response by refusing any second prepare.
  await assert.rejects(provider.prepareTerminal(o,pub,raw,nativeReceiptIdentitySha256,terminalProof,signal()));
  await assert.rejects(f.w.current());await assert.rejects(provider.confirmTerminal(p.requestId,result.terminalSha256,Buffer.alloc(64),signal()),/LAB_CONFIRM_DENIED/);ok('terminal pending excludes other writer after discarded reply');
  await provider.confirmTerminal(p.requestId,result.terminalSha256,confirmProof,signal());
  await assert.rejects(provider.confirmTerminal(p.requestId,result.terminalSha256,confirmProof,signal()));assert.equal((await f.uses())[0].state,'TERMINAL');assert.equal((await f.w.current()).state,'COMMITTED');ok('explicit terminal settlement durable, replay denied');
  const nativeInput={requestId:p.requestId,nativeOperationSha256:o.nativeOperationSha256,signedTerminalSha256:sha(terminalProof),nativeOwnerSha256:o.nativeOwnerSha256,installationId:o.installationId,stageIdentitySha256:target.stageIdentitySha256,nativeReceiptIdentitySha256,receiptBytesSha256:sha(raw)};
  const nativeStatus=await provider.verifyTerminalForNativeOwner(nativeInput,confirmProof,signal());assert.equal(nativeStatus.releaseAuthorized,false);
  await assert.rejects(provider.verifyTerminalForNativeOwner({...nativeInput,nativeOperationSha256:o.operation.intentSha256},confirmProof,signal()));
  await assert.rejects(provider.verifyTerminalForNativeOwner({...nativeInput,signedTerminalSha256:receiptSemanticSha256},confirmProof,signal()));
  await assert.rejects(provider.verifyTerminalForNativeOwner({...nativeInput,receiptBytesSha256:receiptSemanticSha256},confirmProof,signal()));ok('native operation, raw terminal and receipt identity correspondence only');
  await scheduled.consumeForward(forwardInput,signal());
  await assert.rejects(primary(db=>provider.reserveReviewed(db,review,o,signal())),/TRANSFER_WITNESS_OCCUPIED/);
  ok('NWJOB6 pending denies transfer reservation on same witness');
  const a=await seed(true),at=a.authorize(transition(a.s));
  await stageConsume(consume,a.boundary(consume),a.s,at.leaseId);
  const signerConfig={primary:ackPool,signer:ack.privateKey,signerSpkiSha256:pin(ack.publicKey),witnessSpkiSha256:pin(wkey.publicKey),originalAuthorizationSpkiSha256:pin(evidence.publicKey),verifyNativeLocked:async(_db,expected)=>{assert.deepEqual(expected.scope,a.s);}};
  assert.throws(()=>a.backend.bindRecoveryAck({...signerConfig,signerSpkiSha256:pin(wkey.publicKey)}),/ENROLLMENT/);
  const issuer=a.backend.bindRecoveryAck(signerConfig),issuedMs=Date.now(),expected={domain:'nexowire.recovery.consume-ack.v1',scope:a.s,leaseId:at.leaseId,head:at.next,state:'CONSUMED',issuedMs,expiresMs:issuedMs+5000};
  const signed=await issuer.signCommitted(expected);await issuer.verifyForNativeEffect(signed,expected);
  const env=JSON.parse(Buffer.from(signed).toString());a.w.verifyAckSignature(Buffer.from(env.payload,'base64url'),Buffer.from(env.signature,'base64url'),ack.publicKey.export({type:'spki',format:'pem'}).toString(),expected);
  assert.equal((await a.uses())[0].ack_issuance_sha256,sha(json(expected)));ok('existing ACK codec and durable issuance with distinct LAB key');
  await assert.rejects(issuer.signCommitted(expected),/ALREADY_ISSUED/);await assert.rejects(issuer.verifyForNativeEffect(Buffer.from('{}'),expected));ok('discarded ACK cannot be reissued; altered envelope denied');
  await a.w.freezeUnknown(at,'ACK_UNKNOWN');await assert.rejects(issuer.verifyForNativeEffect(signed,expected),/WITNESS_DIVERGED/);ok('frozen witness invalidates native ACK verification');
  const rpc=async(f,transition,ackValue,wrong=false)=>{
   const q={domain:'nexowire.lifecycle.consume-ack-issuance.provider.v1',action:'ISSUE_COMMITTED_ACK',authorityId:f.s.authorityId,storeId:f.s.storeId,nonce:randomBytes(32).toString('hex'),payload:{transition,ack:ackValue}},bytes=Buffer.from(json(q));
   const url=new URL(f.c.endpoint);url.pathname='/v1/lifecycle/ack-issuance';
   return new Promise((resolve,reject)=>{
    const req=request(url,{method:'POST',agent:false,ca:f.c.caPem,cert:wrong?tls('wrong.pem'):f.c.clientCertificatePem,key:wrong?tls('wrong.key'):f.c.clientKeyPem,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',checkServerIdentity(host,cert){return checkServerIdentity(host,cert)||(pin(new X509Certificate(cert.raw).publicKey)!==f.c.serverSpkiSha256?Error('TLS_PIN'):undefined);},headers:{'content-type':'application/json','content-length':bytes.length,connection:'close'}},res=>{
     const parts=[];res.on('data',b=>parts.push(b));res.once('error',reject);res.once('aborted',()=>reject(Error('ABORTED')));res.once('end',()=>resolve({code:res.statusCode,body:Buffer.concat(parts),q,bytes}));
    });req.once('error',reject);req.setTimeout(4000,()=>req.destroy(Error('TIMEOUT')));req.end(bytes);
   });
  };
  const h1=await seed(true,true),ht=h1.authorize(transition(h1.s));await stageConsume(consume,h1.boundary(consume),h1.s,ht.leaseId);
  const hn=Date.now(),ha={domain:'nexowire.recovery.consume-ack.v1',scope:h1.s,leaseId:ht.leaseId,head:ht.next,state:'CONSUMED',issuedMs:hn,expiresMs:hn+5000};
  assert.equal((await rpc(h1,ht,ha,true)).code,403);
  assert.equal((await rpc(h1,ht,{...ha,leaseId:uid()})).code,403);
  assert.equal((await h1.uses())[0].ack_issuance_sha256,null);
  const reply=await rpc(h1,ht,ha);assert.equal(reply.code,200);
  const outer=JSON.parse(reply.body.toString()),outerBytes=Buffer.from(outer.payload,'base64url'),outerValue=JSON.parse(outerBytes.toString());
  assert.ok(verify(null,outerBytes,wkey.publicKey,Buffer.from(outer.signature,'base64url')));
  assert.equal(outerValue.requestSha256,sha(reply.bytes));assert.equal(outerValue.nonce,reply.q.nonce);assert.equal(outerValue.result.status,'ACK_ISSUED_ONCE');
  const inner=outerValue.result.ack;h1.w.verifyAckSignature(Buffer.from(inner.payload,'base64url'),Buffer.from(inner.signature,'base64url'),ack.publicKey.export({type:'spki',format:'pem'}).toString(),ha);
  assert.equal((await rpc(h1,ht,ha)).code,403);ok('actual existing mTLS ACK issuance route, nested signed reply and one-use');
  const h2=await seed(true,true),ht2=h2.authorize(transition(h2.s));await stageConsume(consume,h2.boundary(consume),h2.s,ht2.leaseId);
  const hn2=Date.now(),ha2={...ha,scope:h2.s,leaseId:ht2.leaseId,head:ht2.next,issuedMs:hn2,expiresMs:hn2+5000};
  h2.drop();await assert.rejects(rpc(h2,ht2,ha2));
  assert.equal((await h2.uses())[0].ack_issuance_sha256,sha(json(ha2)));assert.equal((await rpc(h2,ht2,ha2)).code,403);ok('actual network lost ACK after durable issuance never reissues');
  assert.equal(passed,14);console.log('NX03_TERMINAL_CASES 14 PASS; LAB_EVIDENCE_ONLY');
 }finally{for(const s of servers){s.closeAllConnections();await new Promise(r=>s.close(r));}for(const p of pools)await p.end();}
});
