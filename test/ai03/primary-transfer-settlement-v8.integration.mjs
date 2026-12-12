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
import {reviewTransferOperationLocked,reviewTransferDiscoveryLocked} from '../../src/security/transfer-operation-intent.js';
import {transferNativeClaimDigest} from '../../src/security/protected-transfer-authority.js';
import {PostgresLifecycleWitness,createLifecycleWitnessServer,decodeTransferReceiptCompositionV1} from '../../src/security/postgres-lifecycle-witness.js';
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
 const settlementPool=new pg.Pool(cfg('primary','nx_fixture_transfer_settle'));
 const pools=[ext,admin,consume,reconcile,ackPool,settlementPool],servers=[],tls=certificates(mkdtempSync(path.join(root,'tls-')));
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
  async function fixture(kind='publish'){
  const f=await seed(),s=f.s,headT={sequence:'0',hash:sha(uid())};
  await ext.query('UPDATE witness_lifecycle SET head=$2 WHERE authority_id=$1',[s.authorityId,headT.hash]);
  const b={ownerId:s.ownerAccountId,projectId:'lab',sourceDeviceId:uid(),targetDeviceId:s.deviceId,id:uid(),sourcePath:'C:\\source\\file',targetPath:'C:\\ProgramData\\file',size:kind==='write'?4:0,sha256:kind==='write'?sha('test'):sha('')};
  b.stagePath=b.targetPath+'.nexowire-upload-'+b.id+'.part';
  const l={epoch:1,token:sha(uid())},p={kind,requestId:uid(),epoch:1,offset:0,length:kind==='write'?4:0,sha256:b.sha256,dispatched:true};
  const c={claimId:uid(),jobId:b.id,requestId:p.requestId,epoch:1,intentSha256:transferNativeClaimDigest(b,l,p)};
  const scope={authorityId:s.authorityId,storeId:s.storeId,tenantId:uid(),deviceId:s.deviceId,registrationSha256:sha(uid()),principalSha256:sha(uid()),nativeIdentitySha256:sha(uid()),participantSignerSpkiSha256:pin(tk.publicKey),head:headT};
  const target={scope,operationNonce:sha(uid()),operationIntentSha256:sha(uid()),binding:b,lease:l,intent:p,claim:c,sourceEvidenceSha256:sha(uid()),sourceVersionSha256:sha(uid()),targetReceiptSignerSpkiSha256:pin(rk.publicKey),namespaceIdentitySha256:sha(uid()),receiptNamespaceIdentitySha256:sha(uid()),stageIdentitySha256:kind==='write'?null:sha(uid()),targetReadbackSha256:kind==='write'?null:sha(uid())};
  const o={operation:{writer:'TRANSFER_TARGET',operationId:p.requestId,operationNonce:target.operationNonce,intentSha256:target.operationIntentSha256,head:headT},target,installationId:uid(),installationLineageId:s.installationLineageId,owner:{...f.op,deviceEpoch:f.deviceEpoch,sessionEpoch:s.sessionEpoch,delegationGeneration:'1'},reservationSha256:sha(uid()),nativeOwnerSha256:scope.nativeIdentitySha256,nativeOperationSha256:sha(uid())};
  const common={authorityId:s.authorityId,storeId:s.storeId,ownerAccountId:s.ownerAccountId,ownerEpoch:'1',directoryHead:s.directoryHead,directoryId:uid(),directoryGeneration:'1',restoreEpoch:uid(),grantOwnerId:b.ownerId,generation:'1'};
  const reg={...common,deviceId:s.deviceId,deviceEpoch:f.deviceEpoch,sessionEpoch:s.sessionEpoch,installationLineageId:o.installationLineageId,installationId:o.installationId,registrationSha256:scope.registrationSha256,resourceId:uid(),bootId:uid(),enrollmentId:uid()};
  const sourceReg={...common,deviceId:b.sourceDeviceId,deviceEpoch:uid(),sessionEpoch:uid(),installationLineageId:uid(),installationId:uid(),registrationSha256:sha(uid()),resourceId:uid(),bootId:uid(),enrollmentId:uid()};
  const te={registration:reg,tenantId:scope.tenantId,brokerId:uid(),principalSha256:scope.principalSha256,nativeIdentitySha256:scope.nativeIdentitySha256,participantSignerSpkiSha256:pin(tk.publicKey)};
  const se={registration:sourceReg,tenantId:scope.tenantId,brokerId:uid(),principalSha256:sha(uid()),nativeIdentitySha256:sha(uid()),participantSignerSpkiSha256:pin(evidence.publicKey)};
  await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,1)',[s.authorityId]);
  for(const e of [se,te])await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,1,1,$6,'ACTIVE')",[s.authorityId,e.registration.deviceId,b.ownerId,e.registration.deviceEpoch,e.registration.sessionEpoch,e.brokerId]);
  await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,$8,$9,1,1,$10,$11,$12,'ACTIVE',$13)",[s.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId,sourceReg.deviceEpoch,sourceReg.sessionEpoch,reg.deviceEpoch,reg.sessionEpoch,'C:\\source','C:\\ProgramData',signer(rk).publicKeyPem,Date.now()+120000]);
  await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,1,$9,0,$10,NULL,'ACTIVE')",[b.id,s.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId,b.targetPath.toLowerCase(),JSON.stringify(b),sha(l.token),kind==='publish']);
  await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,1,$4,$5,$6::jsonb,'ACTIVE')",[p.requestId,b.id,c.claimId,sha(l.token),c.intentSha256,JSON.stringify(p)]);
  await admin.query('UPDATE transfer_authority.jobs SET pending_id=$2 WHERE id=$1',[b.id,p.requestId]);
  await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
  try{await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$2,lifecycle_sequence=0,lifecycle_head=$3 WHERE authority_id=$1',[s.authorityId,s.storeId,headT.hash]);}finally{await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');}
  const review={authorityId:s.authorityId,storeId:s.storeId,tenantId:scope.tenantId,head:headT,binding:b,lease:l,source:se,target:te,actorDeviceId:b.targetDeviceId,actorPrincipalSha256:te.principalSha256,actorNativeIdentitySha256:te.nativeIdentitySha256,targetReceiptSignerSpkiSha256:pin(rk.publicKey),operation:{kind:kind==='write'?'TARGET_WRITE':'TARGET_PUBLISH',operationId:p.requestId,operationNonce:target.operationNonce,intent:p,claim:c,sourceEvidenceSha256:target.sourceEvidenceSha256,targetReadbackSha256:target.targetReadbackSha256}};
  async function primary(work,pool=admin){const db=await pool.connect();try{await db.query('BEGIN');await db.query('SELECT pg_current_xact_id()');return await work(db);}finally{await db.query('ROLLBACK');db.release();}}
  const original=await primary(db=>reviewTransferOperationLocked(db,review));
  o.operation=original.operationCandidate;target.operationIntentSha256=o.operation.intentSha256;
  const originalSig=sign(null,Buffer.from(json(o)),evidence.privateKey);
  let terminalProof,confirmProof;
  const discoveryProofs=new Map();
  const authorizeDiscovery=(o,i)=>discoveryProofs.set(sha(json([o,i])),sign(null,Buffer.from(json([o,i])),evidence.privateKey));
  const provider=f.backend.bindTransferPublication({primarySettlement:settlementPool,discovery:{sourceSigner:signer(evidence),verifyOriginalLocked:async(_db,o,i)=>{const proof=discoveryProofs.get(sha(json([o,i])));if(!proof||!verify(null,Buffer.from(json([o,i])),evidence.publicKey,proof))throw Error('LAB_DISCOVERY_ORIGINAL_DENIED');}},targetSigner:signer(tk),receiptSigner:signer(rk),
    verifyOriginalLocked:async(_db,original)=>{if(!verify(null,Buffer.from(json(original)),evidence.publicKey,originalSig))throw Error('LAB_ORIGINAL_DENIED');},
    verifyTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(terminal)),evidence.publicKey,proof))throw Error('LAB_TERMINAL_DENIED');},
    confirmTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(['CONFIRM',terminal])),evidence.publicKey,proof))throw Error('LAB_CONFIRM_DENIED');}
  });

  const rec={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
  rec.proof=sign(null,finalTransferSigningBytes(b,rec),rk.privateKey).toString('base64url');
  const raw=Buffer.from(JSON.stringify(rec)),sv=[scope.authorityId,scope.storeId,scope.tenantId,scope.deviceId,scope.registrationSha256,scope.principalSha256,scope.nativeIdentitySha256,scope.participantSignerSpkiSha256,scope.head.sequence,scope.head.hash];
  const tf=[sv,pin(tk.publicKey),target.operationNonce,target.operationIntentSha256,b.id,p.requestId,c.claimId,c.intentSha256,l.epoch,sha(l.token),b.stagePath,b.targetPath,p.kind,p.offset,p.length,p.sha256,target.sourceEvidenceSha256,target.sourceVersionSha256,target.targetReceiptSignerSpkiSha256,target.namespaceIdentitySha256,target.receiptNamespaceIdentitySha256,target.stageIdentitySha256,target.targetReadbackSha256];
  const env=fields=>{const n=Date.now(),payload=Buffer.from(JSON.stringify([...fields,n,n+2000]));return {payload,pub:{payload:payload.toString('base64url'),signature:sign(null,payload,tk.privateKey).toString('base64url')}};};
  const receiptSemanticSha256=sha(JSON.stringify(['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'].map(k=>rec[k])));
  const terminalBase={reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256};
  function proofsFor(terminal){
   const terminalProof=sign(null,Buffer.from(json(terminal)),evidence.privateKey),archived={...terminal,signedTerminalSha256:sha(terminalProof)};
   return {terminalProof,confirmProof:sign(null,Buffer.from(json(['CONFIRM',archived])),evidence.privateKey),terminalSha256:sha(json(archived))};
  }
  async function prepare(outcome='APPLIED'){
   if(kind==='publish'&&outcome==='APPLIED'){
    const {payload,pub}=env(['nexowire.transfer.target-publication.v1','TRANSFER_TARGET',tf,target.stageIdentitySha256,'STAGE_ABSENT','TARGET_SAME_FILE','TARGET_FLUSHED','ORIGINAL_RECEIPT_FLUSHED',pin(rk.publicKey),receiptSemanticSha256]),nativeReceiptIdentitySha256=sha(uid());
    const proof=proofsFor({outcome,...terminalBase,receiptBytesSha256:sha(raw),receiptSemanticSha256,publicationEvidenceSha256:sha(payload),nativeReceiptIdentitySha256,stageIdentitySha256:target.stageIdentitySha256});
    const result=await provider.prepareTerminal(o,pub,raw,nativeReceiptIdentitySha256,proof.terminalProof,signal());assert.equal(result.terminalSha256,proof.terminalSha256);return {...proof,bytes:raw};
   }
   const stageAfterSha256=outcome==='APPLIED'?sha(uid()):null;
   const e=outcome==='APPLIED'?env(['nexowire.transfer.target-write.v1','TRANSFER_TARGET',tf,stageAfterSha256,p.offset+p.length,'TARGET_ABSENT','RECEIPT_ABSENT','FILE_FLUSHED','STAGE_NAMESPACE_FLUSHED']):null;
   const proof=proofsFor({outcome,...terminalBase,stageIdentitySha256:stageAfterSha256,writeEvidenceSha256:e?sha(e.payload):null});
   const result=await provider.prepareWriteOrNoEffect(o,outcome,e?.pub??null,stageAfterSha256,proof.terminalProof,signal());assert.equal(result.terminalSha256,proof.terminalSha256);return {...proof,bytes:null};
  }
  return {f,b,p,o,provider,review,primary,prepare,authorizeDiscovery,reserve:()=>primary(db=>provider.reserveReviewed(db,review,o,signal())),rows:async()=>({claim:(await admin.query('SELECT * FROM transfer_authority.claims WHERE request_id=$1',[p.requestId])).rows[0],job:(await admin.query('SELECT * FROM transfer_authority.jobs WHERE id=$1',[b.id])).rows[0]}),settle:q=>provider.settlePrimary(o,q.terminalSha256,q.bytes,q.confirmProof,signal()),confirm:q=>provider.confirmPrimary(o,q.terminalSha256,q.bytes,q.confirmProof,signal())};
  }
  const a=await fixture();
  await a.reserve();const ap=await a.prepare();
  await assert.rejects(a.provider.confirmTerminal(a.p.requestId,ap.terminalSha256,ap.confirmProof,signal()),/CONFIRM_MISMATCH/);
  await assert.rejects(a.confirm(ap),/NOT_STARTED/);
  await assert.rejects(admin.query("UPDATE transfer_authority.claims SET state='APPLIED' WHERE request_id=$1",[a.p.requestId]),/LEGACY_WRITER_NOT_ENROLLED/);
  await assert.rejects(settlementPool.query("UPDATE transfer_authority.claims SET state='APPLIED' WHERE request_id=$1",[a.p.requestId]),/permission denied/);
  assert.equal((await a.rows()).claim.state,'ACTIVE');ok('V7 confirmation cannot bypass primary commit');
  const r=await a.settle(ap),ar=await a.rows();assert.equal(r.status,'PRIMARY_CONFIRMED');assert.equal(r.releaseAuthorized,false);
  assert.equal(ar.claim.state,'APPLIED');assert.equal(ar.job.state,'COMPLETE');assert.equal(ar.job.pending_id,null);assert.equal(ar.job.final_commit.commitId,a.p.requestId);assert.equal((await a.f.uses())[0].state,'TERMINAL');
  await assert.rejects(a.settle(ap));await assert.rejects(a.f.w.current());ok('publication primary APPLIED COMPLETE, durable confirmation and conservative writer barrier');
  const b=await fixture('write');await b.reserve();const bp=await b.prepare();
  await b.settle(bp);const br=await b.rows();assert.equal(br.claim.state,'APPLIED');assert.equal(br.job.state,'ACTIVE');assert.equal(Number(br.job.confirmed_offset),4);assert.equal(br.job.stage_created,true);assert.equal(br.job.pending_id,null);ok('write APPLIED advances exact offset without publication');
  const c=await fixture('write');await c.reserve();const cp=await c.prepare('NO_EFFECT');await c.settle(cp);const cr=await c.rows();
  assert.equal(cr.claim.state,'NO_EFFECT');assert.equal(Number(cr.job.confirmed_offset),0);assert.equal(cr.job.stage_created,false);assert.equal(cr.job.pending_id,null);ok('independent NO_EFFECT burns original claim without offset advance');
  const d=await fixture();await d.reserve();const dp=await d.prepare();
  await assert.rejects(d.settle({...dp,bytes:Buffer.from('{}')}),/RECEIPT_DIVERGED/);assert.equal((await d.f.uses())[0].state,'CONSUMED');assert.equal((await d.rows()).claim.state,'ACTIVE');ok('receipt mismatch leaves primary and external pending unchanged');
  // Genuine commit-then-client-error: a disposable pool wrapper throws
  // only after the actual primary PostgreSQL COMMIT has succeeded.
  const e=await fixture();
  const ep=await (async()=>{await e.reserve();return e.prepare();})();
  // Mark the exact row as started via the genuine settlement call, but
  // interrupt its independent confirmation using a pool fault after commit.
  // Fault injection lives only in the disposable primary pool wrapper.
  const origConnect=settlementPool.connect.bind(settlementPool);let inject=true;
  settlementPool.connect=async(...args)=>{const db=await origConnect(...args);if(!inject)return db;const query=db.query.bind(db),release=db.release.bind(db);
    return new Proxy(db,{get(t,k){if(k==='query')return async(...q)=>{const result=await query(...q);if(inject&&q[0]==='COMMIT'){inject=false;throw Error('LAB_PRIMARY_COMMIT_ACK_LOST');}return result;};if(k==='release')return release;return Reflect.get(t,k,t);}});};
  try{await assert.rejects(e.settle(ep),/LAB_PRIMARY_COMMIT_ACK_LOST/);}finally{settlementPool.connect=origConnect;}
  assert.equal((await e.rows()).job.state,'COMPLETE');assert.equal((await e.f.uses())[0].state,'CONSUMED');assert.equal((await e.f.uses())[0].primary_stage_started,true);
  await assert.rejects(e.settle(ep),/RECONCILE_ONLY/);await e.confirm(ep);assert.equal((await e.f.uses())[0].state,'TERMINAL');ok('real primary COMMIT reply loss retains pending; readback-only confirms');
  const sample={jobId:uid(),requestId:uid(),epoch:1,targetDeviceId:uid(),targetPath:'',size:0,sha256:sha(''),proof:'a'.repeat(86)};
  const overhead=Buffer.byteLength(JSON.stringify(sample));
  for(const n of [8191,8192,8193,16384,16385]){
   const path='界'.repeat(Math.floor((n-overhead)/3))+'x'.repeat((n-overhead)%3),raw=Buffer.from(JSON.stringify({...sample,targetPath:path}));
   assert.equal(raw.length,n);
   if(n<=8192)assert.equal(decodeTransferReceiptCompositionV1(raw).targetPath,path);
   else assert.throws(()=>decodeTransferReceiptCompositionV1(raw),/EVIDENCE_SIZE/);
   ok('composition v1 exact UTF8 byte boundary '+n);
  }
  const malformed=Buffer.from(JSON.stringify({...sample,targetPath:'x'}));malformed[malformed.indexOf(Buffer.from('"x"'))+1]=255;
  assert.throws(()=>decodeTransferReceiptCompositionV1(malformed));
  assert.throws(()=>decodeTransferReceiptCompositionV1(Buffer.from(JSON.stringify(sample,null,2))));
  assert.throws(()=>decodeTransferReceiptCompositionV1(Buffer.from(JSON.stringify(sample).replace('"epoch":1','"epoch":1,"epoch":1'))));ok('noncanonical and lossy UTF8 receipts denied');
  const z=await fixture(),zr=z.review.source.registration;
  await ext.query("INSERT INTO witness_devices(device_id,owner_id,epoch,generation,state) VALUES($1,$2,$3,1,'active')",[zr.deviceId,zr.ownerAccountId,zr.deviceEpoch]);
  await ext.query("INSERT INTO witness_delegations(device_id,owner_id,epoch,session_epoch,generation,max_seen_ms) VALUES($1,$2,$3,$4,1,0)",[zr.deviceId,zr.ownerAccountId,zr.deviceEpoch,zr.sessionEpoch]);
  const i={authorityId:z.review.authorityId,storeId:z.review.storeId,tenantId:z.review.tenantId,head:z.review.head,source:z.review.source,target:z.review.target,actorDeviceId:zr.deviceId,actorPrincipalSha256:z.review.source.principalSha256,actorNativeIdentitySha256:z.review.source.nativeIdentitySha256,targetReceiptSignerSpkiSha256:z.review.targetReceiptSignerSpkiSha256,scope:{ownerId:z.b.ownerId,projectId:z.b.projectId,sourceDeviceId:z.b.sourceDeviceId,targetDeviceId:z.b.targetDeviceId},sourcePath:z.b.sourcePath,targetPath:z.b.targetPath,operationId:uid(),operationNonce:sha(uid()),maxHashBytes:4096};
  const op=await z.primary(db=>reviewTransferDiscoveryLocked(db,i));
  const original={operation:op.operationCandidate,installationId:zr.installationId,installationLineageId:zr.installationLineageId,nativeOwnerSha256:i.actorNativeIdentitySha256,nativeOperationSha256:sha(uid()),reservationSha256:sha(uid())};
  z.authorizeDiscovery(original,i);
  const counts=async()=> (await admin.query('SELECT (SELECT count(*) FROM transfer_authority.jobs) AS jobs,(SELECT count(*) FROM transfer_authority.claims) AS claims')).rows[0];
  const before=await counts();
  await assert.rejects(z.primary(db=>z.provider.reserveDiscoveryReviewed(db,i,{...original,nativeOperationSha256:sha(uid())},signal())),/LAB_DISCOVERY_ORIGINAL_DENIED/);
  await z.primary(db=>z.provider.reserveDiscoveryReviewed(db,i,original,signal()));
  await assert.rejects(z.reserve(),/OCCUPIED/);await assert.rejects(z.f.w.current());
  assert.deepEqual(await counts(),before);ok('pre-job discovery reserves original source scope and excludes other writers without new job');
  const x={scope:{authorityId:i.authorityId,storeId:i.storeId,tenantId:i.tenantId,deviceId:zr.deviceId,registrationSha256:zr.registrationSha256,principalSha256:i.actorPrincipalSha256,nativeIdentitySha256:i.actorNativeIdentitySha256,participantSignerSpkiSha256:pin(evidence.publicKey),head:i.head},operationId:i.operationId,operationNonce:i.operationNonce,operationIntentSha256:original.operation.intentSha256,kind:'DISCOVERY',sourcePath:i.sourcePath,jobId:null,epoch:null,leaseSha256:null,versionSha256:sha(uid()),size:0,offset:0,length:0,sha256:sha(''),prefixSha256:null,pendingSha256:null,extent:null,maxHashBytes:i.maxHashBytes};
  const sv=[x.scope.authorityId,x.scope.storeId,x.scope.tenantId,x.scope.deviceId,x.scope.registrationSha256,x.scope.principalSha256,x.scope.nativeIdentitySha256,x.scope.participantSignerSpkiSha256,x.scope.head.sequence,x.scope.head.hash];
  const nowD=Date.now(),payload=Buffer.from(JSON.stringify(['nexowire.transfer.source-evidence.v1','TRANSFER_SOURCE',sv,pin(evidence.publicKey),x.kind,x.operationId,x.operationNonce,x.operationIntentSha256,x.sourcePath,x.jobId,x.epoch,x.leaseSha256,x.versionSha256,x.size,x.offset,x.length,x.sha256,x.prefixSha256,x.pendingSha256,x.extent,x.maxHashBytes,nowD,nowD+2000]));
  const env={payload:payload.toString('base64url'),signature:sign(null,payload,evidence.privateKey).toString('base64url')};
  const terminal={outcome:'NO_EFFECT',reservationSha256:original.reservationSha256,operationSha256:original.operation.intentSha256,nativeOwnerSha256:original.nativeOwnerSha256,nativeOperationSha256:original.nativeOperationSha256,discoveryEvidenceSha256:sha(payload),sourceVersionSha256:x.versionSha256,size:x.size,sha256:x.sha256};
  const proof=sign(null,Buffer.from(json(terminal)),evidence.privateKey);
  const settle=(expected,pr)=>z.primary(db=>z.provider.settleDiscoveryReviewed(db,i,original,expected,env,pr,signal()));
  await assert.rejects(settle({...x,operationNonce:sha(uid())},proof));
  await assert.rejects(settle(x,Buffer.alloc(64)),/LAB_TERMINAL_DENIED/);
  assert.equal((await z.f.uses())[0].state,'PENDING');ok('discovery wrong original and terminal proof retain pending');
  const result=await settle(x,proof);
  assert.equal(result.jobAuthorized,false);assert.equal(result.releaseAuthorized,false);assert.equal(result.effectAuthorized,false);
  assert.equal((await z.f.uses())[0].state,'TERMINAL');assert.deepEqual(await counts(),before);
  await assert.rejects(settle(x,proof));ok('authenticated discovery terminal is status only; no job or claim fabricated');
  assert.equal(passed,15);console.log('NX03_V8_NEW 15 PASS; LAB_EVIDENCE_ONLY');
 }finally{for(const s of servers){s.closeAllConnections();await new Promise(r=>s.close(r));}for(const p of pools)await p.end();}
});
