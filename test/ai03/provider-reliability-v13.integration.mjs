// Real disposable PG + existing signed HTTPS protocol; all keys/evidence LAB only.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,createHmac,randomUUID,randomBytes,generateKeyPairSync,sign,verify,X509Certificate} from 'node:crypto';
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
test('real PG V13 provider reliability and historical authorization regressions',async()=>{
 const root=realpathSync(process.env.NX03_DISPOSABLE_ROOT??'/nonexistent');
 assert.equal(readFileSync(path.join(root,'fixture.marker'),'utf8'),'NX03_DISPOSABLE_ONLY\n');
 const cfg=(cluster,user='nx_fixture_admin',database='postgres')=>({host:path.join(root,cluster,'sock'),port:cluster==='external'?55484:55483,user,database,connectionTimeoutMillis:2000,max:8});
 const ext=new pg.Pool(cfg('external')),admin=new pg.Pool(cfg('primary')),consume=new pg.Pool(cfg('primary','nx_fixture_consume')),reconcile=new pg.Pool(cfg('primary','nx_fixture_reconcile'));
 const ackPool=new pg.Pool(cfg('primary','nx_fixture_ack'));
 const settlementPool=new pg.Pool(cfg('primary','nx_fixture_transfer_settle'));
 const pools=[ext,admin,consume,reconcile,ackPool,settlementPool],servers=[],tls=certificates(mkdtempSync(path.join(root,'tls-')));
 let beforeConfirmHook=null;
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
  async function fixture(kind='publish',historyCount=0){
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
  // Synthetic historical tombstones for scale; insert while primary is
  // unanchored, with all normal SQL history triggers still active.
  if(historyCount){
   const hist=Array.from({length:historyCount},()=>{const id=uid(),claim=uid(),intent={...p,requestId:id};return {id,claim,intent,hash:sha(uid()),original:{jobId:b.id,requestId:id,claimId:claim,intent},terminal:{outcome:'NO_EFFECT',signedTerminalSha256:sha(uid())}};});
   await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) SELECT id,$2,claim,1,$3,hash,intent,'NO_EFFECT' FROM jsonb_to_recordset($1::jsonb) AS h(id uuid,claim uuid,intent jsonb,hash text)",[JSON.stringify(hist),b.id,sha(l.token)]);
   await ext.query("INSERT INTO witness_lifecycle_uses(authority_id,lease_id,device_id,installation_lineage_id,resource_id,generation,transaction_sha256,authorization_id,request_id,attempt_id,original_transition,state,operation_kind,primary_settlement_required,primary_stage_started,terminal_transition) SELECT $2,id,$3,$4,$5,1,hash,claim,id,id,original,'TERMINAL','TRANSFER_WRITE',true,true,terminal FROM jsonb_to_recordset($1::jsonb) AS h(id uuid,claim uuid,hash text,original jsonb,terminal jsonb)",[JSON.stringify(hist),s.authorityId,s.deviceId,o.installationLineageId,b.id]);
  }
  await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
  try{await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$2,lifecycle_sequence=0,lifecycle_head=$3 WHERE authority_id=$1',[s.authorityId,s.storeId,headT.hash]);}finally{await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');}
  const review={authorityId:s.authorityId,storeId:s.storeId,tenantId:scope.tenantId,head:headT,binding:b,lease:l,source:se,target:te,actorDeviceId:b.targetDeviceId,actorPrincipalSha256:te.principalSha256,actorNativeIdentitySha256:te.nativeIdentitySha256,targetReceiptSignerSpkiSha256:pin(rk.publicKey),operation:{kind:kind==='write'?'TARGET_WRITE':'TARGET_PUBLISH',operationId:p.requestId,operationNonce:target.operationNonce,intent:p,claim:c,sourceEvidenceSha256:target.sourceEvidenceSha256,targetReadbackSha256:target.targetReadbackSha256}};
  async function primary(work,pool=admin){const db=await pool.connect();try{await db.query('BEGIN');await db.query('SELECT pg_current_xact_id()');return await work(db);}finally{await db.query('ROLLBACK');db.release();}}
  const original=await primary(db=>reviewTransferOperationLocked(db,review));
  o.operation=original.operationCandidate;target.operationIntentSha256=o.operation.intentSha256;
  const originalSig=sign(null,Buffer.from(json(o)),evidence.privateKey);
  let terminalProof,confirmProof;
  const channelKey=randomBytes(32),issuedPermits=[];
  await admin.query('INSERT INTO transfer_authority.primary_mutation_keys(authority_id,store_id,secret) VALUES($1,$2,$3)',[s.authorityId,s.storeId,channelKey]);
  const discoveryProofs=new Map();
  const authorizeDiscovery=(o,i)=>discoveryProofs.set(sha(json([o,i])),sign(null,Buffer.from(json([o,i])),evidence.privateKey));
  const provider=f.backend.bindTransferPublication({primarySettlement:settlementPool,authorizePrimaryMutation:async(db,q,signal)=>{
    signal.throwIfAborted();const x=JSON.parse(q.challenge);
    const mac=prefix=>createHmac('sha256',channelKey).update(prefix+q.challenge).digest('hex');
    assert.equal(q.challengeMac,mac('challenge:'));assert.equal(x.authorityId,s.authorityId);assert.equal(x.storeId,s.storeId);assert.equal(x.nativeOperationSha256,o.nativeOperationSha256);assert.equal(x.domain,'nexowire.transfer.primary-mutation.v2');assert.equal(x.confirmationProofSha256,sha(q.confirmationProof));assert.equal(x.terminalSha256,sha(json(q.terminal)));assert.equal(x.signedTerminalSha256,q.terminal.signedTerminalSha256);
    assert.ok(verify(null,Buffer.from(json(['CONFIRM',q.terminal])),evidence.publicKey,q.confirmationProof));
    const publish=p.kind==='publish'&&q.terminal.outcome==='APPLIED';
    const expected=[s.authorityId,b.id,p.requestId,b,p,c.claimId,sha(l.token),q.terminal.outcome,publish?rec:null,publish?{jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:p.requestId}:null];
    assert.equal(json(x.args),json(expected));assert.equal(json(q.args),json(expected));
    const row=(await db.query('SELECT state,primary_stage_started,primary_authorization_sha256,pending_terminal FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 FOR UPDATE',[s.authorityId,p.requestId])).rows[0];
    assert.equal(row.state,'CONSUMED');assert.equal(row.primary_stage_started,true);assert.equal(row.primary_authorization_sha256,null);assert.equal(json(row.pending_terminal),json(q.terminal));
    const permit=mac('permit:');issuedPermits.push({challenge:q.challenge,permit});return permit;
  },discovery:{sourceSigner:signer(evidence),verifyOriginalLocked:async(_db,o,i)=>{const proof=discoveryProofs.get(sha(json([o,i])));if(!proof||!verify(null,Buffer.from(json([o,i])),evidence.publicKey,proof))throw Error('LAB_DISCOVERY_ORIGINAL_DENIED');}},targetSigner:signer(tk),receiptSigner:signer(rk),
    verifyOriginalLocked:async(_db,original)=>{if(!verify(null,Buffer.from(json(original)),evidence.publicKey,originalSig))throw Error('LAB_ORIGINAL_DENIED');},
    verifyTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(terminal)),evidence.publicKey,proof))throw Error('LAB_TERMINAL_DENIED');},
    confirmTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(['CONFIRM',terminal])),evidence.publicKey,proof))throw Error('LAB_CONFIRM_DENIED');if(beforeConfirmHook)await beforeConfirmHook(_db);}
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
  return {f,b,p,o,provider,review,primary,prepare,authorizeDiscovery,issuedPermits,channelKey,reserve:()=>primary(db=>provider.reserveReviewed(db,review,o,signal())),rows:async()=>({claim:(await admin.query('SELECT * FROM transfer_authority.claims WHERE request_id=$1',[p.requestId])).rows[0],job:(await admin.query('SELECT * FROM transfer_authority.jobs WHERE id=$1',[b.id])).rows[0]}),settle:q=>provider.settlePrimary(o,q.terminalSha256,q.bytes,q.confirmProof,signal()),confirm:q=>provider.confirmPrimary(o,q.terminalSha256,q.bytes,q.confirmProof,signal())};
  }
  const a=await fixture();
  const argsOf=f=>[f.f.s.authorityId,f.b.id,f.p.requestId,f.b,f.p,f.o.target.claim.claimId,sha(f.o.target.lease.token),'NO_EFFECT',null,null];
  const oldArgs=argsOf(a),legacySql='SELECT transfer_authority.stage_v8_terminal($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9::jsonb,$10::jsonb)';
  const legacyParams=oldArgs.map((x,i)=>[3,4,8,9].includes(i)?JSON.stringify(x):x);
  await assert.rejects(settlementPool.query(legacySql,legacyParams),/permission denied/);
  await admin.query('GRANT EXECUTE ON FUNCTION transfer_authority.stage_v8_terminal(uuid,uuid,uuid,jsonb,jsonb,uuid,text,text,jsonb,jsonb) TO nx_transfer_settlement');
  try{await assert.rejects(settlementPool.query(legacySql,legacyParams),/INDEPENDENT_AUTHORIZATION_REQUIRED/);}
  finally{await admin.query('REVOKE EXECUTE ON FUNCTION transfer_authority.stage_v8_terminal(uuid,uuid,uuid,jsonb,jsonb,uuid,text,text,jsonb,jsonb) FROM nx_transfer_settlement');}
  assert.equal((await a.rows()).claim.state,'ACTIVE');assert.equal((await a.f.uses()).length,0);ok('former V9 trusted SQL principal bypass denied even after legacy EXECUTE ACL drift');
  await assert.rejects(settlementPool.query('SELECT secret FROM transfer_authority.primary_mutation_keys'),/permission denied/);
  await assert.rejects(settlementPool.query('SELECT * FROM transfer_authority.primary_mutation_challenges'),/permission denied/);
  await assert.rejects(settlementPool.query("UPDATE transfer_authority.claims SET state='APPLIED' WHERE request_id=$1",[a.p.requestId]),/permission denied/);
  await assert.rejects(settlementPool.query('SET ROLE nx_transfer_settlement_owner'),/permission denied/);ok('private key challenge direct DML and owner role remain inaccessible');
  const challengeSql='SELECT * FROM transfer_authority.challenge_v11_terminal($1::jsonb,$2,$3,$4,$5)',stageSql='SELECT transfer_authority.stage_v11_terminal($1,$2)';
  const challengeParams=[JSON.stringify(oldArgs),sha(uid()),sha(uid()),a.o.nativeOperationSha256,sha(uid())];
  const client=await settlementPool.connect();
  try{
   await client.query('BEGIN');
   const x=(await client.query(challengeSql,challengeParams)).rows[0];
   await assert.rejects(client.query(stageSql,[x.challenge,'0'.repeat(64)]),/AUTHORIZATION_DENIED/);
   await client.query('ROLLBACK');
   await client.query('BEGIN');await client.query(challengeSql,challengeParams);
   await assert.rejects(client.query('COMMIT'),/UNCONSUMED_CHALLENGE/);
   await client.query('ROLLBACK');
   const other=await settlementPool.connect();
   try{
    await client.query('BEGIN');
    const bound=(await client.query(challengeSql,challengeParams)).rows[0];
    const validPermit=createHmac('sha256',a.channelKey).update('permit:'+bound.challenge).digest('hex');
    await other.query('BEGIN');
    await assert.rejects(other.query(stageSql,[bound.challenge,validPermit]),/CHALLENGE_DENIED/);
    await other.query('ROLLBACK');
    await assert.rejects(client.query('COMMIT'),/UNCONSUMED_CHALLENGE/);
    await client.query('ROLLBACK');
   }finally{try{await other.query('ROLLBACK');}catch{}other.release();}
   ok('V11 valid permit cannot cross PostgreSQL backend or transaction');
   await client.query('BEGIN');
   await assert.rejects(client.query(challengeSql,[...challengeParams.slice(0,4),'bad-proof-digest']),/CHALLENGE_INPUT_DENIED/);
   await client.query('ROLLBACK');
   ok('V11 invalid confirmation proof digest denied before challenge issuance');
  }finally{client.release();}
  assert.equal((await admin.query('SELECT count(*)::int AS n FROM transfer_authority.primary_mutation_challenges')).rows[0].n,0);
  assert.equal((await a.rows()).claim.state,'ACTIVE');ok('unauthorized MAC and unconsumed challenge commit denied');
  await admin.query('GRANT EXECUTE ON FUNCTION transfer_authority.challenge_v10_terminal(jsonb,text,text,text),transfer_authority.stage_v10_terminal(text,text) TO nx_transfer_settlement');
  try{
   await assert.rejects(settlementPool.query('SELECT * FROM transfer_authority.challenge_v10_terminal($1::jsonb,$2,$3,$4)',challengeParams.slice(0,4)),/LEGACY_ENTRYPOINT_DENIED/);
   await assert.rejects(settlementPool.query('SELECT transfer_authority.stage_v10_terminal($1,$2)',[h('a'),h('b')]),/LEGACY_ENTRYPOINT_DENIED/);
  }finally{await admin.query('REVOKE EXECUTE ON FUNCTION transfer_authority.challenge_v10_terminal(jsonb,text,text,text),transfer_authority.stage_v10_terminal(text,text) FROM nx_transfer_settlement');}
  ok('V11 legacy V10 SQL entrypoints cannot reactivate under EXECUTE ACL drift');
  await admin.query('GRANT UPDATE ON transfer_authority.primary_mutation_challenges TO nx_transfer_settlement');
  try{await assert.rejects(settlementPool.query(challengeSql,challengeParams),/PRIVATE_ACL_DENIED/);}
  finally{await admin.query('REVOKE UPDATE ON transfer_authority.primary_mutation_challenges FROM nx_transfer_settlement');}
  ok('V11 private challenge table ACL drift denies authority');
  await admin.query('GRANT CREATE ON SCHEMA nx_transfer_crypto TO nx_transfer_settlement');
  try{await assert.rejects(settlementPool.query(challengeSql,challengeParams),/CRYPTO_ACL_DENIED/);}
  finally{await admin.query('REVOKE CREATE ON SCHEMA nx_transfer_crypto FROM nx_transfer_settlement');}
  ok('V11 crypto extension schema ACL drift denies authority');
  const pgArgs=['-h',path.join(root,'primary','sock'),'-p','55483','-U','nx_fixture_admin'],backup=path.join(root,'v11-before.dump');
  execFileSync('pg_dump',[...pgArgs,'-d','postgres','-Fc','-f',backup],{timeout:30000});
  await a.reserve();const ap=await a.prepare();const result=await a.settle(ap),ar=await a.rows();
  assert.equal(result.status,'PRIMARY_CONFIRMED');assert.equal(result.releaseAuthorized,false);assert.equal(ar.claim.state,'APPLIED');assert.equal(ar.job.state,'COMPLETE');
  const tomb=(await a.f.uses())[0];assert.equal(tomb.state,'TERMINAL');assert.equal(a.issuedPermits.length,1);assert.equal(tomb.primary_authorization_sha256,sha(a.issuedPermits[0].challenge));
  assert.equal((await admin.query('SELECT count(*)::int AS n FROM transfer_authority.primary_mutation_challenges')).rows[0].n,0);ok('actual independently authorized publication SQL mutation and durable one-use receipt');
  const material={original:a.o,input:{requestId:a.p.requestId,nativeOperationSha256:a.o.nativeOperationSha256,signedTerminalSha256:sha(ap.terminalProof),nativeOwnerSha256:a.o.nativeOwnerSha256,installationId:a.o.installationId,stageIdentitySha256:a.o.target.stageIdentitySha256,nativeReceiptIdentitySha256:tomb.terminal_transition.nativeReceiptIdentitySha256,receiptBytesSha256:sha(ap.bytes)},terminalSha256:ap.terminalSha256,receiptBytes:ap.bytes,terminalProof:ap.terminalProof,confirmationProof:ap.confirmProof};
  let callbacks=0;
  const observe=()=>a.provider.withFreshTerminalForNativeOwner(material,signal(),async()=>{callbacks++;return 'LAB_CALLBACK';});
  assert.equal(await observe(),'LAB_CALLBACK');assert.equal(await observe(),'LAB_CALLBACK');assert.equal(callbacks,2);assert.equal(a.issuedPermits.length,1);
  assert.deepEqual(await a.rows(),ar);assert.deepEqual((await a.f.uses())[0],tomb);
  ok('V12 repeated fresh terminal correspondence no second settlement');
  const wrong=sign(null,Buffer.from('different valid signed message'),evidence.privateKey);
  await assert.rejects(a.provider.withFreshTerminalForNativeOwner({...material,confirmationProof:wrong},signal(),async()=>{callbacks++;}),/LAB_CONFIRM_DENIED/);
  assert.equal(callbacks,2);ok('V12 valid-format wrong confirmation signature denies callback');
  await assert.rejects(a.provider.withFreshTerminalForNativeOwner({...material,terminalProof:wrong},signal(),async()=>{callbacks++;}),/TRANSFER_FRESH_INPUT_DENIED/);
  assert.equal(callbacks,2);ok('V12 original raw terminal proof substitution denies callback');
  await a.provider.withFreshTerminalForNativeOwner(material,signal(),async()=>{
   const primaryLock=await admin.connect(),externalLock=await ext.connect();
   try{
    await primaryLock.query('BEGIN');await externalLock.query('BEGIN');
    await assert.rejects(primaryLock.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE NOWAIT',[a.b.id]),{code:'55P03'});
    await assert.rejects(externalLock.query('SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 FOR UPDATE NOWAIT',[a.f.s.authorityId,a.p.requestId]),{code:'55P03'});
   }finally{await primaryLock.query('ROLLBACK');await externalLock.query('ROLLBACK');primaryLock.release();externalLock.release();}
  });
  ok('V12 primary and external row locks continuously held during callback');
  // Actual PostgreSQL failure/cleanup lane, not a native action fixture claim.
  const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  const fresh=(sig,fn)=>a.provider.withFreshTerminalForNativeOwner(material,sig,fn);
  const unlocked=async()=>{
   const q=await admin.connect(),z=await ext.connect();
   try{await q.query('BEGIN');await z.query('BEGIN');
    await q.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE NOWAIT',[a.b.id]);
    await z.query('SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 FOR UPDATE NOWAIT',[a.f.s.authorityId,a.p.requestId]);
   }finally{await q.query('ROLLBACK');await z.query('ROLLBACK');q.release();z.release();}
   assert.equal(settlementPool.waitingCount,0);assert.equal(ext.waitingCount,0);
   assert.equal(settlementPool.totalCount,settlementPool.idleCount);assert.equal(ext.totalCount,ext.idleCount);
   assert.equal(a.issuedPermits.length,1);assert.deepEqual(await a.rows(),ar);assert.deepEqual((await a.f.uses())[0],tomb);
  };
  let calls=0;
  const pre=new AbortController();pre.abort(Error('LAB_PRE_ABORT'));
  await assert.rejects(fresh(pre.signal,async()=>{calls++;}),/LAB_PRE_ABORT/);assert.equal(calls,0);await unlocked();ok('V13 pre-abort denies callback and releases resources');
  await assert.rejects(fresh(signal(),async()=>{calls++;throw Error('LAB_CALLBACK_REJECT');}),/LAB_CALLBACK_REJECT/);
  assert.equal(calls,1);await unlocked();ok('V13 callback rejection rolls back both transactions');
  const mid=new AbortController();
  await assert.rejects(fresh(mid.signal,async()=>{calls++;mid.abort(Error('LAB_MID_ABORT'));return 'must not escape';}),/LAB_MID_ABORT/);
  assert.equal(calls,2);await unlocked();ok('V13 mid-callback abort suppresses result and cleans up');
  let completed=false;
  await assert.rejects(fresh(signal(),async()=>{calls++;await delay(1300);completed=true;return 'late';}),/TRANSFER_FRESH_CALLBACK_TIMEOUT/);
  assert.equal(calls,3);assert.equal(completed,true);await unlocked();ok('V13 late callback completes before rejection without detached race');
  const held=await admin.connect();
  try{await held.query('BEGIN');await held.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE',[a.b.id]);
   await assert.rejects(fresh(signal(),async()=>{calls++;}),{code:'55P03'});assert.equal(calls,3);
  }finally{await held.query('ROLLBACK');held.release();}
  await unlocked();ok('V13 actual primary lock timeout denies callback and cleans up');
  const externalHeld=await ext.connect();
  try{await externalHeld.query('BEGIN');await externalHeld.query('SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 FOR UPDATE',[a.f.s.authorityId,a.p.requestId]);
   await assert.rejects(fresh(signal(),async()=>{calls++;}),{code:'55P03'});assert.equal(calls,3);
  }finally{await externalHeld.query('ROLLBACK');externalHeld.release();}
  await unlocked();ok('V13 actual external lock timeout releases primary locks');
  async function terminateDuring(pool,killer){
   const connect=pool.connect.bind(pool);let pid;
   pool.connect=async(...args)=>{const db=await connect(...args);pid=db.processID;return db;};
   const kill=await killer.connect();
   try{
    // Acquire killer first; only the provider checkout is intercepted.
    await assert.rejects(fresh(signal(),async()=>{calls++;assert.ok(Number.isInteger(pid));assert.equal((await kill.query('SELECT pg_terminate_backend($1) AS killed',[pid])).rows[0].killed,true);await delay(100);return 'lost';}),/TRANSFER_CONNECTION_LOST|terminat|Connection/i);
   }finally{pool.connect=connect;kill.release();}
   await unlocked();
  }
  await terminateDuring(settlementPool,admin);assert.equal(calls,4);ok('V13 actual primary backend termination during callback suppresses success');
  // Separate admin pool on the external disposable cluster, never intercept killer.
  const externalAdmin=new pg.Pool(cfg('external'));pools.push(externalAdmin);
  await terminateDuring(ext,externalAdmin);assert.equal(calls,5);ok('V13 actual external backend termination during callback suppresses success');
  const connectAck=settlementPool.connect.bind(settlementPool);let lostAck=false,destroyed=false;
  settlementPool.connect=async(...args)=>{const db=await connectAck(...args),q=db.query.bind(db),release=db.release.bind(db);return new Proxy(db,{get(target,key){if(key==='query')return async(...args)=>{const value=await q(...args);if(args[0]==='COMMIT'){lostAck=true;throw Error('LAB_FINISH_COMMIT_ACK_LOST');}return value;};if(key==='release')return destroy=>{destroyed=destroy;release(destroy);};const value=Reflect.get(target,key,target);return typeof value==='function'?value.bind(target):value;}});};
  try{await assert.rejects(fresh(signal(),async()=>{calls++;return 'committed unknown';}),/LAB_FINISH_COMMIT_ACK_LOST/);}
  finally{settlementPool.connect=connectAck;}
  assert.equal(calls,6);assert.equal(lostAck,true);assert.equal(destroyed,true);await unlocked();ok('V13 injected primary COMMIT response loss destroys connection and suppresses result');
  // Exercise the interval after external verification but before dispatch.
  beforeConfirmHook=async db=>{
   assert.equal((await externalAdmin.query('SELECT pg_terminate_backend($1) AS killed',[db.processID])).rows[0].killed,true);
   await delay(100);
  };
  try{await assert.rejects(fresh(signal(),async()=>{calls++;}),/TRANSFER_CONNECTION_LOST|terminat|Connection/i);}
  finally{beforeConfirmHook=null;}
  assert.equal(calls,6);await unlocked();ok('V13 external backend loss inside pre-dispatch verifier denies callback');
  const afterLockAbort=new AbortController();
  beforeConfirmHook=async()=>afterLockAbort.abort(Error('LAB_AFTER_LOCK_ABORT'));
  try{await assert.rejects(fresh(afterLockAbort.signal,async()=>{calls++;}),/LAB_AFTER_LOCK_ABORT/);}
  finally{beforeConfirmHook=null;}
  assert.equal(calls,6);await unlocked();ok('V13 abort after external lock before dispatch denies callback');
  const originalConnect=settlementPool.connect.bind(settlementPool);let idlePid;
  settlementPool.connect=async(...args)=>{const db=await originalConnect(...args);idlePid=db.processID;return db;};
  try{await assert.rejects(fresh(signal(),async()=>{calls++;await delay(2200);assert.equal((await admin.query('SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid=$1',[idlePid])).rows[0].n,0);return 'idle timeout';}),/TRANSFER_CONNECTION_LOST|terminat|Connection|TRANSFER_FRESH_CALLBACK_TIMEOUT/i);}
  finally{settlementPool.connect=originalConnect;}
  assert.equal(calls,7);await unlocked();ok('V13 actual idle transaction timeout kills primary backend and denies success');
  const originalExternalConnect=ext.connect.bind(ext);let externalAckLost=false,externalDestroyed=false;
  ext.connect=async(...args)=>{const db=await originalExternalConnect(...args),q=db.query.bind(db),release=db.release.bind(db);return new Proxy(db,{get(target,key){if(key==='query')return async(...args)=>{const value=await q(...args);if(args[0]==='COMMIT'){externalAckLost=true;throw Error('LAB_EXTERNAL_FINISH_COMMIT_ACK_LOST');}return value;};if(key==='release')return destroy=>{externalDestroyed=destroy;release(destroy);};const value=Reflect.get(target,key,target);return typeof value==='function'?value.bind(target):value;}});};
  try{await assert.rejects(fresh(signal(),async()=>{calls++;return 'external commit unknown';}),/LAB_EXTERNAL_FINISH_COMMIT_ACK_LOST/);}
  finally{ext.connect=originalExternalConnect;}
  assert.equal(calls,8);assert.equal(externalAckLost,true);assert.equal(externalDestroyed,true);await unlocked();ok('V13 injected external COMMIT response loss destroys connection and rolls back primary');
  const used=a.issuedPermits[0];
  assert.equal(JSON.parse(used.challenge).confirmationProofSha256,sha(ap.confirmProof));
  assert.equal(JSON.parse(used.challenge).domain,'nexowire.transfer.primary-mutation.v2');
  ok('V11 SQL challenge cryptographically binds exact confirmation proof bytes');
  await assert.rejects(settlementPool.query(stageSql,[used.challenge,used.permit]),/CHALLENGE_DENIED/);
  await assert.rejects(a.settle(ap));assert.equal(a.issuedPermits.length,1);ok('old authorized challenge cannot replay in new primary transaction or reissue');
  await admin.query('CREATE DATABASE v11_restored');execFileSync('pg_restore',[...pgArgs,'-d','v11_restored','--exit-on-error',backup],{timeout:30000});
  const restored=new pg.Pool(cfg('primary','nx_fixture_transfer_settle','v11_restored'));pools.push(restored);
  await assert.rejects(restored.query(stageSql,[used.challenge,used.permit]),/CHALLENGE_DENIED/);
  const saved=settlementPool.connect.bind(settlementPool);settlementPool.connect=restored.connect.bind(restored);
  try{await assert.rejects(a.provider.reconcilePrimaryHistory(signal()),/HISTORY_DIVERGED/);await assert.rejects(a.settle(ap));
   await assert.rejects(observe(),/TRANSFER_FRESH_PRIMARY_TERMINAL_DIVERGED/);assert.equal(callbacks,2);
   ok('V12 restore after confirmation before FINISH denies native callback');
  }
  finally{settlementPool.connect=saved;}
  assert.equal((await a.f.uses())[0].state,'TERMINAL');ok('actual pre-settlement pg_restore cannot replay spent primary challenge');
  const b=await fixture('write');await b.reserve();const bp=await b.prepare('NO_EFFECT');await b.settle(bp);
  const br=await b.rows();assert.equal(br.claim.state,'NO_EFFECT');assert.equal(Number(br.job.confirmed_offset),0);assert.equal((await b.f.uses())[0].state,'TERMINAL');ok('independently authorized NO_EFFECT retains exact offset');
  const c=await fixture('write');await c.reserve();const cp=await c.prepare();
  const connect=settlementPool.connect.bind(settlementPool);let injected=false;
  settlementPool.connect=async(...args)=>{const db=await connect(...args);const query=db.query.bind(db),release=db.release.bind(db);return new Proxy(db,{get(t,k){if(k==='query')return async(...q)=>{if(!injected&&String(q[0]).includes('stage_v11_terminal')){injected=true;throw Error('LAB_AUTHORIZED_STAGE_RESPONSE_LOST_BEFORE_SQL');}return query(...q);};if(k==='release')return release;return Reflect.get(t,k,t);}});};
  try{await assert.rejects(c.settle(cp),/LAB_AUTHORIZED_STAGE_RESPONSE_LOST/);}finally{settlementPool.connect=connect;}
  const ct=(await c.f.uses())[0];assert.equal(ct.state,'CONSUMED');assert.equal(ct.primary_stage_started,true);assert.equal(ct.primary_authorization_sha256,sha(c.issuedPermits[0].challenge));assert.equal((await c.rows()).claim.state,'ACTIVE');
  await assert.rejects(c.settle(cp),/RECONCILE_ONLY/);await assert.rejects(c.confirm(cp),/READBACK_DIVERGED/);await assert.rejects(settlementPool.query(stageSql,[c.issuedPermits[0].challenge,c.issuedPermits[0].permit]),/CHALLENGE_DENIED/);ok('lost authorization stage keeps external one-use burn and forbids mutation retry');
  const d=await fixture();await d.reserve();const dp=await d.prepare();
  const origConnect=settlementPool.connect.bind(settlementPool);let inject=true;
  settlementPool.connect=async(...args)=>{const db=await origConnect(...args);if(!inject)return db;const query=db.query.bind(db),release=db.release.bind(db);return new Proxy(db,{get(t,k){if(k==='query')return async(...q)=>{const value=await query(...q);if(inject&&q[0]==='COMMIT'){inject=false;throw Error('LAB_PRIMARY_COMMIT_ACK_LOST');}return value;};if(k==='release')return release;return Reflect.get(t,k,t);}});};
  try{await assert.rejects(d.settle(dp),/LAB_PRIMARY_COMMIT_ACK_LOST/);}finally{settlementPool.connect=origConnect;}
  assert.equal((await d.rows()).job.state,'COMPLETE');assert.equal((await d.f.uses())[0].state,'CONSUMED');
  await assert.rejects(d.settle(dp),/RECONCILE_ONLY/);await d.confirm(dp);assert.equal((await d.f.uses())[0].state,'TERMINAL');assert.equal(d.issuedPermits.length,1);ok('actual authorized COMMIT reply loss recovered only by exact readback');
  const e=await fixture();await e.reserve();const ep=await e.prepare();
  await assert.rejects(e.settle({...ep,confirmProof:wrong}),/LAB_CONFIRM_DENIED/);
  assert.equal(e.issuedPermits.length,0);assert.equal((await e.rows()).claim.state,'ACTIVE');assert.equal((await e.f.uses())[0].primary_stage_started,false);
  ok('V12 valid-format wrong confirmation denied before independent permit issuance');
  assert.equal(passed,34);console.log('NX03_V13_ADDITIONAL 13 PASS; V12_REGRESSION 21 PASS; LAB_CHANNEL_KEY; NO_PRODUCTION_ENROLLMENT');
 }finally{for(const s of servers){s.closeAllConnections();await new Promise(r=>s.close(r));}for(const p of pools)await p.end();}
});
