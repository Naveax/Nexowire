// Disposable V11 fixture: exact AI03 c9b8e06 source-derived fixture
// setup and proof-bound actual provider; no production key enrollment.
// Only the fixture setup is adapted here, owner SQL/runtime unchanged.
import assert from 'node:assert/strict';
import {createHash,createHmac,randomUUID,randomBytes,generateKeyPairSync,sign,verify} from 'node:crypto';
import pg from 'pg';
import {finalTransferSigningBytes} from '../../src/agent/native-transfer-publisher.js';
import {reviewTransferOperationLocked} from '../../src/security/transfer-operation-intent.js';
import {transferNativeClaimDigest} from '../../src/security/protected-transfer-authority.js';
import {PostgresLifecycleWitness} from '../../src/security/postgres-lifecycle-witness.js';
import {witnessCanonicalJson as json} from '../../src/security/recovery-provider-readback.js';
const uid=randomUUID,sha=v=>createHash('sha256').update(v).digest('hex'),h=c=>c.repeat(64),pin=k=>sha(k.export({type:'spki',format:'der'}));
export async function createV11PgFixture(clock,cfg){
 const ext=new pg.Pool(cfg('external')),admin=new pg.Pool(cfg('primary')),settlementPool=new pg.Pool(cfg('primary','nx_fixture_transfer_settle'));
 const pools=[ext,admin,settlementPool],evidence=generateKeyPairSync('ed25519'),tk=generateKeyPairSync('ed25519'),rk=generateKeyPairSync('ed25519');
 const signal=()=>new AbortController().signal,signer=k=>({publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:pin(k.publicKey)});
 async function seed(){
  const authorityId=uid(),storeId=uid(),ownerAccountId=uid(),deviceId=uid(),deviceEpoch=uid(),sessionEpoch=uid(),directoryHead=h('a');
  const s={authorityId,storeId,ownerAccountId,deviceId,sessionEpoch,directoryHead,installationLineageId:uid()};
  await ext.query("INSERT INTO witness_devices(device_id,owner_id,epoch,generation,state) VALUES($1,$2,$3,1,'active')",[deviceId,ownerAccountId,deviceEpoch]);
  await ext.query("INSERT INTO witness_delegations(device_id,owner_id,epoch,session_epoch,generation,max_seen_ms) VALUES($1,$2,$3,$4,1,0)",[deviceId,ownerAccountId,deviceEpoch,sessionEpoch]);
  await ext.query("INSERT INTO witness_lifecycle(authority_id,store_id,owner_account_id,owner_epoch,directory_head,sequence,head,state,transition_sha256) VALUES($1,$2,$3,1,$4,0,$5,'COMMITTED',$6)",[authorityId,storeId,ownerAccountId,directoryHead,h('0'),h('1')]);
  const backend=new PostgresLifecycleWitness({pool:ext,authorityId,storeId,verifyProvenance:async()=>({verified:true,authorityId,validUntil:clock.now()+20000}),
    verifyFrozenHistoryLocked:async()=>{throw Error('LAB_HISTORY_NOT_ENROLLED');},verifyTransitionLocked:async()=>{throw Error('LAB_TRANSITION_NOT_ENROLLED');}});
  return {s,deviceEpoch,op:{ownerAccountId,ownerEpoch:'1',directoryHead},backend,
    uses:async()=>(await ext.query('SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1',[authorityId])).rows};
 }
 try{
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
  await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,$8,$9,1,1,$10,$11,$12,'ACTIVE',$13)",[s.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId,sourceReg.deviceEpoch,sourceReg.sessionEpoch,reg.deviceEpoch,reg.sessionEpoch,'C:\\source','C:\\ProgramData',signer(rk).publicKeyPem,clock.now()+120000]);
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
    confirmTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(['CONFIRM',terminal])),evidence.publicKey,proof))throw Error('LAB_CONFIRM_DENIED');}
  });

  const rec={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
  rec.proof=sign(null,finalTransferSigningBytes(b,rec),rk.privateKey).toString('base64url');
  const raw=Buffer.from(JSON.stringify(rec)),sv=[scope.authorityId,scope.storeId,scope.tenantId,scope.deviceId,scope.registrationSha256,scope.principalSha256,scope.nativeIdentitySha256,scope.participantSignerSpkiSha256,scope.head.sequence,scope.head.hash];
  const tf=[sv,pin(tk.publicKey),target.operationNonce,target.operationIntentSha256,b.id,p.requestId,c.claimId,c.intentSha256,l.epoch,sha(l.token),b.stagePath,b.targetPath,p.kind,p.offset,p.length,p.sha256,target.sourceEvidenceSha256,target.sourceVersionSha256,target.targetReceiptSignerSpkiSha256,target.namespaceIdentitySha256,target.receiptNamespaceIdentitySha256,target.stageIdentitySha256,target.targetReadbackSha256];
  const env=fields=>{const n=clock.now(),payload=Buffer.from(JSON.stringify([...fields,n,n+2000]));return {payload,pub:{payload:payload.toString('base64url'),signature:sign(null,payload,tk.privateKey).toString('base64url')}};};
  const receiptSemanticSha256=sha(JSON.stringify(['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'].map(k=>rec[k])));
  const terminalBase={reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256};
  function proofsFor(terminal){
   const terminalProof=sign(null,Buffer.from(json(terminal)),evidence.privateKey),archived={...terminal,signedTerminalSha256:sha(terminalProof)};
   return {terminalProof,confirmProof:sign(null,Buffer.from(json(['CONFIRM',archived])),evidence.privateKey),terminalSha256:sha(json(archived))};
  }
  function publicationMaterial(nativeReceiptIdentitySha256){
    const {payload,pub}=env(['nexowire.transfer.target-publication.v1','TRANSFER_TARGET',tf,target.stageIdentitySha256,'STAGE_ABSENT','TARGET_SAME_FILE','TARGET_FLUSHED','ORIGINAL_RECEIPT_FLUSHED',pin(rk.publicKey),receiptSemanticSha256]);
    const terminal={outcome:'APPLIED',...terminalBase,receiptBytesSha256:sha(raw),receiptSemanticSha256,publicationEvidenceSha256:sha(payload),nativeReceiptIdentitySha256,stageIdentitySha256:target.stageIdentitySha256};
    const proof=proofsFor(terminal);
    return {terminal:{...terminal,signedTerminalSha256:sha(proof.terminalProof)},publication:pub,terminalProof:proof.terminalProof,confirmationProof:proof.confirmProof,receiptBytes:Buffer.from(raw)};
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
  return {f,b,p,o,rec,raw,provider,review,primary,prepare,publicationMaterial,authorizeDiscovery,issuedPermits,channelKey,reserve:()=>primary(db=>provider.reserveReviewed(db,review,o,signal())),rows:async()=>({claim:(await admin.query('SELECT * FROM transfer_authority.claims WHERE request_id=$1',[p.requestId])).rows[0],job:(await admin.query('SELECT * FROM transfer_authority.jobs WHERE id=$1',[b.id])).rows[0]}),settle:q=>provider.settlePrimary(o,q.terminalSha256,q.bytes,q.confirmProof,signal()),confirm:q=>provider.confirmPrimary(o,q.terminalSha256,q.bytes,q.confirmProof,signal())};
  }
  const fixtureResult=await fixture();
  return {...fixtureResult,admin,ext,settlementPool,terminalSigner:signer(evidence),receiptSigner:signer(rk),
    close:async()=>{await Promise.all(pools.map(p=>p.end()));}};
 }catch(e){await Promise.all(pools.map(p=>p.end()));throw e;}
}
