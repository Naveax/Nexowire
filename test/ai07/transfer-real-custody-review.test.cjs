'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomUUID,randomBytes,createHash,generateKeyPairSync}=require('node:crypto');
const sha=x=>createHash('sha256').update(x).digest('hex'),uid=()=>randomUUID(),h=x=>sha(x);
let codec,authority,io,evidence,publisher,receiptStore;
test.before(async()=>{codec=await import('../../src/security/transfer-operation-intent.ts');authority=await import('../../src/security/protected-transfer-authority.ts');io=await import('../../src/agent/native-transfer-io.ts');evidence=await import('../../src/security/transfer-custody-evidence.ts');publisher=await import('../../src/agent/native-transfer-publisher.ts');receiptStore=await import('../../src/agent/protected-transfer-receipt-store.ts');});
function fixture(kind='TARGET_WRITE'){
 const authorityId=uid(),storeId=uid(),tenantId=uid(),ownerId=uid(),ownerAccountId=uid(),sourceDeviceId=uid(),targetDeviceId=uid(),id=uid(),directoryId=uid(),restoreEpoch=uid();
 const head={sequence:'12',hash:h('head')},checkedAtMs=Date.now(),directoryHead=h('directory');
 const binding={ownerId,projectId:'transfer-review',sourceDeviceId,targetDeviceId,id,sourcePath:'C:\\ProgramData\\Nexowire\\source\\file.bin',targetPath:'C:\\ProgramData\\Nexowire\\target\\file.bin',stagePath:'C:\\ProgramData\\Nexowire\\target\\file.bin.nexowire-upload-'+id+'.part',size:3,sha256:h('abc')};
 const lease={epoch:2,token:randomBytes(32).toString('hex')};
 function endpoint(deviceId,side){
  const registration={authorityId,storeId,ownerAccountId,ownerEpoch:'4',directoryHead,deviceId,installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',directoryId,directoryGeneration:'3',restoreEpoch,registrationSha256:h(side+' registration'),installationId:uid(),enrollmentId:uid(),grantOwnerId:ownerId,deviceEpoch:uid()};
  return {registration,brokerId:uid(),tenantId,principalSha256:h(side+' certificate'),participantSignerSpkiSha256:h(side+' participant'),nativeIdentitySha256:h(side+' actual enrolled identity')};
 }
 const source=endpoint(sourceDeviceId,'source'),target=endpoint(targetDeviceId,'target');
 const grant=e=>({authority_id:authorityId,device_id:e.registration.deviceId,owner_id:ownerId,device_epoch:e.registration.deviceEpoch,session_epoch:e.registration.sessionEpoch,owner_epoch:4,generation:7,broker_id:e.brokerId,state:'ACTIVE'});
 const transferGrant={authority_id:authorityId,owner_id:ownerId,project_id:binding.projectId,source_device_id:sourceDeviceId,target_device_id:targetDeviceId,source_root:'C:\\ProgramData\\Nexowire\\source',target_root:'C:\\ProgramData\\Nexowire\\target',state:'ACTIVE',expires_ms:checkedAtMs+120000,target_public_key_pem:generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'})};
 for(const [side,e] of [['source',source],['target',target]])Object.assign(transferGrant,{[side+'_device_epoch']:e.registration.deviceEpoch,[side+'_session_epoch']:e.registration.sessionEpoch,[side+'_owner_epoch']:4,[side+'_generation']:7});
 const publishing=kind==='TARGET_PUBLISH'||kind==='SOURCE_VERIFY',sourceOnly=kind.startsWith('SOURCE_'),offset=publishing?binding.size:0,requestId=uid(),operationNonce=h(uid());
 const intent={kind:publishing?'publish':'write',requestId,epoch:lease.epoch,offset,length:publishing?0:binding.size,sha256:binding.sha256,dispatched:true};
 const claim={claimId:uid(),jobId:id,requestId,epoch:lease.epoch,intentSha256:authority.transferNativeClaimDigest(binding,lease,intent)};
 const originalClaim=JSON.stringify({request_id:requestId,job_id:id,claim_id:claim.claimId,epoch:lease.epoch,lease_hash:sha(lease.token),intent_hash:claim.intentSha256,intent,state:'ACTIVE'});
 const originalJob=JSON.stringify({id,authority_id:authorityId,owner_id:ownerId,project_id:binding.projectId,source_device_id:sourceDeviceId,target_device_id:targetDeviceId,target_path_key:binding.targetPath.toLowerCase(),binding,epoch:lease.epoch,lease_hash:sha(lease.token),confirmed_offset:offset,stage_created:publishing,pending_id:sourceOnly?null:requestId,state:'ACTIVE',final_receipt:null,final_commit:null});
 const operation=sourceOnly?{kind,operationId:uid(),operationNonce,...(kind==='SOURCE_RANGE'?{offset:0,length:3}:{})}:{kind,operationId:requestId,operationNonce,intent,claim,originalClaim,sourceEvidenceSha256:h('source evidence'),targetReadbackSha256:publishing?h('stage evidence'):null};
 const actor=sourceOnly?source:target;
 return {authorityId,storeId,tenantId,head,checkedAtMs,targetReceiptSignerSpkiSha256:sha(require('node:crypto').createPublicKey(transferGrant.target_public_key_pem).export({type:'spki',format:'der'})),authority:{authority_id:authorityId,lifecycle_store_id:storeId,lifecycle_sequence:head.sequence,lifecycle_head:head.hash,max_seen_ms:checkedAtMs-100},transferGrant,sourceGrant:grant(source),targetGrant:grant(target),originalJob,binding,lease,source,target,actorDeviceId:actor.registration.deviceId,actorPrincipalSha256:actor.principalSha256,actorNativeIdentitySha256:actor.nativeIdentitySha256,operation};
}

const fs=require('node:fs/promises'),os=require('node:os'),path=require('node:path'),{sign}=require('node:crypto');
const deny=f=>assert.throws(f);
function nonauthorizing(v){assert.equal(v.effectAuthorized,false);assert.equal(v.settlementAuthorized,false);}
function discover(x){
 const {binding,lease,originalJob,operation,...i}=x;
 return {...i,scope:{ownerId:binding.ownerId,projectId:binding.projectId,sourceDeviceId:binding.sourceDeviceId,targetDeviceId:binding.targetDeviceId},sourcePath:binding.sourcePath,targetPath:binding.targetPath,maxHashBytes:1024,operationId:uid(),operationNonce:h(uid())};
}
function readback(x,kind,pending=null){
 const {operation,...i}=x;return {...i,kind,pending,operationId:uid(),operationNonce:h(uid())};
}
function empty(){
 const x=fixture('SOURCE_RANGE');x.binding.size=0;x.binding.sha256=h('');
 x.originalJob=JSON.stringify({...JSON.parse(x.originalJob),binding:x.binding,confirmed_offset:0,stage_created:false,pending_id:null});return x;
}
function sealed(){
 const x=fixture('SOURCE_RANGE'),p={kind:'write',requestId:uid(),epoch:1,offset:1,length:2,sha256:h('bc'),dispatched:true},ol={epoch:1,token:h('previous lease')};
 const claim={claimId:uid(),jobId:x.binding.id,requestId:p.requestId,epoch:1,intentSha256:authority.transferNativeClaimDigest(x.binding,ol,p)};
 const originalClaim=JSON.stringify({request_id:p.requestId,job_id:x.binding.id,claim_id:claim.claimId,epoch:1,lease_hash:h(ol.token),intent_hash:claim.intentSha256,intent:p,state:'SEALED'});
 x.originalJob=JSON.stringify({...JSON.parse(x.originalJob),confirmed_offset:1,stage_created:true,pending_id:p.requestId});
 return {x,pending:{originalClaim,originalLease:ol,intent:p,claim}};
}
test('pre-job discovery only original anchored grant, independent operation identity',()=>{
 const x=discover(fixture('SOURCE_RANGE')),v=codec.reviewTransferDiscovery(x);nonauthorizing(v);assert.equal(v.runtimeAuthorized,false);assert.equal(v.operationCandidate.writer,'TRANSFER_SOURCE');
 assert.notEqual(codec.reviewTransferDiscovery({...x,operationNonce:h('new nonce')}).operationCandidate.intentSha256,v.operationCandidate.intentSha256);
 for(const patch of [{sourcePath:'C:\\ProgramData\\Other\\file.bin'},{actorDeviceId:x.scope.targetDeviceId},{maxHashBytes:0},{authority:{...x.authority,lifecycle_head:null}},{transferGrant:{...x.transferGrant,state:'REVOKED'}},{targetGrant:{...x.targetGrant,state:'REVOKED'}}])deny(()=>codec.reviewTransferDiscovery({...x,...patch}));
});
test('empty and sealed pending prefix do not resolve, replace or invent a claim',()=>{
 const e=readback(empty(),'SOURCE_EMPTY'),v=codec.reviewTransferSourceReadback(e);nonauthorizing(v);assert.equal(v.extent,0);
 deny(()=>codec.reviewTransferSourceReadback({...e,originalJob:JSON.stringify({...JSON.parse(e.originalJob),stage_created:true})}));
 const {x,pending}=sealed(),r=readback(x,'SOURCE_RECOVERY_PREFIX',pending),p=codec.reviewTransferSourceReadback(r);
 nonauthorizing(p);assert.equal(p.extent,3);assert.equal(JSON.parse(r.originalJob).pending_id,pending.intent.requestId);
 deny(()=>codec.reviewTransferSourceReadback({...r,pending:null}));
 for(const state of ['ACTIVE','UNKNOWN','SETTLED','APPLIED','NO_EFFECT'])deny(()=>codec.reviewTransferSourceReadback({...r,pending:{...pending,originalClaim:JSON.stringify({...JSON.parse(pending.originalClaim),state})}}));
 deny(()=>codec.reviewTransferSourceReadback({...r,pending:{...pending,originalLease:{...pending.originalLease,token:h('bad')}}}));
 deny(()=>codec.reviewTransferSourceReadback({...r,originalJob:JSON.stringify({...JSON.parse(r.originalJob),pending_id:uid()})}));
});
async function tmp(fn){const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-real-custody-'));try{return await fn(dir);}finally{await fs.rm(dir,{recursive:true,force:true});}}
test('actual caller-held file, bounded discovery, range and cross-buffer recovery prefix',()=>tmp(async dir=>{
 const file=path.join(dir,'source.bin'),bytes=Buffer.alloc(1024*1024+97);for(let i=0;i<bytes.length;i++)bytes[i]=i%251;
 await fs.writeFile(file,bytes);const fd=await fs.open(file,'r');
 try{
  const d=await io.inspectHeldTransferSource(fd,file,{kind:'DISCOVERY',maxHashBytes:bytes.length},bytes.length);
  assert.equal(d.size,bytes.length);assert.equal(d.sha256,sha(bytes));assert.equal(d.content,undefined);
  const offset=1024*1024-17,length=64,extent=offset+length,pendingSha256=sha(bytes.subarray(offset,extent));
  const q=await io.inspectHeldTransferSource(fd,file,{kind:'RANGE',size:d.size,versionSha256:d.versionSha256,offset,length},bytes.length);
  assert.deepEqual(q.content,bytes.subarray(offset,extent));assert.equal(q.sha256,pendingSha256);
  const req={kind:'RECOVERY_PREFIX',size:d.size,versionSha256:d.versionSha256,sha256:d.sha256,extent,pending:{offset,length,sha256:pendingSha256}};
  const p=await io.inspectHeldTransferSource(fd,file,req,bytes.length);assert.equal(p.prefixSha256,sha(bytes.subarray(0,extent)));assert.equal(p.pendingSha256,pendingSha256);
  assert.equal((await fd.stat()).size,bytes.length);
  await assert.rejects(io.inspectHeldTransferSource(fd,file,{...req,pending:{...req.pending,sha256:h('forged')}},bytes.length));
  await assert.rejects(io.inspectHeldTransferSource(fd,file,{kind:'DISCOVERY',maxHashBytes:bytes.length-1},bytes.length));
  const abort=new AbortController();abort.abort();await assert.rejects(io.inspectHeldTransferSource(fd,file,req,bytes.length,abort.signal));
  await fs.rename(file,file+'.original');await fs.writeFile(file,bytes);
  await assert.rejects(io.inspectHeldTransferSource(fd,file,req,bytes.length));
  assert.equal((await fd.stat()).size,bytes.length);
 }finally{await fd.close();}
}));
test('empty source is a genuine held file; no empty RANGE and no aliased file',()=>tmp(async dir=>{
 const p=path.join(dir,'empty');await fs.writeFile(p,'');const fd=await fs.open(p,'r');
 try{
  const d=await io.inspectHeldTransferSource(fd,p,{kind:'DISCOVERY',maxHashBytes:1},1);
  assert.equal(d.sha256,h(''));assert.equal(d.size,0);
  const e=await io.inspectHeldTransferSource(fd,p,{kind:'EMPTY',size:0,versionSha256:d.versionSha256,sha256:h('')},1);
  assert.equal(e.length,0);assert.equal(e.content,undefined);
  const z=await io.inspectHeldTransferSource(fd,p,{kind:'RECOVERY_PREFIX',size:0,versionSha256:d.versionSha256,sha256:h(''),extent:0,pending:{offset:0,length:0,sha256:h('')}},1);
  assert.equal(z.prefixSha256,h(''));assert.equal(z.pendingSha256,h(''));
  await assert.rejects(io.inspectHeldTransferSource(fd,p,{kind:'RANGE',size:0,versionSha256:d.versionSha256,offset:0,length:0},1));
  await fs.link(p,p+'.alias');await assert.rejects(io.inspectHeldTransferSource(fd,p,{kind:'DISCOVERY',maxHashBytes:1},1));
 }finally{await fd.close();}
}));
const now=1700000000000;
function signer(){const {publicKey,privateKey}=generateKeyPairSync('ed25519');return {privateKey,publicKey,pin:{publicKeyPem:publicKey.export({type:'spki',format:'pem'}),spkiSha256:sha(publicKey.export({type:'spki',format:'der'}))}};}
const env=(key,fields,issued=now-50,expires=now+1000)=>{const b=Buffer.from(JSON.stringify([...fields,issued,expires]));return {payload:b.toString('base64url'),signature:sign(null,b,key.privateKey).toString('base64url')};};
const digest=e=>sha(Buffer.from(e.payload,'base64url'));
function scope(x,e,k){return {authorityId:x.authorityId,storeId:x.storeId,tenantId:x.tenantId,deviceId:e.registration.deviceId,registrationSha256:e.registration.registrationSha256,principalSha256:e.principalSha256,nativeIdentitySha256:e.nativeIdentitySha256,participantSignerSpkiSha256:k.pin.spkiSha256,head:x.head};}
const sv=s=>[s.authorityId,s.storeId,s.tenantId,s.deviceId,s.registrationSha256,s.principalSha256,s.nativeIdentitySha256,s.participantSignerSpkiSha256,s.head.sequence,s.head.hash];
const sourceFields=(x,k)=>['nexowire.transfer.source-evidence.v1','TRANSFER_SOURCE',sv(x.scope),k.pin.spkiSha256,x.kind,x.operationId,x.operationNonce,x.operationIntentSha256,x.sourcePath,x.jobId,x.epoch,x.leaseSha256,x.versionSha256,x.size,x.offset,x.length,x.sha256,x.prefixSha256,x.pendingSha256,x.extent,x.maxHashBytes];
const targetFields=(x,k)=>[sv(x.scope),k.pin.spkiSha256,x.operationNonce,x.operationIntentSha256,x.binding.id,x.intent.requestId,x.claim.claimId,x.claim.intentSha256,x.lease.epoch,h(x.lease.token),x.binding.stagePath,x.binding.targetPath,x.intent.kind,x.intent.offset,x.intent.length,x.intent.sha256,x.sourceEvidenceSha256,x.sourceVersionSha256,x.targetReceiptSignerSpkiSha256,x.namespaceIdentitySha256,x.receiptNamespaceIdentitySha256,x.stageIdentitySha256,x.targetReadbackSha256];
const stageFields=(x,k)=>['nexowire.transfer.stage-readback.v1','TRANSFER_TARGET',sv(x.scope),k.pin.spkiSha256,x.operationId,x.operationNonce,x.operationIntentSha256,x.binding.id,x.binding.stagePath,x.lease.epoch,h(x.lease.token),x.namespaceIdentitySha256,x.stageIdentitySha256,x.extent,x.sha256,x.sourceEvidenceSha256];
function evidenceCase(kind='TARGET_WRITE',isEmpty=false){
 const x=fixture(kind),sk=signer(),tk=signer(),rk=signer(),b=x.binding,l=x.lease,p=x.operation.intent;
 if(isEmpty){b.size=0;b.sha256=h('');p.length=0;p.sha256=h('');x.operation.claim.intentSha256=authority.transferNativeClaimDigest(b,l,p);}
 const source={scope:scope(x,x.source,sk),operationId:uid(),operationNonce:h(uid()),operationIntentSha256:h('independent source operation'),kind:isEmpty?'EMPTY':kind==='TARGET_WRITE'?'RANGE':'VERIFY',sourcePath:b.sourcePath,jobId:b.id,epoch:l.epoch,leaseSha256:h(l.token),versionSha256:h('file version'),size:b.size,offset:0,length:b.size,sha256:b.sha256,prefixSha256:null,pendingSha256:null,extent:null,maxHashBytes:null};
 const se=env(sk,sourceFields(source,sk)),target={scope:scope(x,x.target,tk),operationNonce:x.operation.operationNonce,operationIntentSha256:h('target operation'),binding:b,lease:l,intent:p,claim:x.operation.claim,sourceEvidenceSha256:digest(se),sourceVersionSha256:source.versionSha256,targetReceiptSignerSpkiSha256:rk.pin.spkiSha256,namespaceIdentitySha256:h('target namespace'),receiptNamespaceIdentitySha256:h('receipt namespace'),stageIdentitySha256:kind==='TARGET_WRITE'?null:h('same stage'),targetReadbackSha256:null};
 let stage=null;
 if(kind==='TARGET_PUBLISH'){const t={scope:target.scope,operationId:uid(),operationNonce:h(uid()),operationIntentSha256:h('stage operation'),binding:b,lease:l,namespaceIdentitySha256:target.namespaceIdentitySha256,stageIdentitySha256:target.stageIdentitySha256,extent:b.size,sha256:b.sha256,sourceEvidenceSha256:digest(se)};const e=env(tk,stageFields(t,tk));target.targetReadbackSha256=digest(e);stage={expected:t,evidence:e};}
 const before=env(tk,['nexowire.transfer.target-before.v1','TRANSFER_TARGET',targetFields(target,tk),'TARGET_ABSENT','RECEIPT_ABSENT']);
 return {sk,tk,rk,source,target,se,stage,before,bundle:{target,targetSigner:tk.pin,before,source,sourceSigner:sk.pin,sourceEvidence:se,stage}};
}
test('signed discovery has no job or lease; exact source signer, challenge, budget and freshness',()=>{
 const c=evidenceCase(),{sk}=c;
 const d={...c.source,kind:'DISCOVERY',jobId:null,epoch:null,leaseSha256:null,maxHashBytes:10},e=env(sk,sourceFields(d,sk));
 nonauthorizing(evidence.verifyTransferSourceEvidence(e,sk.pin,d,now));
 const f=fixture('SOURCE_RANGE');f.source.participantSignerSpkiSha256=sk.pin.spkiSha256;
 const original=discover(f),op=codec.reviewTransferDiscovery(original).operationCandidate;
 const actual={...d,scope:scope(f,f.source,sk),operationId:op.operationId,operationNonce:op.operationNonce,operationIntentSha256:op.intentSha256,sourcePath:original.sourcePath,maxHashBytes:original.maxHashBytes};
 const proof=env(sk,sourceFields(actual,sk));
 nonauthorizing(evidence.verifyTransferDiscoveryBinding(proof,sk.pin,actual,original,f.binding,now));
 deny(()=>evidence.verifyTransferDiscoveryBinding(proof,sk.pin,actual,original,{...f.binding,sha256:h('changed')},now));
 for(const patch of [{jobId:uid()},{maxHashBytes:2},{operationNonce:h('replacement')},{versionSha256:h('replacement')}])deny(()=>evidence.verifyTransferSourceEvidence(e,sk.pin,{...d,...patch},now));
 deny(()=>evidence.verifyTransferSourceEvidence(e,c.tk.pin,d,now));
 deny(()=>evidence.verifyTransferSourceEvidence(e,sk.pin,d,now+1000));
 deny(()=>evidence.verifyTransferSourceEvidence(env(sk,sourceFields(d,sk),now-3000,now+100),sk.pin,d,now));
});
test('target write and empty first write require independent source bytes and exact namespace and stage continuity',()=>{
 for(const isEmpty of [false,true]){
  const c=evidenceCase('TARGET_WRITE',isEmpty),{target:t,tk,sk}=c;
  nonauthorizing(evidence.verifyTransferTargetBeforeBundle(c.bundle,now));
  const stageAfter=h('created stage'),write=env(tk,['nexowire.transfer.target-write.v1','TRANSFER_TARGET',targetFields(t,tk),stageAfter,t.intent.offset+t.intent.length,'TARGET_ABSENT','RECEIPT_ABSENT','FILE_FLUSHED','STAGE_NAMESPACE_FLUSHED']);
  nonauthorizing(evidence.verifyTransferTargetWriteEvidence(write,tk.pin,t,stageAfter,now));
  deny(()=>evidence.verifyTransferTargetWriteEvidence(write,tk.pin,t,h('different stage'),now));
  for(const patch of [{operationId:t.intent.requestId},{epoch:t.lease.epoch+1},{leaseSha256:h('wrong lease')},{sha256:h('wrong bytes')},{versionSha256:h('different source version')}]){
   const source={...c.source,...patch},sourceEvidence=env(sk,sourceFields(source,sk));
   deny(()=>evidence.verifyTransferTargetBeforeBundle({...c.bundle,source,sourceEvidence},now));
  }
  deny(()=>evidence.verifyTransferTargetBeforeBundle({...c.bundle,target:{...t,namespaceIdentitySha256:h('different namespace')}},now));
 }
 // Existing stage must retain identity on continuation, not be recreated.
 const c=evidenceCase(),t=c.target;t.binding.size=6;t.binding.sha256=h('abcdef');t.intent.offset=3;t.intent.length=3;t.intent.sha256=h('def');t.claim.intentSha256=authority.transferNativeClaimDigest(t.binding,t.lease,t.intent);t.stageIdentitySha256=h('existing stage');
 const write=env(c.tk,['nexowire.transfer.target-write.v1','TRANSFER_TARGET',targetFields(t,c.tk),t.stageIdentitySha256,6,'TARGET_ABSENT','RECEIPT_ABSENT','FILE_FLUSHED','EXISTING_STAGE']);
 nonauthorizing(evidence.verifyTransferTargetWriteEvidence(write,c.tk.pin,t,t.stageIdentitySha256,now));
 deny(()=>evidence.verifyTransferTargetWriteEvidence(write,c.tk.pin,t,h('new stage'),now));
});
test('independent signed source recovery prefix and target readback cannot grant settlement',()=>{
 const c=evidenceCase(),{sk,tk}=c,b=c.target.binding,l=c.target.lease;
 const source={...c.source,kind:'RECOVERY_PREFIX',extent:2,prefixSha256:h('ab'),pendingSha256:h('b')},sourceEvidence=env(sk,sourceFields(source,sk));
 const stage={scope:c.target.scope,operationId:uid(),operationNonce:h(uid()),operationIntentSha256:h('readback'),binding:b,lease:l,namespaceIdentitySha256:c.target.namespaceIdentitySha256,stageIdentitySha256:h('existing stage'),extent:2,sha256:h('ab'),sourceEvidenceSha256:digest(sourceEvidence)};
 const input={source,sourceSigner:sk.pin,sourceEvidence,stage,stageSigner:tk.pin,stageEvidence:env(tk,stageFields(stage,tk))};
 nonauthorizing(evidence.verifyTransferRecoveryPrefixEvidence(input,now));
 const wrong={...stage,sha256:h('wrong')};deny(()=>evidence.verifyTransferRecoveryPrefixEvidence({...input,stage:wrong,stageEvidence:env(tk,stageFields(wrong,tk))},now));
 deny(()=>evidence.verifyTransferRecoveryPrefixEvidence({...input,stage:{...stage,extent:3}},now));
});
test('publication requires independent full source and stage proof plus immutable original persisted receipt',()=>tmp(async dir=>{
 const c=evidenceCase('TARGET_PUBLISH'),{target:t,tk,rk}=c;
 nonauthorizing(evidence.verifyTransferTargetBeforeBundle(c.bundle,now));
 deny(()=>evidence.verifyTransferTargetBeforeBundle({...c.bundle,stage:null},now));
 deny(()=>evidence.verifyTransferTargetBeforeBundle({...c.bundle,stage:{...c.stage,expected:{...c.stage.expected,stageIdentitySha256:h('different stage')}}},now));
 const b=t.binding,p=t.intent,receipt={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
 receipt.proof=sign(null,publisher.finalTransferSigningBytes(b,receipt),rk.privateKey).toString('base64url');
 let flushes=0;const store=new receiptStore.ProtectedTransferReceiptStore(dir,rk.publicKey,async d=>{const fd=await fs.open(d,'r');try{await fd.sync();flushes++;}finally{await fd.close();}});
 await store.persist(b,p,receipt);const persisted=await store.lookup(b,p);assert.deepEqual(persisted,receipt);assert.equal(flushes,2);await assert.rejects(store.persist(b,p,receipt),e=>e.code==='EEXIST');
 const receiptSha256=sha(JSON.stringify(['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'].map(k=>receipt[k])));
 const e=env(tk,['nexowire.transfer.target-publication.v1','TRANSFER_TARGET',targetFields(t,tk),t.stageIdentitySha256,'STAGE_ABSENT','TARGET_SAME_FILE','TARGET_FLUSHED','ORIGINAL_RECEIPT_FLUSHED',rk.pin.spkiSha256,receiptSha256]);
 nonauthorizing(evidence.verifyTransferPublicationEvidence(e,tk.pin,rk.pin,t,receipt,persisted,now));
 deny(()=>evidence.verifyTransferPublicationEvidence(e,tk.pin,rk.pin,t,receipt,{...persisted,proof:'A'.repeat(86)},now));
 deny(()=>evidence.verifyTransferPublicationEvidence(e,tk.pin,c.sk.pin,t,receipt,persisted,now));
 deny(()=>evidence.verifyTransferPublicationEvidence(e,tk.pin,rk.pin,{...t,stageIdentitySha256:h('other file')},receipt,persisted,now));
 const missing=await store.lookup(b,{...p,requestId:uid()});assert.equal(missing,undefined);
 deny(()=>evidence.verifyTransferPublicationEvidence(e,tk.pin,rk.pin,t,receipt,missing,now));
}));
test('real PG pre-job discovery, empty and sealed prefix preserve the existing lock order and rows',async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
 assert.notEqual(process.getuid(),0);
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{execFileSync}=require('node:child_process'),{Pool}=require('pg');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'nx07-real-source-')),socket=path.join(dir,'sock'),data=path.join(dir,'data');
 fs.mkdirSync(socket,{mode:0o700});const port=55499;
 const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';
 const pg=(cmd,...args)=>execFileSync(cmd,args,{env,timeout:30000,stdio:'pipe'});
 const root=path.resolve(__dirname,'../..');let started=false,admin,service;
 const pins={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','sql/helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866'};
 const blob=b=>createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex');
 async function seed(x,preJob=false){
  const j=JSON.parse(x.originalJob),t=x.transferGrant;
  await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,$2)',[x.authorityId,x.authority.max_seen_ms]);
  for(const g of [x.sourceGrant,x.targetGrant])await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'ACTIVE')",[g.authority_id,g.device_id,g.owner_id,g.device_epoch,g.session_epoch,g.owner_epoch,g.generation,g.broker_id]);
  await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'ACTIVE',$17)",[t.authority_id,t.owner_id,t.project_id,t.source_device_id,t.target_device_id,t.source_device_epoch,t.source_session_epoch,t.source_owner_epoch,t.source_generation,t.target_device_epoch,t.target_session_epoch,t.target_owner_epoch,t.target_generation,t.source_root,t.target_root,t.target_public_key_pem,t.expires_ms]);
  if(preJob)return;
  await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,'ACTIVE')",[j.id,j.authority_id,j.owner_id,j.project_id,j.source_device_id,j.target_device_id,j.target_path_key,JSON.stringify(j.binding),j.epoch,j.lease_hash,j.confirmed_offset,j.stage_created,j.pending_id]);
  if(x.operation.originalClaim){const c=JSON.parse(x.operation.originalClaim);await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8)",[c.request_id,c.job_id,c.claim_id,c.epoch,c.lease_hash,c.intent_hash,JSON.stringify(c.intent),c.state]);}
 }
 const snapshot=async x=>(await admin.query("SELECT row_to_json(a)::text AS anchor,row_to_json(j)::text AS job,(SELECT row_to_json(c)::text FROM transfer_authority.claims c WHERE c.request_id=j.pending_id) AS claim FROM core_dispatch.authorities a JOIN transfer_authority.jobs j ON j.authority_id=a.authority_id WHERE a.authority_id=$1 AND j.id=$2",[x.authorityId,x.binding.id])).rows[0];
 try{
  pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');
  pg('pg_ctl','-D',data,'-l',path.join(dir,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+socket+"' -p "+port,'-w','start');started=true;
  const cfg={host:socket,port,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:4};
  admin=new Pool({...cfg,user:'nx_fixture_admin'});service=new Pool({...cfg,user:'nx_fixture_transfer'});
  for(const [file,pin] of Object.entries(pins).slice(0,5)){const b=fs.readFileSync(path.join(root,file));assert.equal(blob(b),pin);await admin.query(b.toString('utf8'));}
  // Original rows are seeded BEFORE the isolated V3 migration. The artificial
  // anchor below is contaminated fixture state, NOT an authorized genesis.
  const pre=fixture('SOURCE_RANGE'),emp=empty(),{x:rec,pending}=sealed();
  rec.operation={...rec.operation,originalClaim:pending.originalClaim};
  const cases=[pre,emp,rec];await seed(pre,true);await seed(emp);await seed(rec);
  await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_transfer LOGIN');
  const ddl=fs.readFileSync(path.join(root,'sql/helper-selection-lifecycle-review.sql'));assert.equal(blob(ddl),pins['sql/helper-selection-lifecycle-review.sql']);await admin.query(ddl.toString('utf8'));
  await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
  for(const x of cases)await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$1,lifecycle_sequence=$2,lifecycle_head=$3 WHERE authority_id=$4',[x.storeId,x.head.sequence,x.head.hash,x.authorityId]);
  await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');
  const all=async x=>(await admin.query("SELECT row_to_json(a)::text AS anchor,(SELECT json_agg(j ORDER BY j.id)::text FROM transfer_authority.jobs j WHERE j.authority_id=a.authority_id) AS jobs,(SELECT json_agg(c ORDER BY c.request_id)::text FROM transfer_authority.claims c JOIN transfer_authority.jobs j ON j.id=c.job_id WHERE j.authority_id=a.authority_id) AS claims FROM core_dispatch.authorities a WHERE a.authority_id=$1",[x.authorityId])).rows[0];
  const strip=i=>{const z=structuredClone(i);for(const k of ['authority','transferGrant','sourceGrant','targetGrant','checkedAtMs','originalJob'])delete z[k];if(z.pending)delete z.pending.originalClaim;return z;};
  for(const [label,x,input,read] of [
   ['DISCOVERY',pre,strip(discover(pre)),codec.reviewTransferDiscoveryLocked],
   ['EMPTY',emp,strip(readback(emp,'SOURCE_EMPTY')),codec.reviewTransferSourceReadbackLocked],
   ['SEALED_PREFIX',rec,strip(readback(rec,'SOURCE_RECOVERY_PREFIX',pending)),codec.reviewTransferSourceReadbackLocked]
  ]){
   const before=await all(x),db=await admin.connect(),other=await admin.connect();let opened=false;
   try{
    await db.query('BEGIN');opened=true;
    const locks=[['SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[x.authorityId]]];
    if(label!=='DISCOVERY')locks.push(['SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE',[x.binding.id]]);
    if(label==='SEALED_PREFIX')locks.push(['SELECT request_id FROM transfer_authority.claims WHERE request_id=$1 FOR UPDATE',[pending.intent.requestId]]);
    for(const [q,p] of locks)await db.query(q,p);
    const queries=[],reader={query:async(q,p)=>{queries.push(q);return db.query(q,p);},release(){throw Error('unexpected release');}};
    const v=await read(reader,input);nonauthorizing(v);assert.equal(v.runtimeAuthorized,false);
    assert.ok(queries.every(q=>q.startsWith('SELECT ')&&!q.includes('FOR UPDATE')));
    if(label==='DISCOVERY'){assert.equal(before.jobs,null);assert.equal(before.claims,null);assert.ok(queries.every(q=>!q.includes('transfer_authority.jobs')&&!q.includes('transfer_authority.claims')));}
    else assert.equal(v.extent,label==='EMPTY'?0:3);
    for(const [q,p] of locks)await assert.rejects(other.query(q+' NOWAIT',p),e=>e.code==='55P03');
    const wrong=structuredClone(input);wrong.actorDeviceId=x.binding.targetDeviceId;
    await assert.rejects(read(db,wrong),/TRANSFER_OPERATION_CORRESPONDENCE_DENIED/);
    await db.query('ROLLBACK');opened=false;
    assert.deepEqual(await all(x),before);await assert.rejects(read(db,input),/TRANSFER_OPERATION_CORRESPONDENCE_DENIED/);
   }finally{if(opened)await db.query('ROLLBACK');db.release();other.release();}
   console.log('NX07_REAL_CUSTODY_PG_'+label+' PASS');
  }
 }finally{await service?.end();await admin?.end();if(started)pg('pg_ctl','-D',data,'-m','immediate','-w','stop');fs.rmSync(dir,{recursive:true,force:true});}
});
