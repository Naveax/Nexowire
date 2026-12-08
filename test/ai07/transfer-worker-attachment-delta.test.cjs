'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os');
const {createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto');
const sha=x=>createHash('sha256').update(x).digest('hex');
let worker,publisher,evidence,authority;
test.before(async()=>{worker=await import('../../src/mcp/durable-large-transfer.ts');publisher=await import('../../src/agent/native-transfer-publisher.ts');evidence=await import('../../src/security/transfer-custody-evidence.ts');authority=await import('../../src/security/protected-transfer-authority.ts');});
async function tmp(fn){const d=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-worker-delta-'));try{await fn(d);}finally{await fs.rm(d,{recursive:true,force:true});}}
const scope=()=>({ownerId:randomUUID(),projectId:'lab',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID()});
const lease=()=>({epoch:1,token:sha('lease')});
function bnd(dir,bytes){const id=randomUUID(),targetPath=path.join(dir,'target');return {...scope(),id,sourcePath:path.join(dir,'source'),targetPath,stagePath:targetPath+'.nexowire-upload-'+id+'.part',size:bytes.length,sha256:sha(bytes)};}
function intent(b,l,bytes,offset=0){return {kind:'write',requestId:randomUUID(),epoch:l.epoch,offset,length:bytes.length,sha256:sha(bytes),dispatched:true};}
function admission(b,flush=async()=>{}){return {admit:async(_b,_l,_p,effect)=>{await effect();},resolveProtectedPaths:async()=>({stage:b.stagePath,target:b.targetPath}),flushDirectory:flush,signFinal:async()=>{throw Error('unexpected sign');},persistFinalReceipt:async()=>{throw Error('unexpected receipt');}};}
test('real SQLite worker snapshots transport field once and dispatches immutable digest-bound bytes',()=>tmp(async dir=>{
 const s=scope(),bytes=Buffer.from('abc');let reads=0,dispatched=0,stage;
 const remote={limits:async()=>({maxHashBytes:1024,maxOffsetBytes:1024}),stat:async(device)=>({type:'file',size:device===s.sourceDeviceId?3:stage.length}),hash:async()=>sha(bytes),
 read:async(device,_,offset,length)=>device===s.sourceDeviceId?{sourceBytes:3,offsetBytes:offset,bytesRead:length,get contentBase64(){reads++;return reads===1?'YWJj':'eHl6';}}:{sourceBytes:stage.length,offsetBytes:offset,bytesRead:length,contentBase64:stage.toString('base64')},
 writeFenced:async(b,l,p,payload,first)=>{dispatched++;assert.equal(first,true);assert.equal(Object.isFrozen(p),true);assert.equal(payload,'YWJj');stage=Buffer.from(payload,'base64');assert.equal(sha(stage),p.sha256);return {requestId:p.requestId,epoch:p.epoch,offset:p.offset,length:p.length,sha256:p.sha256};},publishFenced:async()=>{throw Error('unexpected publish');}};
 const auth={assertGrant:async()=>{},acquire:async()=>lease(),assertCurrent:async()=>{},proveWriteNoEffect:async()=>false,verifyFinal:async()=>false,commitPublished:async()=>{throw Error('unexpected commit');},recoverPublished:async()=>undefined};
 const w=new worker.DurableLargeTransfer(path.join(dir,'journal.sqlite'),remote,auth);try{const j=await w.create(s,'source','target');const result=await w.step(j.id,s);assert.equal(result.state,'VERIFIED');assert.equal(reads,1);assert.equal(dispatched,1);assert.equal(result.bytesConfirmed,3);}finally{w.close();}
}));
test('worker rejects noncanonical payload before durable write reservation',()=>tmp(async dir=>{
 const s=scope();let effects=0;
 const remote={limits:async()=>({maxHashBytes:100,maxOffsetBytes:100}),stat:async()=>({type:'file',size:1}),hash:async()=>sha('a'),read:async()=>({sourceBytes:1,offsetBytes:0,bytesRead:1,contentBase64:'YR=='}),writeFenced:async()=>{effects++;},publishFenced:async()=>{effects++;}};
 const auth={assertGrant:async()=>{},acquire:async()=>lease(),assertCurrent:async()=>{},proveWriteNoEffect:async()=>false,verifyFinal:async()=>false,commitPublished:async()=>{},recoverPublished:async()=>undefined};
 const w=new worker.DurableLargeTransfer(path.join(dir,'journal.sqlite'),remote,auth);try{const j=await w.create(s,'source','target');await assert.rejects(w.step(j.id,s),/TRANSFER_READBACK_INVALID/);const v=await w.inspect(j.id,s);assert.equal(v.state,'READY');assert.equal(v.revision,0);assert.equal(effects,0);}finally{w.close();}
}));
test('existing native publisher reads back same open stage range, first continuation and empty',()=>tmp(async dir=>{
 const bytes=Buffer.from('abcdef'),b=bnd(dir,bytes),l=lease(),p=new publisher.NativeTransferPublisher(b.targetDeviceId,admission(b));
 const a=bytes.subarray(0,3),z=bytes.subarray(3);await p.writeFenced(b,l,intent(b,l,a),a.toString('base64'),true);const first=await fs.stat(b.stagePath,{bigint:true});
 await p.writeFenced(b,l,intent(b,l,z,3),z.toString('base64'),false);const last=await fs.stat(b.stagePath,{bigint:true});assert.equal(first.ino,last.ino);assert.deepEqual(await fs.readFile(b.stagePath),bytes);
 const e=bnd(dir,Buffer.alloc(0)),ep=new publisher.NativeTransferPublisher(e.targetDeviceId,admission(e));await ep.writeFenced(e,l,intent(e,l,Buffer.alloc(0)),'',true);assert.equal((await fs.stat(e.stagePath)).size,0);
}));
test('publisher refuses changed content or replaced stage during first directory barrier; no success receipt',()=>tmp(async dir=>{
 const bytes=Buffer.from('abc'),l=lease();
 for(const replace of [false,true]){
  const b=bnd(dir,bytes),p=new publisher.NativeTransferPublisher(b.targetDeviceId,admission(b,async()=>{if(replace){await fs.rename(b.stagePath,b.stagePath+'.old');await fs.writeFile(b.stagePath,bytes);}else await fs.writeFile(b.stagePath,'xyz');}));
  await assert.rejects(p.writeFenced(b,l,intent(b,l,bytes),bytes.toString('base64'),true),/NATIVE_TRANSFER_STAGE_CHANGED/);
  await assert.rejects(p.writeFenced(b,l,intent(b,l,bytes),'eHl6',true),/NATIVE_TRANSFER_CHUNK_INVALID/);
 }
}));
test('signed SOURCE range digest must match immutable target-use payload; absent remains review only',()=>{
 const now=Date.now(),b=bnd('/tmp',Buffer.from('abc')),l=lease(),p=intent(b,l,Buffer.from('abc'));
 const sk=generateKeyPairSync('ed25519'),spki=sha(sk.publicKey.export({type:'spki',format:'der'})),pin={publicKeyPem:sk.publicKey.export({type:'spki',format:'pem'}),spkiSha256:spki};
 const common={authorityId:randomUUID(),storeId:randomUUID(),tenantId:randomUUID(),head:{sequence:'12',hash:sha('head')}};
 const s={...common,deviceId:b.sourceDeviceId,registrationSha256:sha('sr'),principalSha256:sha('sp'),nativeIdentitySha256:sha('sn'),participantSignerSpkiSha256:spki};
 const t={...common,deviceId:b.targetDeviceId,registrationSha256:sha('tr'),principalSha256:sha('tp'),nativeIdentitySha256:sha('tn'),participantSignerSpkiSha256:sha('tk')};
 const x={scope:s,operationId:randomUUID(),operationNonce:sha('source nonce'),operationIntentSha256:sha('source operation'),kind:'RANGE',sourcePath:b.sourcePath,jobId:b.id,epoch:l.epoch,leaseSha256:sha(l.token),versionSha256:sha('version'),size:3,offset:0,length:3,sha256:sha('abc'),prefixSha256:null,pendingSha256:null,extent:null,maxHashBytes:null};
 const sv=[s.authorityId,s.storeId,s.tenantId,s.deviceId,s.registrationSha256,s.principalSha256,s.nativeIdentitySha256,s.participantSignerSpkiSha256,s.head.sequence,s.head.hash];
 const raw=Buffer.from(JSON.stringify(['nexowire.transfer.source-evidence.v1','TRANSFER_SOURCE',sv,spki,x.kind,x.operationId,x.operationNonce,x.operationIntentSha256,x.sourcePath,x.jobId,x.epoch,x.leaseSha256,x.versionSha256,x.size,x.offset,x.length,x.sha256,x.prefixSha256,x.pendingSha256,x.extent,x.maxHashBytes,now-10,now+1000]));
 const env={payload:raw.toString('base64url'),signature:sign(null,raw,sk.privateKey).toString('base64url')};
 const y={scope:t,binding:b,lease:l,intent:p,operationNonce:sha('target nonce'),operationIntentSha256:sha('target op'),sourceEvidenceSha256:sha(raw),sourceVersionSha256:x.versionSha256,targetReceiptSignerSpkiSha256:sha('receipt'),namespaceIdentitySha256:sha('ns'),receiptNamespaceIdentitySha256:sha('rns'),stageIdentitySha256:null,targetReadbackSha256:null,claim:{claimId:randomUUID(),jobId:b.id,requestId:p.requestId,epoch:l.epoch,intentSha256:authority.transferNativeClaimDigest(b,l,p)}};
 const v=evidence.verifyTransferTargetSourceEvidence(env,pin,x,y,now,'YWJj');assert.equal(v.rangePayloadVerified,true);assert.equal(v.effectAuthorized,false);assert.equal(v.settlementAuthorized,false);
 assert.equal(evidence.verifyTransferTargetSourceEvidence(env,pin,x,y,now).rangePayloadVerified,false);
 for(const val of ['eHl6','YWJj=','',Buffer.from('abc')])assert.throws(()=>evidence.verifyTransferTargetSourceEvidence(env,pin,x,y,now,val));
 assert.throws(()=>evidence.verifyTransferTargetSourceEvidence(env,pin,x,y,now+1000,'YWJj'));
});
