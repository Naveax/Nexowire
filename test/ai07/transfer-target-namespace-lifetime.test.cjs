'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os');
const {createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto');
const sha=x=>createHash('sha256').update(x).digest('hex');
let Publisher,Store,signingBytes,verifyReceipt;
test.before(async()=>{({NativeTransferPublisher:Publisher,finalTransferSigningBytes:signingBytes,verifyNativeTransferReceipt:verifyReceipt}=await import('../../src/agent/native-transfer-publisher.ts'));({ProtectedTransferReceiptStore:Store}=await import('../../src/agent/protected-transfer-receipt-store.ts'));});
async function fixture(fn){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-namespace-'));try{
 const targetRoot=path.join(dir,'target'),receiptRoot=path.join(dir,'receipt');await fs.mkdir(targetRoot);await fs.mkdir(receiptRoot);
 const bytes=Buffer.from('namespace custody'),id=randomUUID(),targetPath=path.join(targetRoot,'file'),keys=generateKeyPairSync('ed25519');
 const b=Object.freeze({ownerId:randomUUID(),projectId:'namespace-lab',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id,sourcePath:path.join(dir,'source'),targetPath,stagePath:targetPath+'.nexowire-upload-'+id+'.part',size:bytes.length,sha256:sha(bytes)});
 const l=Object.freeze({epoch:1,token:sha('lease')}),p=Object.freeze({kind:'publish',requestId:randomUUID(),epoch:1,offset:b.size,length:0,sha256:b.sha256,dispatched:true}),w=Object.freeze({kind:'write',requestId:randomUUID(),epoch:1,offset:0,length:b.size,sha256:b.sha256,dispatched:true});
 const raw={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256},r=Object.freeze({...raw,proof:sign(null,signingBytes(b,raw),keys.privateKey).toString('base64url')});
 const file=path.join(receiptRoot,p.requestId+'.json'),flush=async root=>{const d=await fs.open(root,'r');try{await d.sync();}finally{await d.close();}};
 const f={dir,b,l,p,w,r,bytes,file,receiptRoot,targetRoot,keys,flush};
 f.store=(barrier=flush)=>new Store(receiptRoot,keys.publicKey,barrier);
 f.publisher=(resolve,barrier=flush)=>new Publisher(b.targetDeviceId,{admit:async(_b,_l,intent,effect,payload)=>{assert.equal(payload,intent.kind==='write'?bytes.toString('base64'):undefined);await effect();},resolveProtectedPaths:resolve,flushDirectory:barrier,signFinal:async d=>sign(null,d,keys.privateKey).toString('base64url'),persistFinalReceipt:(b,p,r)=>f.store(barrier).persist(b,p,r)});
 await fn(f);
 }finally{await fs.rm(dir,{recursive:true,force:true});}
}
test('TARGET names must be original own data properties, getter or inherited names denied before effect',()=>fixture(async f=>{
 let gets=0;const outside=path.join(f.dir,'outside');
 const malicious={target:f.b.targetPath,get stage(){gets++;return gets<=4?f.b.stagePath:outside;}};
 const p=f.publisher(async()=>malicious);
 await assert.rejects(p.writeFenced(f.b,f.l,f.w,f.bytes.toString('base64'),true),/NATIVE_TRANSFER_PATH_DENIED/);
 await fs.writeFile(f.b.stagePath,f.bytes);await assert.rejects(p.publishFenced(f.b,f.l,f.p),/NATIVE_TRANSFER_PATH_DENIED/);
 assert.equal(gets,0);await assert.rejects(fs.stat(outside),{code:'ENOENT'});await assert.rejects(fs.stat(f.b.targetPath),{code:'ENOENT'});await assert.rejects(fs.stat(f.file),{code:'ENOENT'});
 const inherited=f.publisher(async()=>Object.create({stage:f.b.stagePath,target:f.b.targetPath}));await assert.rejects(inherited.publishFenced(f.b,f.l,f.p),/NATIVE_TRANSFER_PATH_DENIED/);
}));
test('actual existing publisher retains immutable payload and signed receipt through real directory barriers',()=>fixture(async f=>{
 const p=f.publisher(async()=>({stage:f.b.stagePath,target:f.b.targetPath}));
 await p.writeFenced(f.b,f.l,f.w,f.bytes.toString('base64'),true);
 const r=await p.publishFenced(f.b,f.l,f.p);assert.equal(Object.isFrozen(r),true);assert.ok(verifyReceipt(f.b,r,f.keys.publicKey));assert.deepEqual(await fs.readFile(f.b.targetPath),f.bytes);
 const recovered=await f.store().lookup(f.b,f.p);assert.deepEqual(recovered,r);assert.ok(Object.isFrozen(recovered));assert.deepEqual(JSON.parse(await fs.readFile(f.file,'utf8')),r);
}));
test('receipt persistence rejects identical bytes at replaced namespace during flush; no overwrite or automatic repair',()=>fixture(async f=>{
 const displaced=f.file+'.old';const store=f.store(async root=>{await fs.rename(f.file,displaced);await fs.writeFile(f.file,await fs.readFile(displaced));await f.flush(root);});
 await assert.rejects(store.persist(f.b,f.p,f.r),/TRANSFER_RECEIPT_STORE_CHANGED/);
 const a=await fs.stat(f.file,{bigint:true}),b=await fs.stat(displaced,{bigint:true});assert.notEqual(a.ino,b.ino);
 assert.deepEqual(await fs.readFile(f.file),await fs.readFile(displaced));await assert.rejects(f.store().persist(f.b,f.p,f.r),{code:'EEXIST'});
}));
test('same-descriptor receipt persistence detects same-size content drift during namespace flush',()=>fixture(async f=>{
 const store=f.store(async root=>{const data=await fs.readFile(f.file);data[data.length-2]^=1;await fs.writeFile(f.file,data);await f.flush(root);});
 await assert.rejects(store.persist(f.b,f.p,f.r),/TRANSFER_RECEIPT_STORE_CHANGED/);
 await assert.rejects(f.store().lookup(f.b,f.p));assert.equal((await fs.stat(f.file)).size,Buffer.byteLength(JSON.stringify(f.r)));
}));
test('receipt recovery rejects replacement and in-place drift during flush, without reopening or reporting success',()=>fixture(async f=>{
 await f.store().persist(f.b,f.p,f.r);const original=await fs.readFile(f.file),old=f.file+'.old';
 const replaced=f.store(async root=>{await fs.rename(f.file,old);await fs.writeFile(f.file,original);await f.flush(root);});
 await assert.rejects(replaced.lookup(f.b,f.p),/TRANSFER_RECEIPT_STORE_CHANGED/);
 const changed=f.store(async root=>{const data=Buffer.from(original);data[data.length-2]^=1;await fs.writeFile(f.file,data);await f.flush(root);});
 await assert.rejects(changed.lookup(f.b,f.p),/TRANSFER_RECEIPT_STORE_CHANGED/);
 assert.deepEqual(await fs.readFile(old),original);
}));
test('original signed receipt survives a failed flush but is not returned until a clean same-descriptor barrier',()=>fixture(async f=>{
 const failing=f.store(async()=>{throw Error('flush failed');});await assert.rejects(failing.persist(f.b,f.p,f.r),/flush failed/);
 await assert.rejects(failing.lookup(f.b,f.p),/flush failed/);await assert.rejects(f.store().persist(f.b,f.p,f.r),{code:'EEXIST'});
 assert.deepEqual(await f.store().lookup(f.b,f.p),f.r);
}));
