'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os');
const {createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto');
const sha=x=>createHash('sha256').update(x).digest('hex');
let Publisher,Store,signingBytes,verifyReceipt,execute;
test.before(async()=>{({NativeTransferPublisher:Publisher,finalTransferSigningBytes:signingBytes,verifyNativeTransferReceipt:verifyReceipt}=await import('../../src/agent/native-transfer-publisher.ts'));({ProtectedTransferReceiptStore:Store}=await import('../../src/agent/protected-transfer-receipt-store.ts'));({executeNativeTransferWire:execute}=await import('../../src/agent/native-transfer-wire.ts'));});
async function fixture(fn){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-ingress-'));try{
 const targetRoot=path.join(dir,'target'),receiptRoot=path.join(dir,'receipt');await fs.mkdir(targetRoot);await fs.mkdir(receiptRoot);
 const bytes=Buffer.from('abcdef'),id=randomUUID(),targetPath=path.join(targetRoot,'file'),keys=generateKeyPairSync('ed25519');
 const b=Object.freeze({ownerId:randomUUID(),projectId:'ingress-lab',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id,sourcePath:path.join(dir,'source'),targetPath,stagePath:targetPath+'.nexowire-upload-'+id+'.part',size:bytes.length,sha256:sha(bytes)});
 const l=Object.freeze({epoch:1,token:sha('lease')}),p=Object.freeze({kind:'publish',requestId:randomUUID(),epoch:1,offset:b.size,length:0,sha256:b.sha256,dispatched:true}),w=Object.freeze({kind:'write',requestId:randomUUID(),epoch:1,offset:0,length:b.size,sha256:b.sha256,dispatched:true});
 const raw={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256},r=Object.freeze({...raw,proof:sign(null,signingBytes(b,raw),keys.privateKey).toString('base64url')});
 const file=path.join(receiptRoot,p.requestId+'.json'),flush=async root=>{const d=await fs.open(root,'r');try{await d.sync();}finally{await d.close();}};
 const f={dir,b,l,p,w,r,bytes,file,receiptRoot,targetRoot,keys,flush,admissions:0};
 f.store=(barrier=flush)=>new Store(receiptRoot,keys.publicKey,barrier);
 f.publisher=()=>new Publisher(b.targetDeviceId,{admit:async(binding,lease,intent,effect,payload)=>{f.admissions++;assert.deepEqual(binding,b);assert.deepEqual(lease,l);assert.equal(payload,intent.kind==='write'?bytes.toString('base64'):undefined);await effect();},resolveProtectedPaths:async()=>({stage:b.stagePath,target:b.targetPath}),flushDirectory:flush,signFinal:async d=>sign(null,d,keys.privateKey).toString('base64url'),persistFinalReceipt:(b,p,r)=>f.store().persist(b,p,r)});
 await fn(f);
 }finally{await fs.rm(dir,{recursive:true,force:true});}
}
test('direct receipt store rejects original-field accessors and inherited values before creating a receipt',()=>fixture(async f=>{
 let getters=0;const r={...f.r};Object.defineProperty(r,'proof',{get(){getters++;return f.r.proof;}});
 await assert.rejects(f.store().persist(f.b,f.p,r),/TRANSFER_RECEIPT_INVALID/);
 const inherited=Object.create(f.r);await assert.rejects(f.store().persist(f.b,f.p,inherited),/TRANSFER_RECEIPT_INVALID/);
 const b={...f.b};Object.defineProperty(b,'targetPath',{get(){getters++;return f.b.targetPath;}});
 await assert.rejects(f.store().persist(b,f.p,f.r),/TRANSFER_RECEIPT_INVALID/);
 const p={...f.p};Object.defineProperty(p,'requestId',{get(){getters++;return f.p.requestId;}});
 await assert.rejects(f.store().lookup(f.b,p),/TRANSFER_RECEIPT_INVALID/);
 assert.equal(getters,0);assert.deepEqual(await fs.readdir(f.receiptRoot),[]);
}));
test('persist serializes the exact verified scalar snapshot despite custom toJSON and caller drift at flush',()=>fixture(async f=>{
 let calls=0;const b={...f.b},p={...f.p},r={...f.r,toJSON(){calls++;return {...f.r,proof:'A'.repeat(86)};}};
 Object.defineProperty(r,'extra',{enumerable:true,get(){calls++;throw Error('unexpected getter');}});
 const store=f.store(async root=>{b.targetPath='drift';p.requestId=randomUUID();r.proof='B'.repeat(86);await f.flush(root);});
 await store.persist(b,p,r);assert.equal(calls,0);
 const bytes=await fs.readFile(f.file,'utf8');assert.equal(bytes,JSON.stringify(f.r));assert.deepEqual(JSON.parse(bytes),f.r);assert.deepEqual(await fs.readdir(f.receiptRoot),[f.p.requestId+'.json']);
 assert.deepEqual(await f.store().lookup(f.b,f.p),f.r);
}));
test('lookup freezes original binding and intent before first await; returned receipt remains original',()=>fixture(async f=>{
 await f.store().persist(f.b,f.p,f.r);const b={...f.b},p={...f.p};
 const pending=f.store().lookup(b,p);b.targetPath='changed';b.sha256='0'.repeat(64);p.requestId=randomUUID();p.epoch=99;
 const r=await pending;assert.deepEqual(r,f.r);assert.ok(Object.isFrozen(r));assert.ok(verifyReceipt(f.b,r,f.keys.publicKey));assert.deepEqual(await fs.readdir(f.receiptRoot),[f.p.requestId+'.json']);
}));
test('actual native wire snapshots original payload/first/claim before path policy await and uses actual publisher',()=>fixture(async f=>{
 const input={binding:{...f.b},lease:{...f.l},intent:{...f.w},contentBase64:f.bytes.toString('base64'),first:true};
 let checks=0;const policy={resolveForCreate:async name=>{if(++checks===1){input.contentBase64=Buffer.from('xxxxxx').toString('base64');input.first=false;input.binding.targetPath=path.join(f.dir,'foreign');input.intent.requestId=randomUUID();input.lease.epoch=99;}return name;}};
 const {data:r}=await execute(f.publisher(),f.b.targetDeviceId,f.w.requestId,'files.transfer.write_fenced',input,policy);
 assert.equal(checks,2);assert.equal(f.admissions,1);assert.equal(r.requestId,f.w.requestId);assert.equal(r.sha256,f.w.sha256);assert.deepEqual(await fs.readFile(f.b.stagePath),f.bytes);await assert.rejects(fs.stat(input.binding.targetPath),{code:'ENOENT'});
}));
test('actual native publish wire retains original binding/intent despite async drift; wrong kind denies before policy',()=>fixture(async f=>{
 await fs.writeFile(f.b.stagePath,f.bytes);
 let checks=0;const wrong={binding:{...f.b},lease:{...f.l},intent:{...f.w}};
 await assert.rejects(execute(f.publisher(),f.b.targetDeviceId,f.w.requestId,'files.transfer.publish_fenced',wrong,{resolveForCreate:async n=>{checks++;return n;}}),/NATIVE_TRANSFER_WIRE_SCOPE_MISMATCH/);
 assert.equal(checks,0);assert.equal(f.admissions,0);
 const input={binding:{...f.b},lease:{...f.l},intent:{...f.p}};
 const {data:r}=await execute(f.publisher(),f.b.targetDeviceId,f.p.requestId,'files.transfer.publish_fenced',input,{resolveForCreate:async n=>{if(++checks===1){input.binding.targetPath=path.join(f.dir,'foreign');input.intent.requestId=randomUUID();input.lease.epoch=99;}return n;}});
 assert.equal(checks,2);assert.equal(f.admissions,1);assert.deepEqual(r,f.r);assert.ok(verifyReceipt(f.b,r,f.keys.publicKey));assert.deepEqual(await fs.readFile(f.b.targetPath),f.bytes);assert.deepEqual(await f.store().lookup(f.b,f.p),f.r);
}));
