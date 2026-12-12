'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os');
const {createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto');
let Store,signingBytes,verifyReceipt,Publisher;
test.before(async()=>{
 ({ProtectedTransferReceiptStore:Store}=await import('../../src/agent/protected-transfer-receipt-store.ts'));
 ({NativeTransferPublisher:Publisher,finalTransferSigningBytes:signingBytes,verifyNativeTransferReceipt:verifyReceipt}=await import('../../src/agent/native-transfer-publisher.ts'));
});
async function fixture(fn,extent){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-byte-correspondence-'));
 try{
  const keys=generateKeyPairSync('ed25519'),id=randomUUID();let targetPath=path.join(dir,'target-\uFFFD');
  const makeBinding=()=>Object.freeze({ownerId:randomUUID(),projectId:'byte-correspondence',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id,sourcePath:path.join(dir,'source'),targetPath,stagePath:targetPath+'.nexowire-upload-'+id+'.part',size:0,sha256:createHash('sha256').update('').digest('hex')});
  let b=makeBinding();
  const makeIntent=()=>Object.freeze({kind:'publish',requestId:randomUUID(),epoch:1,offset:0,length:0,sha256:b.sha256,dispatched:true});
  let p=makeIntent();
  const makeReceipt=()=>{const fields={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
  return Object.freeze({...fields,proof:sign(null,signingBytes(b,fields),keys.privateKey).toString('base64url')});};
  let r=makeReceipt();
  if(extent!==undefined){const n=extent-Buffer.byteLength(JSON.stringify(r));assert.ok(n>=3);targetPath+='é'.repeat(Math.floor(n/2))+'x'.repeat(n%2);b=makeBinding();p=makeIntent();r=makeReceipt();assert.equal(Buffer.byteLength(JSON.stringify(r)),extent);assert.ok(JSON.stringify(r).length<extent);}
  let barriers=0,failBarrier=false;
  // Test-only callback contract. POSIX directory sync is real; Windows
  // uses an actual separate fixture file sync + awaited completion, NOT
  // NTFS namespace durability proof or an EPERM fallback in production.
  const marker=path.join(dir,'fixture-barrier');
  const store=new Store(dir,keys.publicKey,async root=>{
   assert.equal(root,dir);barriers++;if(failBarrier)throw Error('fixture barrier failed');
   const fd=await fs.open(process.platform==='win32'?marker:root,process.platform==='win32'?'w':'r');
   try{if(process.platform==='win32')await fd.writeFile(String(barriers));await fd.sync();}finally{await fd.close();}
   if(process.platform==='win32')assert.equal(await fs.readFile(marker,'utf8'),String(barriers));
  });
  const file=path.join(dir,p.requestId+'.json');
  if(extent!==undefined&&extent>8192){
   await assert.rejects(store.persist(b,p,r),/TRANSFER_RECEIPT_TOO_LARGE/);assert.equal(barriers,0);await assert.rejects(fs.stat(file),{code:'ENOENT'});
   const bytes=Buffer.from(JSON.stringify(r));await fs.writeFile(file,bytes);
   await assert.rejects(store.lookup(b,p),/TRANSFER_RECEIPT_STORE_CHANGED/);assert.equal(barriers,0);assert.deepEqual(await fs.readFile(file),bytes);
   await fn({store,b,p,r,file,original:bytes,keys,barriers:()=>barriers});return;
  }
  await store.persist(b,p,r);
  const original=await fs.readFile(file);
  assert.deepEqual(original,Buffer.from(JSON.stringify(r),'utf8'));
  await fn({store,b,p,r,file,original,keys,barriers:()=>barriers,fail:()=>{failBarrier=true;}});
 }finally{await fs.rm(dir,{recursive:true,force:true});}
}
async function rejectAlternate(f,bytes){
 assert.notDeepEqual(bytes,f.original);
 const parsed=JSON.parse(bytes.toString('utf8'));
 assert.ok(verifyReceipt(f.b,parsed,f.keys.publicKey),'semantic signature still valid');
 await fs.writeFile(f.file,bytes);
 const before=f.barriers();
 await assert.rejects(f.store.lookup(f.b,f.p),/TRANSFER_RECEIPT_BYTES_MISMATCH/);
 assert.equal(f.barriers(),before);
 assert.deepEqual(await fs.readFile(f.file),bytes,'ambiguous original file not rewritten');
 await assert.rejects(f.store.persist(f.b,f.p,f.r),{code:'EEXIST'});
}
test('canonical original receipt bytes survive actual same-descriptor recovery',()=>fixture(async f=>{
 assert.deepEqual(await f.store.lookup(f.b,f.p),f.r);
 assert.equal(f.barriers(),2);
 assert.deepEqual(await fs.readFile(f.file),f.original);
}));
test('valid signed receipt with duplicate JSON member is denied before recovery barrier',()=>fixture(async f=>{
 await rejectAlternate(f,Buffer.from('{"epoch":999,'+f.original.toString('utf8').slice(1)));
}));
test('valid signed receipt with alternate whitespace and ordering is denied',()=>fixture(async f=>{
 await rejectAlternate(f,Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(f.r).reverse()),null,2)));
}));
test('valid signed receipt with lossy UTF-8 replacement is denied',()=>fixture(async f=>{
 const marker=Buffer.from('\uFFFD'),at=f.original.indexOf(marker);
 assert.ok(at>=0);
 await rejectAlternate(f,Buffer.concat([f.original.subarray(0,at),Buffer.from([0xff]),f.original.subarray(at+marker.length)]));
}));

test('recovery barrier failure preserves original bytes and does not return a receipt',()=>fixture(async f=>{f.fail();await assert.rejects(f.store.lookup(f.b,f.p),/fixture barrier failed/);assert.equal(f.barriers(),2);assert.deepEqual(await fs.readFile(f.file),f.original);}));
for(const extent of [8191,8192,8193,16384,16385])test('v1 receipt UTF-8 extent '+extent,()=>fixture(async f=>{
 assert.equal(f.original.length,extent);
 if(extent<=8192){assert.deepEqual(await f.store.lookup(f.b,f.p),f.r);assert.equal(f.barriers(),2);}
 else{
  let admissions=0;const publisher=new Publisher(f.b.targetDeviceId,{admit:async()=>{admissions++;throw Error('unexpected effect');},resolveProtectedPaths:async()=>{throw Error('unexpected path');},flushDirectory:async()=>{throw Error('unexpected flush');},signFinal:async()=>{throw Error('unexpected sign');},persistFinalReceipt:async()=>{throw Error('unexpected persist');}});
  await assert.rejects(publisher.publishFenced(f.b,{epoch:1,token:'a'.repeat(64)},f.p),/TRANSFER_RECEIPT_TOO_LARGE/);assert.equal(admissions,0);
 }
},extent));
