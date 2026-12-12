'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os');
const {createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto');
let Store,signingBytes,verifyReceipt;
test.before(async()=>{
 ({ProtectedTransferReceiptStore:Store}=await import('../../src/agent/protected-transfer-receipt-store.ts'));
 ({finalTransferSigningBytes:signingBytes,verifyNativeTransferReceipt:verifyReceipt}=await import('../../src/agent/native-transfer-publisher.ts'));
});
async function fixture(fn){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-byte-correspondence-'));
 try{
  const keys=generateKeyPairSync('ed25519'),id=randomUUID(),targetPath=path.join(dir,'target-\uFFFD');
  const b=Object.freeze({ownerId:randomUUID(),projectId:'byte-correspondence',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id,sourcePath:path.join(dir,'source'),targetPath,stagePath:targetPath+'.nexowire-upload-'+id+'.part',size:0,sha256:createHash('sha256').update('').digest('hex')});
  const p=Object.freeze({kind:'publish',requestId:randomUUID(),epoch:1,offset:0,length:0,sha256:b.sha256,dispatched:true});
  const fields={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
  const r=Object.freeze({...fields,proof:sign(null,signingBytes(b,fields),keys.privateKey).toString('base64url')});
  let barriers=0;
  const store=new Store(dir,keys.publicKey,async root=>{barriers++;const fd=await fs.open(root,'r');try{await fd.sync();}finally{await fd.close();}});
  const file=path.join(dir,p.requestId+'.json');
  await store.persist(b,p,r);
  const original=await fs.readFile(file);
  assert.deepEqual(original,Buffer.from(JSON.stringify(r),'utf8'));
  await fn({store,b,p,r,file,original,keys,barriers:()=>barriers});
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
