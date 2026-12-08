'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs/promises'),os=require('node:os'),path=require('node:path');
const sha=x=>require('node:crypto').createHash('sha256').update(x).digest('hex');
let io;test.before(async()=>{io=await import('../../src/agent/native-transfer-io.ts');});
async function fixture(fn){const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-held-delta-'));try{await fn(dir);}finally{await fs.rm(dir,{recursive:true,force:true});}}
async function held(dir,bytes,fn){const p=path.join(dir,'stage.bin');await fs.writeFile(p,bytes);const fd=await fs.open(p,'r');try{await fn(fd,p);}finally{await fd.close();}}
test('source range request cannot change during first async stat',()=>fixture(dir=>held(dir,Buffer.from('abcdef'),async(fd,p)=>{
 const d=await io.inspectHeldTransferSource(fd,p,{kind:'DISCOVERY',maxHashBytes:6},6);
 const req={kind:'RANGE',size:6,versionSha256:d.versionSha256,offset:0,length:2};
 let changed=false;
 const view={stat:async(...args)=>{if(!changed){changed=true;req.offset=4;}return fd.stat(...args);},read:fd.read.bind(fd)};
 const v=await io.inspectHeldTransferSource(view,p,req,6);
 assert.equal(changed,true);assert.equal(v.offset,0);assert.equal(v.sha256,sha('ab'));assert.deepEqual(v.content,Buffer.from('ab'));
 assert.equal((await fd.stat()).size,6);
})));
test('recovery pending snapshot survives caller mutation; original hash drift denied',()=>fixture(dir=>held(dir,Buffer.from('abcdef'),async(fd,p)=>{
 const d=await io.inspectHeldTransferSource(fd,p,{kind:'DISCOVERY',maxHashBytes:6},6);
 const req={kind:'RECOVERY_PREFIX',size:6,versionSha256:d.versionSha256,sha256:d.sha256,extent:4,pending:{offset:2,length:2,sha256:sha('cd')}};
 let changed=false;
 const view={stat:async(...args)=>{if(!changed){changed=true;req.pending.sha256=sha('xx');}return fd.stat(...args);},read:fd.read.bind(fd)};
 const v=await io.inspectHeldTransferSource(view,p,req,6);
 assert.equal(v.prefixSha256,sha('abcd'));assert.equal(v.pendingSha256,sha('cd'));assert.equal(v.content,undefined);
 await assert.rejects(io.inspectHeldTransferSource(fd,p,req,6),/TRANSFER_HELD_SOURCE_DENIED/);
})));
test('abort during short read stops additional reads and never closes owner descriptor',()=>fixture(dir=>held(dir,Buffer.from('abcdef'),async(fd,p)=>{
 const d=await io.inspectHeldTransferSource(fd,p,{kind:'DISCOVERY',maxHashBytes:6},6),abort=new AbortController();let reads=0;
 const view={stat:fd.stat.bind(fd),read:async(buf,off,len,pos)=>{reads++;const v=await fd.read(buf,off,Math.min(1,len),pos);abort.abort();return v;}};
 await assert.rejects(io.inspectHeldTransferSource(view,p,{kind:'RANGE',size:6,versionSha256:d.versionSha256,offset:0,length:6},6,abort.signal),{name:'AbortError'});
 assert.equal(reads,1);assert.equal((await fd.stat()).size,6);
})));
test('target stage readback exact extent/hash, empty, hardlink, replacement and no authorization',()=>fixture(async dir=>{
 await held(dir,Buffer.from('abcdef'),async(fd,p)=>{
  const e={extent:6,sha256:sha('abcdef')},v=await io.inspectHeldTransferTargetStage(fd,p,e,6);
  assert.equal(v.status,'TRANSFER_HELD_STAGE_READBACK_ONLY');assert.equal(v.extent,6);assert.equal(v.sha256,e.sha256);
  assert.match(v.fileVersionSha256,/^[a-f0-9]{64}$/);assert.equal(v.stageIdentitySha256,undefined);
  for(const k of ['nativeCustodyVerified','effectAuthorized','settlementAuthorized'])assert.equal(v[k],false);
  for(const x of [{...e,extent:5},{...e,extent:7},{...e,sha256:sha('bad')},{...e,stageIdentitySha256:sha('caller')}])await assert.rejects(io.inspectHeldTransferTargetStage(fd,p,x,8),/TRANSFER_HELD_SOURCE_DENIED/);
  await fs.link(p,p+'.alias');await assert.rejects(io.inspectHeldTransferTargetStage(fd,p,e,6));await fs.unlink(p+'.alias');
  await fs.rename(p,p+'.original');await fs.writeFile(p,'abcdef');await assert.rejects(io.inspectHeldTransferTargetStage(fd,p,e,6));
  assert.equal((await fd.stat()).size,6);
 });
 await held(dir,Buffer.alloc(0),async(fd,p)=>{
  const v=await io.inspectHeldTransferTargetStage(fd,p,{extent:0,sha256:sha('')},1);assert.equal(v.extent,0);
  await assert.rejects(io.inspectHeldTransferSource(fd,p,{kind:'RANGE',size:0,versionSha256:v.fileVersionSha256,offset:0,length:0},1));
 });
}));
test('4 GiB logical sparse source streaming and exact policy boundary; no physical disk claim',()=>fixture(async dir=>{
 const p=path.join(dir,'sparse.bin'),limit=4*1024**3;
 assert.equal(io.NATIVE_DEFAULT_HASH_POLICY_BYTES,limit);assert.equal(io.nativeHashPolicy(undefined),limit);
 const owner=await fs.open(p,'wx+');try{
  await owner.truncate(limit);const s=await owner.stat({bigint:true});
  assert.equal(s.size,BigInt(limit));assert.ok(s.blocks*512n<1024n*1024n,'fixture must be sparse');
  let maxRead=0,total=0;
  const view={stat:owner.stat.bind(owner),read:async(buf,off,len,pos)=>{maxRead=Math.max(maxRead,len);const v=await owner.read(buf,off,len,pos);total+=v.bytesRead;return v;}};
  const d=await io.inspectHeldTransferSource(view,p,{kind:'DISCOVERY',maxHashBytes:limit},limit);
  assert.equal(d.size,limit);assert.equal(d.sha256,'8479e43911dc45e89f934fe48d01297e16f51d17aa561d4d1c216b1ae0fcddca');
  assert.equal(total,limit);assert.ok(maxRead<=1024*1024);
  const q=await io.inspectHeldTransferSource(owner,p,{kind:'RANGE',size:limit,versionSha256:d.versionSha256,offset:limit-64,length:64},limit);
  assert.deepEqual(q.content,Buffer.alloc(64));
  await assert.rejects(io.inspectHeldTransferSource(owner,p,{kind:'DISCOVERY',maxHashBytes:limit-1},limit),/TRANSFER_HELD_SOURCE_DENIED/);
  await owner.truncate(limit+1);
  await assert.rejects(io.inspectHeldTransferSource(owner,p,{kind:'DISCOVERY',maxHashBytes:limit},limit),/TRANSFER_HELD_SOURCE_DENIED/);
  assert.equal((await owner.stat()).size,limit+1);
  console.log('NX07_SPARSE_LOGICAL_4GIB_PASS maxRead='+maxRead+' total='+total+' allocatedBytes='+String(s.blocks*512n));
 }finally{await owner.close();}
}));
