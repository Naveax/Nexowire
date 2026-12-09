// Actual Node FS operations on the receiving CRT descriptor. LAB only.
import {createRequire} from 'node:module';
import {fstat,read} from 'node:fs';
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {inspectHeldTransferSource,inspectHeldTransferTargetStage} from './native-transfer-io.mts';
const native=createRequire(import.meta.url)('./receiver.node');
const role=process.argv[2];
if(role!=='source'&&role!=='target')throw Error('role');
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
const input=lines[Symbol.asyncIterator]();
const next=async()=>{const v=await input.next();if(v.done)throw Error('host EOF');return v.value;};
const locator=await next();if(!/^[1-9][0-9]{0,19}$/.test(locator))throw Error('locator');
const fd=native.adopt(BigInt(locator));
const borrowed=Object.freeze({
  stat:options=>new Promise((resolve,reject)=>fstat(fd,options,(e,s)=>e?reject(e):resolve(s))),
  read:(buffer,offset,length,position)=>new Promise((resolve,reject)=>read(fd,buffer,offset,length,position,(e,n)=>e?reject(e):resolve({bytesRead:n})))
});
const digest=s=>createHash('sha256').update(s).digest('hex');
const path=fileURLToPath(new URL(role==='source'?'./receiver-data/source.bin':'./receiver-data/stage.part',import.meta.url));
if(role==='source'){
  const r=await inspectHeldTransferSource(borrowed,path,{kind:'DISCOVERY',maxHashBytes:6});
  if(r.size!==6||r.sha256!==digest('abcdef'))throw Error('source discovery');
  const range=await inspectHeldTransferSource(borrowed,path,{kind:'RANGE',size:6,versionSha256:r.versionSha256,offset:1,length:3});
  if(range.content.toString('ascii')!=='bcd'||range.sha256!==digest('bcd'))throw Error('source range');
  console.log('SOURCE_READBACK_ONLY');
}else{
  const r=await inspectHeldTransferTargetStage(borrowed,path,{extent:0,sha256:digest('')});
  if(r.extent!==0||r.nativeCustodyVerified!==false||r.effectAuthorized!==false||r.settlementAuthorized!==false)throw Error('target readback');
  console.log('TARGET_READBACK_ONLY');
}
if(await next()!=='CLOSE')throw Error('close');
native.release();
lines.close();
process.stdin.destroy();
