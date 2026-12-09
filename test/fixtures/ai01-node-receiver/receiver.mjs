// Actual Node FS operations on the receiver-owned descriptor. LAB only.
import {createRequire} from 'node:module';
import {fstat,read,promises as fs} from 'node:fs';
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {inspectHeldTransferSource,inspectHeldTransferTargetStage} from './native-transfer-io.mts';
let phase='LOAD';
try{
  const native=createRequire(import.meta.url)('./receiver.node');
  const role=process.argv[2];
  if(role!=='source'&&role!=='target')throw Error('role');
  const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
  const input=lines[Symbol.asyncIterator]();
  const next=async()=>{const v=await input.next();if(v.done)throw Error('host EOF');return v.value;};
  const mark=s=>{phase=s;process.stdout.write(s+'\n');};
  mark('RECEIVER_LOADED');
  phase='DELIVERY';
  const locator=await next();if(!/^[1-9][0-9]{0,19}$/.test(locator))throw Error('locator');
  phase='CRT_ADOPT';
  const {fd,shared}=native.adopt(BigInt(locator));
  native.live();
  mark(shared?'LOCAL_CRT_SHARED':'LOCAL_CRT_SEPARATE');
  mark('NODE_CRT_ADOPTED');
  const borrowed=Object.freeze({
    stat:options=>new Promise((resolve,reject)=>{
      native.live();fstat(fd,options,(e,s)=>{if(e)return reject(e);try{native.live();resolve(s);}catch(x){reject(x);}});
    }),
    read:(buffer,offset,length,position)=>new Promise((resolve,reject)=>{
      native.live();read(fd,buffer,offset,length,position,(e,n)=>{if(e)return reject(e);try{native.live();resolve({bytesRead:n});}catch(x){reject(x);}});
    })
  });
  const digest=s=>createHash('sha256').update(s).digest('hex');
  const path=fileURLToPath(new URL(role==='source'?'./receiver-data/source.bin':'./receiver-data/stage.part',import.meta.url));
  phase='NODE_FSTAT';
  const s=await borrowed.stat({bigint:true});
  if(!s.isFile()||s.nlink!==1n||s.size!==(role==='source'?6n:0n))throw Error('fstat extent/link/type');
  mark('NODE_FSTAT_PASS');
  phase='NODE_POSITIONAL_READ';
  const probe=Buffer.alloc(3);
  const n=await borrowed.read(probe,0,3,role==='source'?1:0);
  if(role==='source'?(n.bytesRead!==3||probe.toString('ascii')!=='bcd'):n.bytesRead!==0)throw Error('read content/EOF');
  mark('NODE_POSITIONAL_READ_PASS');
  phase='PATH_CORRESPONDENCE';
  // Additional read-only metadata; never open path for content or synthesize stats.
  const p=await fs.lstat(path,{bigint:true}),resolved=await fs.realpath(path);
  if(!p.isFile()||p.nlink!==1n||p.dev!==s.dev||p.ino!==s.ino||p.size!==s.size||
     p.mtimeNs!==s.mtimeNs||p.ctimeNs!==s.ctimeNs||resolved.toLowerCase()!==path.toLowerCase())
    throw Error('path correspondence '+JSON.stringify({dev:p.dev===s.dev,ino:p.ino===s.ino,size:p.size===s.size,mtime:p.mtimeNs===s.mtimeNs,ctime:p.ctimeNs===s.ctimeNs,path:resolved.toLowerCase()===path.toLowerCase()}));
  mark('NODE_PATH_CORRESPONDENCE_PASS');
  if(role==='source'){
    phase='AI07_DISCOVERY';
    const r=await inspectHeldTransferSource(borrowed,path,{kind:'DISCOVERY',maxHashBytes:6});
    if(r.size!==6||r.sha256!==digest('abcdef'))throw Error('source discovery');
    mark('AI07_DISCOVERY_PASS');
    phase='AI07_RANGE';
    const range=await inspectHeldTransferSource(borrowed,path,{kind:'RANGE',size:6,versionSha256:r.versionSha256,offset:1,length:3});
    if(range.content.toString('ascii')!=='bcd'||range.sha256!==digest('bcd'))throw Error('source range');
    mark('AI07_RANGE_PASS');
    mark('SOURCE_READBACK_ONLY');
  }else{
    phase='AI07_TARGET';
    const r=await inspectHeldTransferTargetStage(borrowed,path,{extent:0,sha256:digest('')});
    if(r.extent!==0||r.nativeCustodyVerified!==false||r.effectAuthorized!==false||r.settlementAuthorized!==false)throw Error('target readback');
    mark('AI07_TARGET_PASS');
    mark('TARGET_READBACK_ONLY');
  }
  phase='CLOSE';
  if(await next()!=='CLOSE')throw Error('close');
  native.live();native.release();
  mark('RECEIVER_CLOSED');
  lines.close();process.stdin.destroy();
}catch(e){
  process.stderr.write(('NX_LAB_RECEIVER_FAILURE phase='+phase+' code='+String(e?.code??'NONE')+' '+String(e?.stack??e)).slice(0,4096)+'\n',()=>process.exit(1));
}
