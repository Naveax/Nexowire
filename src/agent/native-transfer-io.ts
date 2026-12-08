import {createHash} from 'node:crypto';
import {promises as fs,type BigIntStats} from 'node:fs';
import type {FileHandle} from 'node:fs/promises';

// Total file size and single-response size are separate limits. Offsets use
// exact JS safe integers; reads retain the existing bounded payload ceiling.
export const NATIVE_MAX_FILE_OFFSET=Number.MAX_SAFE_INTEGER;
export const NATIVE_MAX_READ_BYTES=16_777_216;
export const NATIVE_DEFAULT_HASH_POLICY_BYTES=4*1024**3;
const HASH_BUFFER_BYTES=1024*1024;

/** The Agent owner can provision a larger or smaller explicit I/O budget.
 * The legacy per-request default remains 64 MiB in the capability schema. */
export function nativeHashPolicy(raw=process.env.NEXOWIRE_NATIVE_FILE_HASH_MAX_BYTES):number{
  if(raw===undefined)return NATIVE_DEFAULT_HASH_POLICY_BYTES;
  if(!/^[1-9][0-9]*$/.test(raw))throw Error('Invalid native file hash policy.');
  const limit=Number(raw);
  if(!Number.isSafeInteger(limit)||limit<1)throw Error('Invalid native file hash policy.');
  return limit;
}
function sameRegular(a:BigIntStats,b:BigIntStats):boolean{
  return a.isFile()&&b.isFile()&&a.dev===b.dev&&a.ino===b.ino&&
    a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
}
async function pinned<T>(target:string,run:(file:FileHandle,size:number,stat:BigIntStats)=>Promise<T>):Promise<T>{
  const before=await fs.lstat(target,{bigint:true});
  if(!before.isFile())throw Error('Requested path is not a regular file.');
  const file=await fs.open(target,'r');
  try{
    const opened=await file.stat({bigint:true});
    if(!sameRegular(before,opened))throw Error('File changed between validation and open.');
    if(opened.size<0n||opened.size>BigInt(NATIVE_MAX_FILE_OFFSET))throw Error('File size exceeds exact offset representation.');
    const result=await run(file,Number(opened.size),opened);
    const after=await file.stat({bigint:true});
    const current=await fs.lstat(target,{bigint:true});
    if(!sameRegular(opened,after)||!sameRegular(opened,current))throw Error('File changed during pinned read.');
    return result;
  }finally{await file.close();}
}
/** Borrowed read-only receiver view. The authenticated native owner must
 * supply the actual adopted descriptor in this receiving process; a numeric
 * HANDLE/FD, path or structural type match is not custody. No close or write
 * capability is required or used by the held reader. */
export interface BorrowedTransferRead {
  stat(options:{bigint:true}):Promise<BigIntStats>;
  read(buffer:Buffer,offset:number,length:number,position:number):Promise<{bytesRead:number}>;
}
async function fill(file:BorrowedTransferRead,buffer:Buffer,offset:number,length:number,signal?:AbortSignal):Promise<void>{
  let done=0;
  while(done<length){
    signal?.throwIfAborted();
    const result=await file.read(buffer,done,length-done,offset+done);
    signal?.throwIfAborted();
    if(!Number.isSafeInteger(result.bytesRead)||result.bytesRead<=0||result.bytesRead>length-done)throw Error('File truncated during bounded read.');
    done+=result.bytesRead;
  }
}

/** Full reads remain size-capped. A range may address a large ordinary file
 * but never allocates beyond the requested, existing per-response limit. */
export async function readNativeTransferRange(target:string,offset:number|undefined,maxBytes:number){
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>NATIVE_MAX_READ_BYTES)
    throw Error('Invalid bounded read max_bytes.');
  if(offset!==undefined&&(!Number.isSafeInteger(offset)||offset<0))throw Error('Invalid read offset.');
  return pinned(target,async(file,size)=>{
    if(offset===undefined&&size>maxBytes)throw Error(`File size ${size} exceeds max_bytes ${maxBytes}.`);
    const start=offset??0;
    if(start>size)throw Error('Read offset exceeds file size.');
    const length=Math.min(maxBytes,size-start);
    const content=Buffer.alloc(length);
    await fill(file,content,start,length);
    return {size,offsetBytes:start,bytesRead:length,content};
  });
}

/** Hash exactly the pinned initial file size, with a bounded reusable buffer.
 * Growth, truncation, replacement and ordinary metadata changes fail closed;
 * no file is read beyond the caller's explicit and owner-provisioned budget. */
export async function hashNativeTransferFile(target:string,maxBytes:number,policyBytes=nativeHashPolicy()){
  if(!Number.isSafeInteger(policyBytes)||policyBytes<1)throw Error('Invalid native file hash policy.');
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>policyBytes)
    throw Error('Requested hash max_bytes exceeds native file hash policy.');
  return pinned(target,async(file,size,stat)=>{
    if(size>maxBytes)throw Error(`File size ${size} exceeds hash max_bytes ${maxBytes}.`);
    const hash=createHash('sha256');
    const buffer=Buffer.alloc(Math.min(HASH_BUFFER_BYTES,size));
    for(let offset=0;offset<size;){
      const length=Math.min(buffer.length,size-offset);
      await fill(file,buffer,offset,length);
      hash.update(buffer.subarray(0,length));
      offset+=length;
    }
    return {size,sha256:hash.digest('hex'),modifiedAt:new Date(Number(stat.mtimeMs)).toISOString()};
  });
}


/** Transfer-owner I/O building block, NOT an admission function. The native
 * supervisor must already own the exact live HANDLE and its exclusion scope.
 * No path reopen, no ownership transfer, no close, no effect slot/permit.
 * Node metadata is a correspondence check, not Windows HANDLE attestation. */
export type HeldTransferRead =
 Readonly<{kind:'DISCOVERY';maxHashBytes:number}>
 |Readonly<{kind:'RANGE';size:number;versionSha256:string;offset:number;length:number}>
 |Readonly<{kind:'VERIFY'|'EMPTY';size:number;versionSha256:string;sha256:string}>
 |Readonly<{kind:'RECOVERY_PREFIX';size:number;versionSha256:string;sha256:string;extent:number;pending:null|Readonly<{offset:number;length:number;sha256:string}>}>;
const heldHex=(x:unknown):x is string=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const heldSize=(x:unknown):x is number=>typeof x==='number'&&Number.isSafeInteger(x)&&x>=0;
const heldDeny=():never=>{throw Error('TRANSFER_HELD_SOURCE_DENIED');};
const heldDigest=(s:string|Buffer)=>createHash('sha256').update(s).digest('hex');
function version(s:BigIntStats){
 return heldDigest(JSON.stringify(['nexowire.transfer.held-file-version.v1',s.dev.toString(),s.ino.toString(),s.size.toString(),s.mtimeNs.toString(),s.ctimeNs.toString(),s.nlink.toString()]));
}
export async function inspectHeldTransferSource(file:BorrowedTransferRead,target:string,request:HeldTransferRead,policyBytes=nativeHashPolicy(),signal?:AbortSignal){
 signal?.throwIfAborted();
 if(!heldSize(policyBytes)||policyBytes<1||typeof target!=='string'||!target||typeof file?.stat!=='function'||typeof file.read!=='function')return heldDeny();
 // Snapshot the exact request, including its pending range, before the first
 // await. The authenticated operation must not drift during a delayed stat.
 if(!request||typeof request!=='object'||Array.isArray(request))return heldDeny();
 const req=Object.freeze({...request,...(request.kind==='RECOVERY_PREFIX'?{pending:request.pending&&Object.freeze({...request.pending})}:{})}) as HeldTransferRead;
 // Owner retains the actual namespace exclusion. A realpath comparison is
 // additional defense only; never infer live custody from successful stat.
 const checkPath=async(s:BigIntStats)=>{
  const current=await fs.lstat(target,{bigint:true}),resolved=await fs.realpath(target);
  if(!sameRegular(s,current)||s.nlink!==1n||current.nlink!==1n||
    (process.platform==='win32'?resolved.toLowerCase()!==target.toLowerCase():resolved!==target))return heldDeny();
 };
 const initial=await file.stat({bigint:true});
 if(!initial.isFile()||initial.size<0n||initial.size>BigInt(policyBytes)||initial.nlink!==1n)return heldDeny();
 await checkPath(initial);
 const size=Number(initial.size),v=version(initial);
 const keys=(expected:readonly string[])=>{if(Object.keys(req).length!==expected.length||!expected.every(k=>Object.hasOwn(req,k)))heldDeny();};
 if(req.kind==='DISCOVERY'){
  keys(['kind','maxHashBytes']);
  if(!heldSize(req.maxHashBytes)||req.maxHashBytes<1||req.maxHashBytes>policyBytes||size>req.maxHashBytes)return heldDeny();
 }else if(req.size!==size||req.versionSha256!==v)return heldDeny();
 let result:Readonly<{kind:HeldTransferRead['kind'];size:number;versionSha256:string;offset:number;length:number;sha256:string;prefixSha256:string|null;pendingSha256:string|null;content?:Buffer}>;
 if(req.kind==='RANGE'){
  keys(['kind','size','versionSha256','offset','length']);
  if(!heldSize(req.offset)||!heldSize(req.length)||req.length<1||req.length>65536||req.offset>size||req.length>size-req.offset)return heldDeny();
  const bytes=Buffer.alloc(req.length);await fill(file,bytes,req.offset,req.length,signal);
  result={kind:req.kind,size,versionSha256:v,offset:req.offset,length:req.length,sha256:heldDigest(bytes),prefixSha256:null,pendingSha256:null,content:bytes};
 }else{
  if(req.kind==='VERIFY'||req.kind==='EMPTY'){
   keys(['kind','size','versionSha256','sha256']);
   if(!heldHex(req.sha256)||req.kind==='EMPTY'&&(size!==0||req.sha256!==heldDigest('')))return heldDeny();
  }else if(req.kind==='RECOVERY_PREFIX'){
   keys(['kind','size','versionSha256','sha256','extent','pending']);
   if(!heldHex(req.sha256)||!heldSize(req.extent)||req.extent>size)return heldDeny();
   const p=req.pending;
   if(p!==null&&(!p||Object.keys(p).length!==3||!heldSize(p.offset)||!heldSize(p.length)||p.length>65536||p.offset>req.extent||p.length!==req.extent-p.offset||
       !heldHex(p.sha256)||p.length===0&&(size!==0||p.offset!==0||p.sha256!==heldDigest(''))))return heldDeny();
  }else if(req.kind!=='DISCOVERY')return heldDeny();
  const hash=createHash('sha256'),prefix=createHash('sha256'),pending=createHash('sha256'),buf=Buffer.alloc(Math.min(HASH_BUFFER_BYTES,size));
  for(let at=0;at<size;){
   signal?.throwIfAborted();
   const n=Math.min(buf.length,size-at);await fill(file,buf,at,n,signal);hash.update(buf.subarray(0,n));
   if(req.kind==='RECOVERY_PREFIX'){
    const pn=Math.max(0,Math.min(n,req.extent-at));if(pn)prefix.update(buf.subarray(0,pn));
    if(req.pending){const lo=Math.max(at,req.pending.offset),hi=Math.min(at+n,req.pending.offset+req.pending.length);if(hi>lo)pending.update(buf.subarray(lo-at,hi-at));}
   }
   at+=n;
  }
  const sha256=hash.digest('hex'),prefixSha256=req.kind==='RECOVERY_PREFIX'?prefix.digest('hex'):null,pendingSha256=req.kind==='RECOVERY_PREFIX'&&req.pending?pending.digest('hex'):null;
  if(req.kind!=='DISCOVERY'&&sha256!==req.sha256||req.kind==='RECOVERY_PREFIX'&&req.pending&&pendingSha256!==req.pending.sha256)return heldDeny();
  result={kind:req.kind,size,versionSha256:v,offset:0,length:size,sha256,prefixSha256,pendingSha256};
 }
 signal?.throwIfAborted();
 const after=await file.stat({bigint:true});
 if(!sameRegular(initial,after)||version(after)!==v)return heldDeny();
 await checkPath(after);signal?.throwIfAborted();
 return Object.freeze(result);
}

/** Existing TARGET stage readback, not a stage creator or publisher. The
 * native namespace owner supplies the already-held stage and retains it
 * through authenticated signing/finish. Node version is NOT the native
 * stage identity; never substitute it for the original stage identity.
 * No path reopen, close, flush, receipt creation or authorization. */
export async function inspectHeldTransferTargetStage(file:BorrowedTransferRead,stage:string,
 expected:Readonly<{extent:number;sha256:string}>,policyBytes=nativeHashPolicy(),signal?:AbortSignal){
 signal?.throwIfAborted();
 if(!expected||typeof expected!=='object'||Array.isArray(expected))return heldDeny();
 const e=Object.freeze({...expected});
 if(Object.keys(e).length!==2||!Object.hasOwn(e,'extent')||!Object.hasOwn(e,'sha256')||
    !heldSize(policyBytes)||policyBytes<1||!heldSize(e.extent)||e.extent>policyBytes||!heldHex(e.sha256)||
    e.extent===0&&e.sha256!==heldDigest(''))return heldDeny();
 const result=await inspectHeldTransferSource(file,stage,{kind:'DISCOVERY',maxHashBytes:Math.max(1,e.extent)},policyBytes,signal);
 if(result.size!==e.extent||result.sha256!==e.sha256)return heldDeny();
 signal?.throwIfAborted();
 return Object.freeze({status:'TRANSFER_HELD_STAGE_READBACK_ONLY' as const,extent:result.size,sha256:result.sha256,
   fileVersionSha256:result.versionSha256,nativeCustodyVerified:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
}
