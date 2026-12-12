import {createHash,type KeyObject} from 'node:crypto';
import {promises as fs} from 'node:fs';
import path from 'node:path';
import {assertTransferReceiptExtentV1,TRANSFER_RECEIPT_CAP_V1} from './transfer-receipt-cap.js';
import type {OriginalReceiptWriter} from './original-receipt-writer.js';
import {verifyNativeTransferReceipt} from './native-transfer-publisher.js';
import type {LargeTransferBinding,LargeTransferIntent,LargeTransferFinalReceipt} from '../mcp/durable-large-transfer.js';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const deny=(code:string):never=>{throw Error(code);};

// The direct store API is also a trust boundary. Copy only the original
// primitive data fields before validation, serialization or any await.
// Never execute accessors or retain an input object's toJSON/prototype.
function snapshotFields<T extends object>(raw:Readonly<T>,strings:readonly (keyof T)[],numbers:readonly (keyof T)[],booleans:readonly (keyof T)[]=[]):Readonly<T>{
  if(!raw||typeof raw!=='object'||Array.isArray(raw))return deny('TRANSFER_RECEIPT_INVALID');
  const copy:Record<PropertyKey,unknown>={};
  for(const [keys,kind] of [[strings,'string'],[numbers,'number'],[booleans,'boolean']] as const){
    for(const key of keys){
      const d=Object.getOwnPropertyDescriptor(raw,key);
      if(!d||!Object.hasOwn(d,'value')||typeof d.value!==kind||
         kind==='number'&&(!Number.isSafeInteger(d.value)||d.value<0))return deny('TRANSFER_RECEIPT_INVALID');
      copy[key]=d.value;
    }
  }
  return Object.freeze(copy) as Readonly<T>;
}
const bindingSnapshot=(b:Readonly<LargeTransferBinding>)=>snapshotFields(b,['ownerId','projectId','sourceDeviceId','targetDeviceId','id','sourcePath','targetPath','stagePath','sha256'],['size']);
const intentSnapshot=(p:Readonly<LargeTransferIntent>)=>snapshotFields(p,['kind','requestId','sha256'],['epoch','offset','length'],['dispatched']);
function receiptSnapshot(raw:Readonly<LargeTransferFinalReceipt>):Readonly<LargeTransferFinalReceipt>{
  const r=snapshotFields(raw,['jobId','requestId','targetDeviceId','targetPath','sha256','proof'],['epoch','size']);
  return Object.freeze({jobId:r.jobId,requestId:r.requestId,epoch:r.epoch,targetDeviceId:r.targetDeviceId,targetPath:r.targetPath,size:r.size,sha256:r.sha256,proof:r.proof});
}
function receiptFor(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,r:LargeTransferFinalReceipt,key:KeyObject){
  return p.kind==='publish'&&p.dispatched===true&&p.offset===b.size&&p.length===0&&p.sha256===b.sha256&&
    p.requestId===r.requestId&&p.epoch===r.epoch&&verifyNativeTransferReceipt(b,r,key);
}

/** Immutable receipts, original request UUID only. The caller must protect the
 * namespace for the whole operation and provide a real namespace flush. */
export class ProtectedTransferReceiptStore {
  constructor(private readonly root:string,private readonly publicKey:KeyObject,
    private readonly flush:(directory:string)=>Promise<void>,private readonly originalWriter?:OriginalReceiptWriter){
    if(!path.isAbsolute(root)||publicKey.type!=='public'||publicKey.asymmetricKeyType!=='ed25519'||typeof flush!=='function')deny('TRANSFER_RECEIPT_STORE_CONFIG_INVALID');
  }
  private file(p:Readonly<LargeTransferIntent>){if(!uuid.test(p.requestId))return deny('TRANSFER_RECEIPT_ID_INVALID');return path.join(this.root,p.requestId+'.json');}
  async persist(rawBinding:Readonly<LargeTransferBinding>,rawIntent:Readonly<LargeTransferIntent>,rawReceipt:Readonly<LargeTransferFinalReceipt>){
    const b=bindingSnapshot(rawBinding),p=intentSnapshot(rawIntent),r=receiptSnapshot(rawReceipt);
    if(!receiptFor(b,p,r,this.publicKey))deny('TRANSFER_RECEIPT_INVALID');
    // Serialize the same verified scalar snapshot, not caller-owned data.
    const file=this.file(p),data=Buffer.from(JSON.stringify(r),'utf8');
    assertTransferReceiptExtentV1(data.length);
    // Never overwrite an existing receipt or repair an ambiguous partial file.
    const local=this.originalWriter?undefined:await fs.open(file,'wx+',0o600);
    const fd=this.originalWriter?await this.originalWriter.open(file,b,p):local!;
    try{
      await fd.writeFile(data);await fd.sync();
      const opened=await fd.stat({bigint:true}),before=await fs.lstat(file,{bigint:true});
      if(!opened.isFile()||opened.nlink!==1n||opened.size!==BigInt(data.length)||!before.isFile()||
         before.dev!==opened.dev||before.ino!==opened.ino||before.nlink!==1n||before.size!==opened.size||
         before.mtimeNs!==opened.mtimeNs||before.ctimeNs!==opened.ctimeNs)deny('TRANSFER_RECEIPT_STORE_CHANGED');
      // Keep this exact descriptor through the namespace durability barrier.
      // The independent native owner must additionally keep its original
      // namespace/receipt custody through settlement and explicit finish.
      await this.flush(this.root);
      const readback=Buffer.alloc(data.length);
      for(let at=0;at<readback.length;){
        const n=await fd.read(readback,at,readback.length-at,at);
        if(!Number.isSafeInteger(n.bytesRead)||n.bytesRead<=0||n.bytesRead>readback.length-at)deny('TRANSFER_RECEIPT_STORE_CHANGED');
        at+=n.bytesRead;
      }
      const after=await fd.stat({bigint:true}),current=await fs.lstat(file,{bigint:true});
      if(!readback.equals(data))deny('TRANSFER_RECEIPT_STORE_CHANGED');
      for(const s of [after,current])if(!s.isFile()||s.dev!==opened.dev||s.ino!==opened.ino||s.nlink!==1n||s.size!==opened.size||s.mtimeNs!==opened.mtimeNs||s.ctimeNs!==opened.ctimeNs)deny('TRANSFER_RECEIPT_STORE_CHANGED');
      if(this.originalWriter)await this.originalWriter.adopt(r,data.length,createHash('sha256').update(data).digest('hex'));
    }catch(e){this.originalWriter?.quarantine();throw e;}
    finally{if(local)await local.close();}
  }
  async lookup(rawBinding:Readonly<LargeTransferBinding>,rawIntent:Readonly<LargeTransferIntent>):Promise<LargeTransferFinalReceipt|undefined>{
    const b=bindingSnapshot(rawBinding),p=intentSnapshot(rawIntent);
    const file=this.file(p);let before;
    try{before=await fs.lstat(file,{bigint:true});}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return undefined;throw e;}
    if(!before.isFile()||before.nlink!==1n||before.size<1n||before.size>BigInt(TRANSFER_RECEIPT_CAP_V1))return deny('TRANSFER_RECEIPT_STORE_CHANGED');
    const fd=await fs.open(file,'r');
    try{
      const opened=await fd.stat({bigint:true});
      if(!opened.isFile()||opened.dev!==before.dev||opened.ino!==before.ino||opened.nlink!==1n||opened.size!==before.size||
         opened.mtimeNs!==before.mtimeNs||opened.ctimeNs!==before.ctimeNs)return deny('TRANSFER_RECEIPT_STORE_CHANGED');
      const bytes=Buffer.alloc(Number(opened.size));let offset=0;
      while(offset<bytes.length){const n=await fd.read(bytes,offset,bytes.length-offset,offset);if(!Number.isSafeInteger(n.bytesRead)||n.bytesRead<=0||n.bytesRead>bytes.length-offset)return deny('TRANSFER_RECEIPT_STORE_CHANGED');offset+=n.bytesRead;}
      const after=await fd.stat({bigint:true}),current=await fs.lstat(file,{bigint:true});
      for(const s of [after,current])if(!s.isFile()||s.dev!==opened.dev||s.ino!==opened.ino||s.nlink!==1n||s.size!==opened.size||s.mtimeNs!==opened.mtimeNs||s.ctimeNs!==opened.ctimeNs)return deny('TRANSFER_RECEIPT_STORE_CHANGED');
      const raw=JSON.parse(bytes.toString('utf8')) as LargeTransferFinalReceipt;
      if(!raw||Object.keys(raw).sort().join(',')!=='epoch,jobId,proof,requestId,sha256,size,targetDeviceId,targetPath')return deny('TRANSFER_RECEIPT_INVALID');
      const r=receiptSnapshot(raw);
      if(!receiptFor(b,p,r,this.publicKey))return deny('TRANSFER_RECEIPT_INVALID');
      // The native original-writer handoff binds the persisted bytes, not
      // just the semantic signature fields. Reject alternate encodings,
      // duplicate JSON keys and lossy UTF-8 decoding before any recovery
      // durability barrier. Never normalize or rewrite an ambiguous file.
      if(!bytes.equals(Buffer.from(JSON.stringify(r),'utf8')))return deny('TRANSFER_RECEIPT_BYTES_MISMATCH');
      // A previous persist may have failed AFTER writing the signed bytes but
      // BEFORE the namespace flush. Re-establish the barrier on the SAME
      // descriptor; a successful flush of a replaced name is not proof.
      await this.flush(this.root);
      const readback=Buffer.alloc(bytes.length);
      for(let at=0;at<readback.length;){
        const n=await fd.read(readback,at,readback.length-at,at);
        if(!Number.isSafeInteger(n.bytesRead)||n.bytesRead<=0||n.bytesRead>readback.length-at)return deny('TRANSFER_RECEIPT_STORE_CHANGED');
        at+=n.bytesRead;
      }
      const final=await fd.stat({bigint:true}),named=await fs.lstat(file,{bigint:true});
      if(!readback.equals(bytes))return deny('TRANSFER_RECEIPT_STORE_CHANGED');
      for(const s of [final,named])if(!s.isFile()||s.dev!==opened.dev||s.ino!==opened.ino||s.nlink!==1n||s.size!==opened.size||s.mtimeNs!==opened.mtimeNs||s.ctimeNs!==opened.ctimeNs)return deny('TRANSFER_RECEIPT_STORE_CHANGED');
      return r;
    }finally{await fd.close();}
  }
}
