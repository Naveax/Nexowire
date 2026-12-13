import {assertRecoveryRuntimeClock,type RuntimeClock} from '../security/recovery-runtime-clock.js';
import {VerifiedOriginalReceiptHostSession,type OriginalReceiptSessionEnrollment,type OriginalReceiptAuthenticatedExchange} from './original-receipt-host-session.js';
import {assertTransferReceiptBytesV1} from './transfer-receipt-cap.js';
import {fstat,read,write,fsync,type BigIntStats} from 'node:fs';
import type {LargeTransferBinding,LargeTransferIntent,LargeTransferFinalReceipt} from '../mcp/durable-large-transfer.js';

export interface OriginalWriterIdentity {
  readonly handle:bigint; readonly pid:number; readonly creation100ns:bigint; readonly session:number;
  readonly volumeSerial:bigint; readonly fileId:string;
}
/** Private, signed-runtime-enrolled addon exports. Never load a path supplied
 * by a request, env or this module. The existing bootstrap owns module trust. */
export interface NativeOriginalReceiptWriter {
  create(file:string):{fd:number;handle:bigint;pid:number;creation100ns:bigint;session:number;volumeSerial:bigint;fileId:Buffer};
  assertLive():void;
  closeAfterFinish():void;
}
/** Existing authenticated producer session, NOT a new wire protocol. Each
 * promise may resolve only on independently verified original-operation ACK.
 * Capture: AI01 nx_host_receipt_writer_capture; adopt: same owner pending
 * slot and nx_host_receipt_writer_adopt; finish: authenticated settlement
 * continuation + nx_host_transfer_stage_finish. Never map status to ACK. */
export interface OriginalReceiptHostSession {
  capture(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,identity:OriginalWriterIdentity):Promise<void>;
  adopt(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,identity:OriginalWriterIdentity,receipt:Readonly<LargeTransferFinalReceipt>,extent:number,sha256:string):Promise<void>;
  finish(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,identity:OriginalWriterIdentity,sha256:string):Promise<void>;
}
/** One receiver / original operation. Failure is sticky and keeps the
 * native CRT slot and guard; there is no finally-close or automatic retry.
 * The host owns the original process/Job even if capture response is lost. */
export class OriginalReceiptWriter {
  #phase:'empty'|'reserved'|'pending'|'captured'|'adopted'|'finished'|'unknown'='empty';
  #identity?:OriginalWriterIdentity;
  #binding?:Readonly<LargeTransferBinding>;
  #intent?:Readonly<LargeTransferIntent>;
  #sha?:string;
  readonly #native:NativeOriginalReceiptWriter;
  readonly #host:OriginalReceiptHostSession;
  readonly #notifyUnknown?:()=>void;
  constructor(native:NativeOriginalReceiptWriter,host:OriginalReceiptHostSession,notifyUnknown?:()=>void){
    if(process.platform!=='win32'||!native||!(host instanceof VerifiedOriginalReceiptHostSession)||Object.getPrototypeOf(host)!==VerifiedOriginalReceiptHostSession.prototype||typeof native.create!=='function'||typeof native.assertLive!=='function'||typeof native.closeAfterFinish!=='function'||typeof host.capture!=='function'||typeof host.adopt!=='function'||typeof host.finish!=='function')throw Error('TRANSFER_ORIGINAL_WRITER_REQUIRED');
    this.#native=Object.freeze({create:native.create.bind(native),assertLive:native.assertLive.bind(native),closeAfterFinish:native.closeAfterFinish.bind(native)});
    const verified=VerifiedOriginalReceiptHostSession.prototype;
    this.#host=Object.freeze({capture:verified.capture.bind(host),adopt:verified.adopt.bind(host),finish:verified.finish.bind(host)});
    this.#notifyUnknown=notifyUnknown;
    Object.freeze(this);
  }
  async open(file:string,b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>){
    if(this.#phase!=='reserved'||!this.#matches(b,p)||!Object.isFrozen(b)||!Object.isFrozen(p))throw Error('TRANSFER_ORIGINAL_WRITER_REPLAY');
    this.#phase='pending';
    try{
      const raw=this.#native.create(file);
      if(!Number.isSafeInteger(raw.fd)||raw.fd<0||raw.pid!==process.pid||typeof raw.handle!=='bigint'||raw.handle<=0n||typeof raw.creation100ns!=='bigint'||raw.creation100ns<=0n||!Number.isSafeInteger(raw.session)||raw.session<0||typeof raw.volumeSerial!=='bigint'||!Buffer.isBuffer(raw.fileId)||raw.fileId.length!==16)throw Error('TRANSFER_ORIGINAL_WRITER_IDENTITY_DENIED');
      const fd=raw.fd,identity=Object.freeze({handle:raw.handle,pid:raw.pid,creation100ns:raw.creation100ns,session:raw.session,volumeSerial:raw.volumeSerial,fileId:raw.fileId.toString('hex')});
      this.#identity=identity;this.#native.assertLive();
      await this.#host.capture(b,p,identity);if(this.#phase!=='pending')throw Error('TRANSFER_ORIGINAL_WRITER_NOT_LIVE');this.#native.assertLive();this.#phase='captured';
      const live=()=>{if(this.#phase!=='captured')throw Error('TRANSFER_ORIGINAL_WRITER_NOT_LIVE');this.#native.assertLive();};
      return Object.freeze({
        stat:async(_options:{bigint:true}):Promise<BigIntStats>=>{live();const s=await new Promise<BigIntStats>((ok,no)=>fstat(fd,{bigint:true},(e,v)=>e?no(e):ok(v)));live();return s;},
        writeFile:async(data:Buffer)=>{for(let at=0;at<data.length;){live();const n=await new Promise<number>((ok,no)=>write(fd,data,at,data.length-at,at,(e,v)=>e?no(e):ok(v)));live();if(!Number.isSafeInteger(n)||n<=0||n>data.length-at)throw Error('TRANSFER_ORIGINAL_WRITER_SHORT_WRITE');at+=n;}},
        sync:async()=>{live();await new Promise<void>((ok,no)=>fsync(fd,e=>e?no(e):ok()));live();},
        read:async(buffer:Buffer,offset:number,length:number,position:number)=>{live();const n=await new Promise<number>((ok,no)=>read(fd,buffer,offset,length,position,(e,v)=>e?no(e):ok(v)));live();return {bytesRead:n};}
      });
    }catch(e){this.quarantine();throw e;}
  }
  quarantine(){
    if(this.#phase==='finished'||this.#phase==='unknown')return;
    this.#phase='unknown';
    try{this.#notifyUnknown?.();}catch{/* retain original; never close or retry */}
  }
  async adopt(r:Readonly<LargeTransferFinalReceipt>,extent:number,sha256:string){
    if(this.#phase!=='captured'||!this.#binding||!this.#intent||!this.#identity||!Object.isFrozen(r)||!/^[a-f0-9]{64}$/.test(sha256))throw Error('TRANSFER_ORIGINAL_WRITER_ADOPTION_DENIED');
    try{
      assertTransferReceiptBytesV1(Buffer.from(JSON.stringify(r),'utf8'),extent,sha256);
    }catch(e){this.quarantine();throw e;}
    this.#phase='pending';
    try{this.#native.assertLive();await this.#host.adopt(this.#binding,this.#intent,this.#identity,r,extent,sha256);if(this.#phase!=='pending')throw Error('TRANSFER_ORIGINAL_WRITER_NOT_LIVE');this.#native.assertLive();this.#sha=sha256;this.#phase='adopted';}
    catch(e){this.quarantine();throw e;}
  }
  /** Exact original scalar operation, never merely the current request ID. */
  #matches(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>){
    const x=this.#binding,y=this.#intent;
    return !!x&&!!y&&(['ownerId','projectId','sourceDeviceId','targetDeviceId','id','sourcePath','targetPath','stagePath','size','sha256'] as const).every(k=>x[k]===b[k])&&
      (['kind','requestId','epoch','offset','length','sha256','dispatched'] as const).every(k=>y[k]===p[k]);
  }
  /** Reserve synchronously before the protected authority callback can run.
   * This prevents a concurrent publication from reusing this receiver. The
   * actual operation/claim authority remains the independent native owner. */
  reservePublication(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>){
    this.assertReady();
    if(!Object.isFrozen(b)||!Object.isFrozen(p)||p.kind!=='publish'||p.dispatched!==true||p.offset!==b.size||p.length!==0||p.sha256!==b.sha256)throw Error('TRANSFER_ORIGINAL_WRITER_RESERVATION_DENIED');
    this.#binding=b;this.#intent=p;this.#phase='reserved';
  }
  assertReady(){if(this.#phase!=='empty')throw Error('TRANSFER_ORIGINAL_WRITER_NOT_READY');}
  assertFinished(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>){
    if(this.#phase!=='finished'||!this.#matches(b,p))throw Error('TRANSFER_ORIGINAL_WRITER_FINISH_UNCONFIRMED');
  }
  /** Called by the existing admitted effect owner ONLY after its durable
   * settlement continuation, not by receipt persistence. Host finish itself
   * still verifies the original remote slot; close only AFTER its ACK. */
  async finish(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>){
    if(!this.#matches(b,p)||this.#phase!=='adopted'||!this.#binding||!this.#intent||!this.#identity||!this.#sha)throw Error('TRANSFER_ORIGINAL_WRITER_FINISH_DENIED');
    this.#phase='pending';
    try{this.#native.assertLive();await this.#host.finish(this.#binding,this.#intent,this.#identity,this.#sha);if(this.#phase!=='pending')throw Error('TRANSFER_ORIGINAL_WRITER_NOT_LIVE');this.#native.assertLive();this.#native.closeAfterFinish();this.#phase='finished';}
    catch(e){this.quarantine();throw e;}
  }
}

/** Protected bootstrap only: exact AI01 verifier, not arbitrary void callbacks.
 * Enrollment and the native addon must come from the independently verified
 * installed runtime/owner. No automatic loading or transport provisioning. */
const protectedWriters=new WeakSet<OriginalReceiptWriter>();
export function createVerifiedOriginalReceiptWriter(native:NativeOriginalReceiptWriter,enrollment:OriginalReceiptSessionEnrollment,transport:OriginalReceiptAuthenticatedExchange,clock:RuntimeClock):OriginalReceiptWriter{
  const verifiedClock=assertRecoveryRuntimeClock(clock);
  const writer=new OriginalReceiptWriter(native,new VerifiedOriginalReceiptHostSession(enrollment,transport,verifiedClock),transport.invalidate.bind(transport));
  protectedWriters.add(writer);return writer;
}
export function assertProtectedOriginalReceiptWriter(writer:OriginalReceiptWriter):void{
  if(!protectedWriters.has(writer))throw Error('TRANSFER_ORIGINAL_WRITER_CLOCK_ENROLLMENT_REQUIRED');
}
