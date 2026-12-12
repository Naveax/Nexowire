import {createHash,createPublicKey,randomBytes,verify} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {evidenceClock,type RuntimeClock} from '../security/recovery-runtime-clock.js';
import {assertTransferReceiptExtentV1,assertTransferReceiptBytesV1,TRANSFER_RECEIPT_CAP_V1} from './transfer-receipt-cap.js';
import type {LargeTransferBinding,LargeTransferIntent,LargeTransferFinalReceipt} from '../mcp/durable-large-transfer.js';
import type {OriginalReceiptHostSession,OriginalWriterIdentity} from './original-receipt-writer.js';

/** Private protected producer contract. This is not a new transport/endpoint,
 * effect permit, witness signer or fallback. The independently enrolled
 * original producer session supplies the existing authenticated exchange. */
export const ORIGINAL_RECEIPT_CONTRACT='nexowire.transfer.original-receipt.v1';
export const ORIGINAL_RECEIPT_LIMIT=TRANSFER_RECEIPT_CAP_V1;
const deny=(code:string):never=>{throw Error(code);};
const hex=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!=='0'.repeat(64);
const sha=(v:Uint8Array)=>createHash('sha256').update(v).digest('hex');
const canonical=(v:unknown):Buffer=>Buffer.from(JSON.stringify(v,(_k,x:unknown)=>{
  if(x!==null&&typeof x==='object'&&!Array.isArray(x)){
    const o=x as Record<string,unknown>;
    return Object.fromEntries(Object.keys(o).sort().map(k=>[k,o[k]]));
  }
  return x;
}),'utf8');
function parse(raw:Buffer):Record<string,unknown>{
  if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>32768)return deny('ORIGINAL_ACK_FORMAT');
  const v:unknown=JSON.parse(raw.toString('utf8'));
  if(!v||typeof v!=='object'||Array.isArray(v)||!raw.equals(canonical(v)))return deny('ORIGINAL_ACK_FORMAT');
  return v as Record<string,unknown>;
}
function exact(o:Record<string,unknown>,keys:readonly string[]){
  if(Object.keys(o).sort().join('\0')!==[...keys].sort().join('\0'))deny('ORIGINAL_ACK_FIELDS');
}
function b64(x:unknown):Buffer{
  if(typeof x!=='string'||!x.length||! /^[A-Za-z0-9_-]+$/.test(x))return deny('ORIGINAL_ACK_ENCODING');
  const b=Buffer.from(x,'base64url');
  if(b.toString('base64url')!==x)return deny('ORIGINAL_ACK_ENCODING');
  return b;
}
function scalar(o:object,keys:readonly string[]){
  if(!Object.isFrozen(o))return deny('ORIGINAL_ACK_UNFROZEN');
  return Object.fromEntries(keys.map(k=>{
    const d=Object.getOwnPropertyDescriptor(o,k);
    if(!d||!Object.hasOwn(d,'value')||!['string','number','boolean'].includes(typeof d.value)||
       (typeof d.value==='number'&&(!Number.isSafeInteger(d.value)||d.value<0)))return deny('ORIGINAL_ACK_SCOPE');
    return [k,d.value as string|number|boolean];
  }));
}
const binding=(b:Readonly<LargeTransferBinding>)=>sha(canonical(scalar(b,['ownerId','projectId','sourceDeviceId','targetDeviceId','id','sourcePath','targetPath','stagePath','sha256','size'])));
const intent=(p:Readonly<LargeTransferIntent>)=>sha(canonical(scalar(p,['kind','requestId','sha256','epoch','offset','length','dispatched'])));
function producer(i:OriginalWriterIdentity){
  if(!Object.isFrozen(i)||typeof i.handle!=='bigint'||i.handle<=0n||i.handle>0xffffffffffffffffn||
     !Number.isSafeInteger(i.pid)||i.pid<=0||i.pid>0xffffffff||
     typeof i.creation100ns!=='bigint'||i.creation100ns<=0n||i.creation100ns>0xffffffffffffffffn||
     !Number.isSafeInteger(i.session)||i.session<0||i.session>0xffffffff||
     typeof i.volumeSerial!=='bigint'||i.volumeSerial<0n||i.volumeSerial>0xffffffffffffffffn||
     typeof i.fileId!=='string'||!/^[a-f0-9]{32}$/.test(i.fileId))return deny('ORIGINAL_ACK_PRODUCER');
  return {handle:String(i.handle),pid:i.pid,creation100ns:String(i.creation100ns),session:i.session,
    volumeSerial:String(i.volumeSerial),fileId:i.fileId};
}
/** Call before CREATE_NEW for protected composition. Storage's legacy
 * 16384-byte limit is not a negotiated admission limit. No truncation. */
export function originalReceiptV1Bytes(r:Readonly<LargeTransferFinalReceipt>):Buffer{
  const v=scalar(r,['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof']);
  const raw=Buffer.from(JSON.stringify(v),'utf8');
  assertTransferReceiptExtentV1(raw.length);
  return raw;
}
export interface OriginalReceiptAuthenticatedExchange{
  assertLive():void;
  exchange(raw:Buffer,signal:AbortSignal):Promise<Buffer>;
  invalidate():void;
}
export interface OriginalReceiptSessionEnrollment{
  readonly operationSha256:string;
  readonly sessionBinding:string;
  readonly bindingSha256:string;
  readonly intentSha256:string;
  readonly signerPublicKeyPem:string;
  readonly signerSpkiSha256:string;
}
type Step='CAPTURE'|'ADOPT'|'FINISH';

/** Existing AI07 OriginalReceiptHostSession implementation. Only a fresh,
 * exact, independently signed producer ACK resolves a promise. No status
 * response, semantic receipt hash or caller-provided bool can substitute.
 * The signer may acknowledge local original custody only, not effect or
 * native owner release. Production signer/transport provisioning external. */
export class VerifiedOriginalReceiptHostSession implements OriginalReceiptHostSession{
  #phase:0|1|2|3|'UNKNOWN'=0;
  #busy=false;
  #producerSha='';
  #extent=0;
  #bytesSha='';
  readonly #e:Readonly<OriginalReceiptSessionEnrollment>;
  readonly #key:ReturnType<typeof createPublicKey>;
  readonly #transport:OriginalReceiptAuthenticatedExchange;
  readonly #clock:ReturnType<typeof evidenceClock>;
  constructor(e:OriginalReceiptSessionEnrollment,transport:OriginalReceiptAuthenticatedExchange,clock?:RuntimeClock){
    if(!e||![e.operationSha256,e.sessionBinding,e.bindingSha256,e.intentSha256,e.signerSpkiSha256].every(hex)||
       !transport||!['assertLive','exchange','invalidate'].every(k=>typeof (transport as unknown as Record<string,unknown>)[k]==='function'))deny('ORIGINAL_ACK_ENROLLMENT');
    this.#e=Object.freeze({...e});
    /* Compatibility for old standalone V8 test callers only. Protected V9
     * composition must inject the existing independently enrolled clock. */
    this.#clock=evidenceClock(clock);
    this.#key=createPublicKey(e.signerPublicKeyPem);
    if(this.#key.asymmetricKeyType!=='ed25519'||sha(this.#key.export({type:'spki',format:'der'}))!==e.signerSpkiSha256)deny('ORIGINAL_ACK_PIN');
    this.#transport=Object.freeze({assertLive:transport.assertLive.bind(transport),exchange:transport.exchange.bind(transport),invalidate:transport.invalidate.bind(transport)});
    this.#transport.assertLive();
  }
  #isUnknown():boolean{return this.#phase==='UNKNOWN';}
  #unknown(reason='ADMISSION_DENIED'):never{
    const first=!this.#isUnknown();this.#phase='UNKNOWN';
    if(first)try{this.#transport.invalidate();}catch{}
    throw Error('ORIGINAL_ACK_UNKNOWN',{cause:reason});
  }
  async #step(step:Step,b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,i:OriginalWriterIdentity,
      extent:number,bytesSha:string){
    if(this.#busy||this.#phase!==({CAPTURE:0,ADOPT:1,FINISH:2} as const)[step])return this.#unknown();
    this.#busy=true;
    const ac=new AbortController();let timer:ReturnType<typeof setTimeout>|undefined;
    try{
      this.#transport.assertLive();
      const identity=producer(i),identitySha=sha(canonical(identity));
      if(binding(b)!==this.#e.bindingSha256||intent(p)!==this.#e.intentSha256||
         (step!=='CAPTURE'&&identitySha!==this.#producerSha)||
         (step==='CAPTURE'?(extent!==0||bytesSha!=='0'.repeat(64)):
           (!Number.isSafeInteger(extent)||extent<1||extent>ORIGINAL_RECEIPT_LIMIT||!hex(bytesSha)))||
         (step==='FINISH'&&(extent!==this.#extent||bytesSha!==this.#bytesSha)))return this.#unknown();
      const request={domain:ORIGINAL_RECEIPT_CONTRACT,step,operationSha256:this.#e.operationSha256,
        sessionBinding:this.#e.sessionBinding,bindingSha256:this.#e.bindingSha256,intentSha256:this.#e.intentSha256,
        nonce:randomBytes(32).toString('hex'),producer:identity,receiptBytes:extent,receiptBytesSha256:bytesSha,
        receiptLimit:ORIGINAL_RECEIPT_LIMIT};
      const raw=canonical(request),started=performance.now(),startClock=this.#clock.sample(),wall=startClock.wallMs;
      const reply=await Promise.race([this.#transport.exchange(Buffer.from(raw),ac.signal),new Promise<never>((_,reject)=>{
        timer=setTimeout(()=>{ac.abort();reject(Error('ORIGINAL_ACK_TIMEOUT'));},2000);
      })]);
      const env=parse(reply);exact(env,['payload','signature']);
      const payload=b64(env.payload),signature=b64(env.signature);
      if(signature.length!==64||!verify(null,payload,this.#key,signature))return this.#unknown('SIGNATURE_DENIED');
      const ack=parse(payload);exact(ack,['domain','step','operationSha256','sessionBinding','nonce','requestSha256','signerSpkiSha256',
        'receiptBytes','receiptBytesSha256','receiptLimit','status','issuedMs','expiresMs','terminalProofSha256','effectAuthorized','releaseAuthorized']);
      const fresh=this.#clock.checked(startClock),now=fresh.now,issued=ack.issuedMs,expires=ack.expiresMs;
      if(ack.domain!==request.domain||ack.step!==step||ack.operationSha256!==request.operationSha256||
         ack.sessionBinding!==request.sessionBinding||ack.nonce!==request.nonce||ack.requestSha256!==sha(raw)||
         ack.signerSpkiSha256!==this.#e.signerSpkiSha256||ack.receiptBytes!==extent||ack.receiptBytesSha256!==bytesSha||
         ack.receiptLimit!==ORIGINAL_RECEIPT_LIMIT||ack.status!=='ORIGINAL_CUSTODY_ACK'||
         ack.effectAuthorized!==false||ack.releaseAuthorized!==false||
         (step==='FINISH'?!hex(ack.terminalProofSha256):ack.terminalProofSha256!==null))return this.#unknown('ACK_BINDING_DENIED');
      if(typeof issued!=='number'||typeof expires!=='number'||!Number.isSafeInteger(issued)||!Number.isSafeInteger(expires)||
         issued<wall||issued>now||expires<=fresh.expiryNow||expires-issued>2000||now<wall||performance.now()-started>=2000||
         ac.signal.aborted||this.#isUnknown())return this.#unknown('ACK_FRESHNESS_OR_SESSION_DENIED');
      this.#transport.assertLive();
      if(this.#clock.checked(startClock).expiryNow>=expires||performance.now()-started>=2000)return this.#unknown('ACK_EXPIRED_AFTER_LIVE_CHECK');
      if(step==='CAPTURE')this.#producerSha=identitySha;
      if(step==='ADOPT'){this.#extent=extent;this.#bytesSha=bytesSha;}
      this.#phase=({CAPTURE:1,ADOPT:2,FINISH:3} as const)[step];
    }catch(error){if(error instanceof Error&&error.message==='ORIGINAL_ACK_UNKNOWN')throw error;this.#unknown('EXCHANGE_OR_FORMAT_DENIED');}finally{clearTimeout(timer);this.#busy=false;}
  }
  async capture(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,i:OriginalWriterIdentity){
    await this.#step('CAPTURE',b,p,i,0,'0'.repeat(64));
  }
  async adopt(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,i:OriginalWriterIdentity,
    r:Readonly<LargeTransferFinalReceipt>,extent:number,bytesSha:string){
    try{
      const raw=originalReceiptV1Bytes(r);
      assertTransferReceiptBytesV1(raw,extent,bytesSha);
      await this.#step('ADOPT',b,p,i,extent,bytesSha);
    }catch(error){if(error instanceof Error&&error.message==='ORIGINAL_ACK_UNKNOWN')throw error;this.#unknown('RECEIPT_BYTES_DENIED');}
  }
  async finish(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,i:OriginalWriterIdentity,bytesSha:string){
    await this.#step('FINISH',b,p,i,this.#extent,bytesSha);
  }
}
