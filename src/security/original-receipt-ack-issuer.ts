import {createHash,createPublicKey,randomBytes,sign,verify,type KeyObject} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {assertRecoveryRuntimeClock,type RuntimeClock} from './recovery-runtime-clock.js';
import {ORIGINAL_RECEIPT_CONTRACT,ORIGINAL_RECEIPT_LIMIT,type OriginalReceiptSessionEnrollment} from '../agent/original-receipt-host-session.js';

/* Private review composition. No listener or signer loading. The enrolled
 * transport must authenticate the producer and retain the original native
 * owner. Independent evidence is NOT an effect or release grant. */
const deny=(s:string):never=>{throw Error(s);};
const hash=(b:Uint8Array)=>createHash('sha256').update(b).digest('hex');
const nz=(x:unknown):x is string=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&x!=='0'.repeat(64);
const zero='0'.repeat(64);
const canon=(v:unknown)=>Buffer.from(JSON.stringify(v,(_k,x:unknown)=>x&&typeof x==='object'&&!Array.isArray(x)?
  Object.fromEntries(Object.keys(x).sort().map(k=>[k,(x as Record<string,unknown>)[k]])):x),'utf8');
function exact(v:unknown,keys:readonly string[]):Record<string,unknown>{
  if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).length!==keys.length||keys.some(k=>!Object.hasOwn(v as object,k)))
    return deny('NX09_ACK_FIELDS');
  return v as Record<string,unknown>;
}
function parse(raw:Buffer){
  if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>32768)return deny('NX09_ACK_FORMAT');
  const v:unknown=JSON.parse(raw.toString('utf8'));
  if(!raw.equals(canon(v)))return deny('NX09_ACK_CANONICAL');
  return v;
}
const uint=(v:unknown,max:number,min=0):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=min&&v<=max;
const u64=(v:unknown,min=0n):v is string=>typeof v==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(v)&&BigInt(v)>=min&&BigInt(v)<=0xffffffffffffffffn;
const b64=(v:unknown)=>{
  if(typeof v!=='string'||! /^[A-Za-z0-9_-]+$/.test(v))return deny('NX09_ACK_ENCODING');
  const b=Buffer.from(v,'base64url');if(b.toString('base64url')!==v)return deny('NX09_ACK_ENCODING');return b;
};
export type ReceiptStep='CAPTURE'|'ADOPT'|'FINISH';
export type ReceiptRequest=Readonly<{
  domain:string;step:ReceiptStep;operationSha256:string;sessionBinding:string;bindingSha256:string;intentSha256:string;nonce:string;
  producer:Readonly<{handle:string;pid:number;creation100ns:string;session:number;volumeSerial:string;fileId:string}>;
  receiptBytes:number;receiptBytesSha256:string;receiptLimit:number;
}>;
export function parseOriginalReceiptRequest(raw:Buffer):ReceiptRequest{
  const q=exact(parse(raw),['domain','step','operationSha256','sessionBinding','bindingSha256','intentSha256','nonce','producer','receiptBytes','receiptBytesSha256','receiptLimit']);
  const p=exact(q.producer,['handle','pid','creation100ns','session','volumeSerial','fileId']);
  if(q.domain!==ORIGINAL_RECEIPT_CONTRACT||!['CAPTURE','ADOPT','FINISH'].includes(String(q.step))||
    ![q.operationSha256,q.sessionBinding,q.bindingSha256,q.intentSha256,q.nonce].every(nz)||q.receiptLimit!==ORIGINAL_RECEIPT_LIMIT||
    !u64(p.handle,1n)||!uint(p.pid,0xffffffff,1)||!u64(p.creation100ns,1n)||!uint(p.session,0xffffffff)||
    !u64(p.volumeSerial)||typeof p.fileId!=='string'||! /^[a-f0-9]{32}$/.test(p.fileId)||
    (q.step==='CAPTURE'?(q.receiptBytes!==0||q.receiptBytesSha256!==zero):
      (!uint(q.receiptBytes,ORIGINAL_RECEIPT_LIMIT,1)||!nz(q.receiptBytesSha256))))return deny('NX09_ACK_REQUEST');
  return Object.freeze({...q,producer:Object.freeze({...p})}) as unknown as ReceiptRequest;
}
export const ORIGINAL_RECEIPT_EVIDENCE='nexowire.transfer.original-custody-evidence.v1';
export interface ReceiptIssuerEnrollment extends OriginalReceiptSessionEnrollment{
  readonly providerPublicKeyPem:string;readonly providerSpkiSha256:string;
  readonly producerPid:number;readonly producerCreation100ns:string;readonly producerSession:number;
}
export interface OriginalReceiptAuthorityBoundary{
  assertLive():void;
  /** Independent signer must verify original operation/claim, actual
   * writer provenance and terminal continuation. No status-to-proof. */
  evidence(raw:Buffer,challenge:string,signal:AbortSignal):Promise<Buffer>;
  /** Native dispatcher must actually perform the exact retained-owner
   * action and return local correspondence only, not an authority bit. */
  dispatch(q:ReceiptRequest,requestSha256:string,terminalProofSha256:string|null,signal:AbortSignal):Promise<Readonly<{requestSha256:string;status:'LOCAL_CUSTODY_STATUS_ONLY'}>>;
  invalidate():void;
}
/* Address-stable single session owner; no public signing primitive. The
 * private caller supplies the exact enrolled independent provider + native
 * boundary. An unsigned local TRUE/status is never enough to issue ACK. */
export class OriginalReceiptAckIssuer{
  #state:0|1|2|3|'UNKNOWN'=0;#busy=false;#identity='';#extent=0;#bytes=zero;
  readonly #nonces=new Set<string>();
  readonly #e:Readonly<ReceiptIssuerEnrollment>;readonly #provider:KeyObject;readonly #signer:KeyObject;
  readonly #boundary:OriginalReceiptAuthorityBoundary;readonly #clock:RuntimeClock;
  constructor(e:ReceiptIssuerEnrollment,signer:KeyObject,boundary:OriginalReceiptAuthorityBoundary,clock:RuntimeClock){
    if(!e||![e.operationSha256,e.sessionBinding,e.bindingSha256,e.intentSha256,e.signerSpkiSha256,e.providerSpkiSha256].every(nz)||
      e.signerSpkiSha256===e.providerSpkiSha256||!uint(e.producerPid,0xffffffff,1)||!u64(e.producerCreation100ns,1n)||!uint(e.producerSession,0xffffffff)||
      !boundary||!['assertLive','evidence','dispatch','invalidate'].every(k=>typeof (boundary as unknown as Record<string,unknown>)[k]==='function'))deny('NX09_ACK_ENROLLMENT');
    this.#clock=assertRecoveryRuntimeClock(clock);this.#e=Object.freeze({...e});this.#provider=createPublicKey(e.providerPublicKeyPem);this.#signer=signer;
    if(this.#provider.asymmetricKeyType!=='ed25519'||hash(this.#provider.export({type:'spki',format:'der'}))!==e.providerSpkiSha256||
      signer.type!=='private'||signer.asymmetricKeyType!=='ed25519'||hash(createPublicKey(signer).export({type:'spki',format:'der'}))!==e.signerSpkiSha256||
      hash(createPublicKey(e.signerPublicKeyPem).export({type:'spki',format:'der'}))!==e.signerSpkiSha256)
      deny('NX09_ACK_SIGNER_PIN');
    this.#boundary=Object.freeze({assertLive:boundary.assertLive.bind(boundary),evidence:boundary.evidence.bind(boundary),dispatch:boundary.dispatch.bind(boundary),invalidate:boundary.invalidate.bind(boundary)});
    this.#boundary.assertLive();
  }
  #unknown():never{const first=this.#state!=='UNKNOWN';this.#state='UNKNOWN';if(first)try{this.#boundary.invalidate();}catch{}return deny('NX09_ACK_UNKNOWN');}
  #live(){if(this.#state==='UNKNOWN')return this.#unknown();this.#boundary.assertLive();}
  async issue(raw:Buffer,signal:AbortSignal):Promise<Buffer>{
    if(this.#busy||this.#state==='UNKNOWN'||this.#state===3)return this.#unknown();
    this.#busy=true;const started=performance.now();
    let startClock:ReturnType<RuntimeClock['sample']>;
    try{startClock=this.#clock.sample();}catch{this.#busy=false;return this.#unknown();}
    const wall=startClock.wallMs;
    const ac=new AbortController();const abort=()=>ac.abort();signal.addEventListener('abort',abort,{once:true});
    if(signal.aborted)abort();const timer=setTimeout(abort,1800);
    const check=()=>{ac.signal.throwIfAborted();this.#live();const t=this.#clock.checked(startClock);if(performance.now()-started>=1800||t.now<wall)deny('NX09_ACK_DEADLINE');return t;};
    try{
      check();const bytes=Buffer.from(raw),q=parseOriginalReceiptRequest(bytes),requestSha256=hash(bytes),identity=hash(canon(q.producer));
      if(q.step!==(['CAPTURE','ADOPT','FINISH'] as const)[this.#state]||this.#nonces.has(q.nonce)||
        q.operationSha256!==this.#e.operationSha256||q.sessionBinding!==this.#e.sessionBinding||
        q.bindingSha256!==this.#e.bindingSha256||q.intentSha256!==this.#e.intentSha256||
        q.producer.pid!==this.#e.producerPid||q.producer.creation100ns!==this.#e.producerCreation100ns||q.producer.session!==this.#e.producerSession||
        (q.step!=='CAPTURE'&&identity!==this.#identity)||
        (q.step==='FINISH'&&(q.receiptBytes!==this.#extent||q.receiptBytesSha256!==this.#bytes)))return this.#unknown();
      this.#nonces.add(q.nonce);const challenge=randomBytes(32).toString('hex');
      const proofRaw=await this.#boundary.evidence(Buffer.from(bytes),challenge,ac.signal);check();
      const env=exact(parse(proofRaw),['payload','signature']),payload=b64(env.payload),sig=b64(env.signature);
      if(sig.length!==64||!verify(null,payload,this.#provider,sig))return this.#unknown();
      const p=exact(parse(payload),['domain','step','operationSha256','sessionBinding','requestSha256','challenge','producerSha256','receiptBytes','receiptBytesSha256','issuedMs','expiresMs','terminalProofSha256','effectAuthorized','releaseAuthorized','status']);
      const fresh=check(),now=fresh.now;
      if(p.domain!==ORIGINAL_RECEIPT_EVIDENCE||p.step!==q.step||p.operationSha256!==q.operationSha256||p.sessionBinding!==q.sessionBinding||
        p.requestSha256!==requestSha256||p.challenge!==challenge||p.producerSha256!==identity||p.receiptBytes!==q.receiptBytes||
        p.receiptBytesSha256!==q.receiptBytesSha256||p.effectAuthorized!==false||p.releaseAuthorized!==false||p.status!=='ORIGINAL_CUSTODY_EVIDENCE'||
        !uint(p.issuedMs,Number.MAX_SAFE_INTEGER)||!uint(p.expiresMs,Number.MAX_SAFE_INTEGER)||p.issuedMs<wall||p.issuedMs>now||p.expiresMs<=fresh.expiryNow||
        p.expiresMs-p.issuedMs>1800||(q.step==='FINISH'?!nz(p.terminalProofSha256):p.terminalProofSha256!==null))return this.#unknown();
      const terminal=q.step==='FINISH'?String(p.terminalProofSha256):null;
      const native=await this.#boundary.dispatch(q,requestSha256,terminal,ac.signal);check();
      if(!native||native.status!=='LOCAL_CUSTODY_STATUS_ONLY'||native.requestSha256!==requestSha256||check().expiryNow>=p.expiresMs)return this.#unknown();
      const issuedMs=check().now,expiresMs=Math.min(issuedMs+1500,p.expiresMs);
      if(expiresMs<=issuedMs)return this.#unknown();
      const ack=canon({domain:q.domain,step:q.step,operationSha256:q.operationSha256,sessionBinding:q.sessionBinding,nonce:q.nonce,
        requestSha256,signerSpkiSha256:this.#e.signerSpkiSha256,receiptBytes:q.receiptBytes,receiptBytesSha256:q.receiptBytesSha256,
        receiptLimit:q.receiptLimit,status:'ORIGINAL_CUSTODY_ACK',issuedMs,expiresMs,terminalProofSha256:terminal,effectAuthorized:false,releaseAuthorized:false});
      const out=canon({payload:ack.toString('base64url'),signature:sign(null,ack,this.#signer).toString('base64url')});check();
      if(check().expiryNow>=expiresMs)return this.#unknown();
      if(q.step==='CAPTURE')this.#identity=identity;
      if(q.step==='ADOPT'){this.#extent=q.receiptBytes;this.#bytes=q.receiptBytesSha256;}
      this.#state=q.step==='CAPTURE'?1:q.step==='ADOPT'?2:3;return out;
    }catch{return this.#unknown();}finally{clearTimeout(timer);signal.removeEventListener('abort',abort);this.#busy=false;}
  }
}
