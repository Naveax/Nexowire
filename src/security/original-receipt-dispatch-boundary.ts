import {createHash,createPublicKey,verify} from 'node:crypto';
import {performance} from 'node:perf_hooks';

import {ORIGINAL_RECEIPT_CONTRACT as DOMAIN} from '../agent/original-receipt-host-session.js';
import {TRANSFER_RECEIPT_CAP_V1 as LIMIT} from '../agent/transfer-receipt-cap.js';
const ZERO='0'.repeat(64);
const digest=(v:Uint8Array)=>createHash('sha256').update(v).digest('hex');
const hex=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!==ZERO;
const need:(ok:unknown,code?:string)=>asserts ok=(ok,code='ORIGINAL_DISPATCH_DENIED')=>{if(!ok)throw Error(code);};
function canonical(v:unknown):Buffer{
  return Buffer.from(JSON.stringify(v,(_k,x:unknown)=>x&&typeof x==='object'&&!Array.isArray(x)
    ?Object.fromEntries(Object.keys(x).sort().map(k=>[k,(x as Record<string,unknown>)[k]])):x),'utf8');
}
function exact(v:unknown,keys:string[]):v is Record<string,unknown>{
  return !!v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join('\0')===keys.sort().join('\0');
}
const uint32=(v:unknown,zero=false):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=(zero?0:1)&&v<=0xffffffff;
const uint64=(v:unknown,zero=false):v is string=>typeof v==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(v)&&BigInt(v)>=(zero?0n:1n)&&BigInt(v)<=0xffffffffffffffffn;
type Step='CAPTURE'|'ADOPT'|'FINISH';
type Producer=Readonly<{handle:string;pid:number;creation100ns:string;session:number;volumeSerial:string;fileId:string}>;
export type ReceiptDispatchRequest=Readonly<{domain:typeof DOMAIN;step:Step;operationSha256:string;sessionBinding:string;bindingSha256:string;intentSha256:string;nonce:string;producer:Producer;receiptBytes:number;receiptBytesSha256:string;receiptLimit:typeof LIMIT}>;
export type ReceiptDispatchEnrollment=Readonly<{operationSha256:string;sessionBinding:string;bindingSha256:string;intentSha256:string;signerPublicKeyPem:string;signerSpkiSha256:string}>;

/** Only the already authenticated, independently enrolled native host may supply
 * these adapters. No path, PID reopen, remote slot close, signer generation,
 * or public transport is present here. Native status never grants an effect. */
export interface OriginalReceiptNativeDispatch {
  assertPeerAndOwnerLive():void;
  assertOriginalHeld(request:ReceiptDispatchRequest,stage:'BEFORE'|'AFTER'):void;
  dispatch(request:ReceiptDispatchRequest,requestSha256:string,terminalProofSha256:string|null,signal:AbortSignal):Promise<void>;
  markDeliveryUnknown():void;
}
export interface EnrolledReceiptAckSigner {
  assertLive():void;
  signCustodyAck(payload:Buffer,signal:AbortSignal):Promise<Buffer>;
}
export interface PrimaryReceiptTerminalGate {
  /** Returns the digest of the actual signed proof bytes, not a status or grant. */
  confirm(request:ReceiptDispatchRequest,signal:AbortSignal,assertHeld:()=>void):Promise<string>;
}

/** AI03 V8 primary provider adapter. Source is the independently enrolled host
 * operation, not any fields of the incoming FINISH frame. Never retry a staged
 * primary settlement; ambiguous delivery leaves the operation UNKNOWN. */
export type PrimaryReceiptEvidence<T> = Readonly<{
  original:T; publication:Readonly<{payload:string;signature:string}>; receiptBytes:Uint8Array;
  nativeReceiptIdentitySha256:string; terminalProof:Uint8Array; confirmationProof:Uint8Array;
}>;
type NativeTerminalInput=Readonly<{requestId:string;nativeOperationSha256:string;signedTerminalSha256:string;nativeOwnerSha256:string;installationId:string;stageIdentitySha256:string;nativeReceiptIdentitySha256:string;receiptBytesSha256:string}>;
export interface PrimaryReceiptProvider<T> {
  prepareTerminal(original:T,publication:Readonly<{payload:string;signature:string}>,receiptBytes:Uint8Array,nativeReceiptIdentitySha256:string,terminalProof:Uint8Array,signal:AbortSignal):Promise<unknown>;
  settlePrimary(original:T,terminalSha256:string,receiptBytes:Uint8Array|null,confirmationProof:Uint8Array,signal:AbortSignal):Promise<unknown>;
  verifyTerminalForNativeOwner(input:NativeTerminalInput,proof:Uint8Array,signal:AbortSignal):Promise<unknown>;
}
type OriginalScope=Readonly<{nativeOperationSha256:string;nativeOwnerSha256:string;installationId:string;target:Readonly<{binding:Readonly<{id:string;sha256:string}>;intent:Readonly<{kind:string;requestId:string;epoch:number}>;stageIdentitySha256:string|null}>}>;
export function bindPrimaryReceiptTerminal<T extends OriginalScope>(provider:PrimaryReceiptProvider<T>,readOriginal:()=>Promise<PrimaryReceiptEvidence<T>>):PrimaryReceiptTerminalGate{
  let entered=false;
  const prepare=provider.prepareTerminal.bind(provider),settle=provider.settlePrimary.bind(provider),verifyOwner=provider.verifyTerminalForNativeOwner.bind(provider);
  return Object.freeze({async confirm(q:ReceiptDispatchRequest,signal:AbortSignal,assertHeld:()=>void){
    need(!entered&&q.step==='FINISH','ORIGINAL_PRIMARY_REPLAY');entered=true;
    const live=()=>{signal.throwIfAborted();assertHeld();signal.throwIfAborted();};
    live();const evidence=await readOriginal();live();
    const o=structuredClone(evidence.original),publication=Object.freeze({...evidence.publication}),bytes=Buffer.from(evidence.receiptBytes),proof=Buffer.from(evidence.terminalProof),confirmation=Buffer.from(evidence.confirmationProof);
    const b=o.target.binding,p=o.target.intent,nativeReceiptIdentitySha256=evidence.nativeReceiptIdentitySha256,stageIdentitySha256=o.target.stageIdentitySha256;
    need(o.nativeOperationSha256===q.operationSha256&&digest(canonical(b))===q.bindingSha256&&digest(canonical(p))===q.intentSha256&&p.kind==='publish'&&bytes.length===q.receiptBytes&&bytes.length>=1&&bytes.length<=LIMIT&&digest(bytes)===q.receiptBytesSha256&&hex(nativeReceiptIdentitySha256)&&hex(o.nativeOwnerSha256)&&hex(stageIdentitySha256)&&proof.length>=32&&proof.length<=LIMIT&&confirmation.length>=32&&confirmation.length<=LIMIT,'ORIGINAL_PRIMARY_BINDING_DENIED');
    const signedTerminalSha256=digest(proof);
    const pending=await prepare(structuredClone(o),publication,Buffer.from(bytes),nativeReceiptIdentitySha256,Buffer.from(proof),signal);live();
    need(exact(pending,['status','terminalSha256','effectAuthorized'])&&pending.status==='PENDING_TERMINAL'&&hex(pending.terminalSha256)&&pending.effectAuthorized===false,'ORIGINAL_PRIMARY_PREPARE_DENIED');
    const terminalSha256=pending.terminalSha256;
    const result=await settle(structuredClone(o),terminalSha256,Buffer.from(bytes),Buffer.from(confirmation),signal);live();
    need(exact(result,['status','outcome','terminalSha256','commit','effectAuthorized','releaseAuthorized'])&&result.status==='PRIMARY_CONFIRMED'&&result.outcome==='APPLIED'&&result.terminalSha256===terminalSha256&&result.effectAuthorized===false&&result.releaseAuthorized===false,'ORIGINAL_PRIMARY_UNCONFIRMED');
    const commit=result.commit;
    need(exact(commit,['jobId','requestId','epoch','sha256','commitId'])&&commit.jobId===b.id&&commit.requestId===p.requestId&&commit.commitId===p.requestId&&commit.epoch===p.epoch&&commit.sha256===b.sha256,'ORIGINAL_PRIMARY_COMMIT_DIVERGED');
    const input=Object.freeze({requestId:p.requestId,nativeOperationSha256:o.nativeOperationSha256,signedTerminalSha256,nativeOwnerSha256:o.nativeOwnerSha256,installationId:o.installationId,stageIdentitySha256,nativeReceiptIdentitySha256,receiptBytesSha256:q.receiptBytesSha256});
    const readback=await verifyOwner(input,Buffer.from(confirmation),signal);live();
    need(exact(readback,['status','terminalSha256','effectAuthorized','releaseAuthorized'])&&readback.status==='NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY'&&readback.terminalSha256===terminalSha256&&readback.effectAuthorized===false&&readback.releaseAuthorized===false,'ORIGINAL_PRIMARY_READBACK_DIVERGED');
    return signedTerminalSha256;
  }});
}

/** Private dispatcher for AI01's existing canonical request/ACK codec.
 * Signing is independently enrolled; even an ACK is custody only, never
 * native terminal release. No actual runtime enrollment is created here. */
export class OriginalReceiptDispatchBoundary {
  #phase:0|1|2|3|'UNKNOWN'=0; #busy=false; #producer=''; #extent=0; #bytesSha=''; #nonces=new Set<string>();
  readonly #e:ReceiptDispatchEnrollment; readonly #key:ReturnType<typeof createPublicKey>;
  readonly #native:OriginalReceiptNativeDispatch; readonly #signer:EnrolledReceiptAckSigner; readonly #terminal:PrimaryReceiptTerminalGate;
  constructor(enrollment:ReceiptDispatchEnrollment,native:OriginalReceiptNativeDispatch,signer:EnrolledReceiptAckSigner,terminal:PrimaryReceiptTerminalGate){
    const e=Object.freeze({...enrollment});
    need([e.operationSha256,e.sessionBinding,e.bindingSha256,e.intentSha256,e.signerSpkiSha256].every(hex),'ORIGINAL_DISPATCH_ENROLLMENT');
    const key=createPublicKey(e.signerPublicKeyPem);need(key.asymmetricKeyType==='ed25519'&&digest(key.export({type:'spki',format:'der'}))===e.signerSpkiSha256,'ORIGINAL_DISPATCH_SIGNER_PIN');
    this.#e=e;this.#key=key;
    this.#native=Object.freeze({assertPeerAndOwnerLive:native.assertPeerAndOwnerLive.bind(native),assertOriginalHeld:native.assertOriginalHeld.bind(native),dispatch:native.dispatch.bind(native),markDeliveryUnknown:native.markDeliveryUnknown.bind(native)});
    this.#signer=Object.freeze({assertLive:signer.assertLive.bind(signer),signCustodyAck:signer.signCustodyAck.bind(signer)});
    this.#terminal=Object.freeze({confirm:terminal.confirm.bind(terminal)});
    this.#native.assertPeerAndOwnerLive();this.#signer.assertLive();
  }
  #unknown(){if(this.#phase==='UNKNOWN')return;this.#phase='UNKNOWN';try{this.#native.markDeliveryUnknown();}catch{/* never release on failed quarantine */}}
  invalidate(){this.#unknown();}
  assertLive(){need(this.#phase!=='UNKNOWN','ORIGINAL_DISPATCH_UNKNOWN');this.#native.assertPeerAndOwnerLive();this.#signer.assertLive();}
  async exchange(raw:Buffer,signal:AbortSignal):Promise<Buffer>{
    if(this.#busy||this.#phase==='UNKNOWN'||this.#phase===3){this.#unknown();throw Error('ORIGINAL_DISPATCH_UNKNOWN');}
    this.#busy=true;const started=performance.now();
    const lost=()=>this.#unknown();signal.addEventListener('abort',lost,{once:true});
    try{
      const live=()=>{signal.throwIfAborted();this.assertLive();need(performance.now()-started<2000,'ORIGINAL_DISPATCH_TIMEOUT');};
      live();need(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=32768);
      const bytes=Buffer.from(raw),v:unknown=JSON.parse(bytes.toString('utf8'));
      need(exact(v,['domain','step','operationSha256','sessionBinding','bindingSha256','intentSha256','nonce','producer','receiptBytes','receiptBytesSha256','receiptLimit'])&&bytes.equals(canonical(v)));
      need(v.domain===DOMAIN&&v.step===(['CAPTURE','ADOPT','FINISH'] as const)[this.#phase]&&v.operationSha256===this.#e.operationSha256&&v.sessionBinding===this.#e.sessionBinding&&v.bindingSha256===this.#e.bindingSha256&&v.intentSha256===this.#e.intentSha256&&hex(v.nonce)&&!this.#nonces.has(v.nonce)&&v.receiptLimit===LIMIT);
      const p=v.producer;
      need(exact(p,['handle','pid','creation100ns','session','volumeSerial','fileId'])&&uint64(p.handle)&&uint32(p.pid)&&uint64(p.creation100ns)&&uint32(p.session,true)&&uint64(p.volumeSerial,true)&&typeof p.fileId==='string'&&/^[a-f0-9]{32}$/.test(p.fileId));
      const identity=digest(canonical(p));
      need(v.step==='CAPTURE'?(v.receiptBytes===0&&v.receiptBytesSha256===ZERO):identity===this.#producer&&typeof v.receiptBytes==='number'&&Number.isSafeInteger(v.receiptBytes)&&v.receiptBytes>=1&&v.receiptBytes<=LIMIT&&hex(v.receiptBytesSha256));
      if(v.step==='FINISH')need(v.receiptBytes===this.#extent&&v.receiptBytesSha256===this.#bytesSha);
      const request=Object.freeze({...v,producer:Object.freeze({...p})}) as ReceiptDispatchRequest;
      const requestSha256=digest(bytes);this.#nonces.add(request.nonce);
      const held=()=>{live();this.#native.assertOriginalHeld(request,'BEFORE');live();};
      held();let terminalProofSha256:string|null=null;
      if(request.step==='FINISH'){terminalProofSha256=await this.#terminal.confirm(request,signal,held);held();need(hex(terminalProofSha256),'ORIGINAL_DISPATCH_TERMINAL_DENIED');}
      await this.#native.dispatch(request,requestSha256,terminalProofSha256,signal);live();
      this.#native.assertOriginalHeld(request,'AFTER');live();
      const issuedMs=Date.now(),payload=canonical({domain:DOMAIN,step:request.step,operationSha256:request.operationSha256,sessionBinding:request.sessionBinding,nonce:request.nonce,requestSha256,signerSpkiSha256:this.#e.signerSpkiSha256,receiptBytes:request.receiptBytes,receiptBytesSha256:request.receiptBytesSha256,receiptLimit:LIMIT,status:'ORIGINAL_CUSTODY_ACK',issuedMs,expiresMs:issuedMs+1500,terminalProofSha256,effectAuthorized:false,releaseAuthorized:false});
      const signature=await this.#signer.signCustodyAck(Buffer.from(payload),signal);live();
      need(Buffer.isBuffer(signature)&&signature.length===64&&verify(null,payload,this.#key,signature)&&Date.now()<issuedMs+1500,'ORIGINAL_DISPATCH_SIGNATURE_DENIED');
      this.#native.assertOriginalHeld(request,'AFTER');live();
      if(request.step==='CAPTURE')this.#producer=identity;
      if(request.step==='ADOPT'){this.#extent=request.receiptBytes;this.#bytesSha=request.receiptBytesSha256;}
      this.#phase=({CAPTURE:1,ADOPT:2,FINISH:3} as const)[request.step];
      return canonical({payload:payload.toString('base64url'),signature:signature.toString('base64url')});
    }catch(error){this.#unknown();throw Error('ORIGINAL_DISPATCH_UNKNOWN',{cause:error});}
    finally{signal.removeEventListener('abort',lost);this.#busy=false;}
  }
}
