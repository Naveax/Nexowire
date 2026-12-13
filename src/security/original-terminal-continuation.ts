import {createHash,createPublicKey,verify} from 'node:crypto';
import {assertRecoveryRuntimeClock,type RuntimeClock} from './recovery-runtime-clock.js';
import {parseOriginalReceiptRequest,type ReceiptRequest,type ReceiptIssuerEnrollment} from './original-receipt-ack-issuer.js';
import type {FreshTerminalObserver} from './fresh-primary-terminal-readback.js';

/** Private AI03 terminal-continuation adapter. Never provision from a request.
 * It does not mint a settlement authorization, sign a terminal or implement
 * a second SQL authority. The independently enrolled corrected provider
 * owns settlement, restore protection and the one-use SQL authorization.
 */
const deny=(reason:string):never=>{throw Error(reason);};
const hash=(b:Uint8Array)=>createHash('sha256').update(b).digest('hex');
const nz=(x:unknown):x is string=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&x!=='0'.repeat(64);
const uuid=(x:unknown):x is string=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(x);
const canonical=(v:unknown):Buffer=>Buffer.from(JSON.stringify(v,(_k,x:unknown)=>x!==null&&typeof x==='object'&&!Array.isArray(x)?
  Object.fromEntries(Object.keys(x).sort().map(k=>[k,(x as Record<string,unknown>)[k]])):x),'utf8');
const exact=(v:object,keys:readonly string[])=>Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
export type OriginalTransferTerminalScope=Readonly<{
  operation:Readonly<{intentSha256:string;operationId:string}>;
  target:Readonly<{
    intent:Readonly<{requestId:string;kind:string;epoch:number;dispatched:boolean;offset:number;length:number;sha256:string}>;
    binding:Readonly<{id:string;ownerId:string;projectId:string;sourceDeviceId:string;targetDeviceId:string;sourcePath:string;targetPath:string;stagePath:string;size:number;sha256:string}>;
    stageIdentitySha256:string;
  }>;
  installationId:string;reservationSha256:string;nativeOwnerSha256:string;nativeOperationSha256:string;
}>;
export type PrimaryNativeTerminalInput=Readonly<{
  requestId:string;nativeOperationSha256:string;signedTerminalSha256:string;nativeOwnerSha256:string;
  installationId:string;stageIdentitySha256:string;nativeReceiptIdentitySha256:string;receiptBytesSha256:string;
}>;
export type PreparedOriginalTerminal=Readonly<{
  /** AI03 canonical archived terminal, including SHA of original detached proof. */
  terminal:Readonly<Record<string,unknown>>;
  publication:Readonly<{payload:string;signature:string}>;
  /** Exact original proof passed to prepareTerminal; never substitute confirmation signature. */
  terminalProof:Uint8Array;
  confirmationProof:Uint8Array;
  receiptBytes:Uint8Array;
}>;
export interface PrimaryTerminalContinuation<Original extends OriginalTransferTerminalScope> extends FreshTerminalObserver<Original>{
  prepareTerminal(original:Original,publication:Readonly<{payload:string;signature:string}>,receiptBytes:Uint8Array,nativeReceiptIdentitySha256:string,terminalProof:Uint8Array,signal:AbortSignal):Promise<unknown>;
  settlePrimary(original:Original,terminalSha256:string,receiptBytes:Uint8Array|null,confirmationProof:Uint8Array,signal:AbortSignal):Promise<unknown>;
}
export type TerminalContinuationEnrollment<Original extends OriginalTransferTerminalScope>=Readonly<{
  original:Original;sessionBinding:string;bindingSha256:string;intentSha256:string;
  producerSha256:string;nativeReceiptIdentitySha256:string;
  terminalSignerPublicKeyPem:string;terminalSignerSpkiSha256:string;
}>;
export interface TerminalContinuationBoundary{
  assertLive():void;
  /** Independent original provider supplies exact archived material, not a status response. */
  prepared(signal:AbortSignal):Promise<PreparedOriginalTerminal>;
  /** Retains original owner and marks UNKNOWN. No close, no retry, no rollback of a commit. */
  retainUnknown():void;
}
const receiptKeys=['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'] as const;
const terminalKeys=['outcome','reservationSha256','operationSha256','receiptBytesSha256','receiptSemanticSha256','publicationEvidenceSha256','nativeOwnerSha256','nativeOperationSha256','nativeReceiptIdentitySha256','stageIdentitySha256','signedTerminalSha256'] as const;
function snapshotReceipt(bytes:Buffer,o:OriginalTransferTerminalScope){
  if(bytes.length<1||bytes.length>8192)return deny('NX10_RECEIPT_EXTENT');
  const r=JSON.parse(bytes.toString('utf8')) as Record<string,unknown>,b=o.target.binding,p=o.target.intent;
  if(!r||typeof r!=='object'||Array.isArray(r)||!exact(r,receiptKeys)||
     !bytes.equals(Buffer.from(JSON.stringify(Object.fromEntries(receiptKeys.map(k=>[k,r[k]]))),'utf8'))||
     r.jobId!==b.id||r.requestId!==p.requestId||r.epoch!==p.epoch||r.targetDeviceId!==b.targetDeviceId||
     r.targetPath!==b.targetPath||r.size!==b.size||r.sha256!==b.sha256||typeof r.proof!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.proof))
    return deny('NX10_RECEIPT_SCOPE');
  return hash(Buffer.from(JSON.stringify(receiptKeys.map(k=>r[k]))));
}
function matchingResult(v:unknown,status:string,terminalSha256:string){
  if(!v||typeof v!=='object')return false;
  const r=v as Record<string,unknown>;
  return r.status===status&&r.terminalSha256===terminalSha256&&r.effectAuthorized===false&&r.releaseAuthorized===false;
}
/** The gate is single-use and address-stable in the enrolled issuer. A
 * signed proof and independent SQL result are BOTH necessary. A status
 * response is never transformed into a signature or effect permission. */
export class OriginalTerminalContinuation<Original extends OriginalTransferTerminalScope>{
  #state:'READY'|'IN_PROGRESS'|'SETTLED'|'VERIFYING'|'CONFIRMED'|'UNKNOWN'='READY';
  #retained?:Readonly<{proof:Buffer;confirmation:Buffer;receipt:Buffer;terminalSha256:string;terminal:Readonly<Record<string,unknown>>;input:PrimaryNativeTerminalInput;extent:number;adoptNonce:string}>;
  readonly #e:TerminalContinuationEnrollment<Original>;
  readonly #key:ReturnType<typeof createPublicKey>;
  readonly #provider:PrimaryTerminalContinuation<Original>;
  readonly #boundary:TerminalContinuationBoundary;
  readonly #clock:RuntimeClock;
  constructor(enrollment:TerminalContinuationEnrollment<Original>,provider:PrimaryTerminalContinuation<Original>,
      boundary:TerminalContinuationBoundary,clock:RuntimeClock){
    const e=structuredClone(enrollment),o=e.original,b=o.target.binding,p=o.target.intent;
    this.#clock=assertRecoveryRuntimeClock(clock);
    if(!uuid(p.requestId)||!uuid(o.installationId)||o.operation.operationId!==p.requestId||
       p.kind!=='publish'||p.dispatched!==true||p.offset!==b.size||p.length!==0||p.sha256!==b.sha256||
       ![e.sessionBinding,e.bindingSha256,e.intentSha256,e.producerSha256,e.nativeReceiptIdentitySha256,
         e.terminalSignerSpkiSha256,o.reservationSha256,o.operation.intentSha256,o.nativeOwnerSha256,o.nativeOperationSha256,o.target.stageIdentitySha256].every(nz)||
       hash(canonical(b))!==e.bindingSha256||hash(canonical(p))!==e.intentSha256||
       !provider||typeof provider.prepareTerminal!=='function'||typeof provider.settlePrimary!=='function'||typeof provider.withFreshTerminalForNativeOwner!=='function'||
       !boundary||!['assertLive','prepared','retainUnknown'].every(k=>typeof (boundary as unknown as Record<string,unknown>)[k]==='function'))
      deny('NX10_TERMINAL_ENROLLMENT');
    this.#key=createPublicKey(e.terminalSignerPublicKeyPem);
    if(this.#key.asymmetricKeyType!=='ed25519'||hash(this.#key.export({type:'spki',format:'der'}))!==e.terminalSignerSpkiSha256)
      deny('NX10_TERMINAL_SIGNER');
    this.#e=e;
    this.#provider=Object.freeze({prepareTerminal:provider.prepareTerminal.bind(provider),settlePrimary:provider.settlePrimary.bind(provider),withFreshTerminalForNativeOwner:provider.withFreshTerminalForNativeOwner.bind(provider)});
    this.#boundary=Object.freeze({assertLive:boundary.assertLive.bind(boundary),prepared:boundary.prepared.bind(boundary),retainUnknown:boundary.retainUnknown.bind(boundary)});
    this.#boundary.assertLive();
  }
  assertIssuerScope(enrollment:ReceiptIssuerEnrollment,clock:RuntimeClock):void{
    const e=this.#e;
    if(this.#clock!==clock||enrollment.operationSha256!==e.original.nativeOperationSha256||enrollment.sessionBinding!==e.sessionBinding||
       enrollment.bindingSha256!==e.bindingSha256||enrollment.intentSha256!==e.intentSha256||
       enrollment.signerSpkiSha256===e.terminalSignerSpkiSha256)deny('NX10_ISSUER_SCOPE');
  }
  invalidate():void{
    if(this.#state==='UNKNOWN')return;
    this.#state='UNKNOWN';this.#boundary.retainUnknown();
  }
  /** Called once by the existing settlement-while-held continuation AFTER
   * actual ADOPT, never by the FINISH ACK handler or a replay. */
  async settleWhileHeld(raw:Buffer,expectedProofSha256:string,signal:AbortSignal,assertOriginalHeld:()=>void):Promise<void>{
    if(this.#state!=='READY'){this.invalidate();return deny('NX10_TERMINAL_UNKNOWN');}
    this.#state='IN_PROGRESS';
    try{
      const start=this.#clock.sample(),e=this.#e,o=e.original,q:ReceiptRequest=parseOriginalReceiptRequest(Buffer.from(raw));
      const live=()=>{signal.throwIfAborted();if(this.#state!=='IN_PROGRESS')deny('NX10_TERMINAL_UNKNOWN');this.#boundary.assertLive();assertOriginalHeld();signal.throwIfAborted();this.#clock.checked(start);};
      live();
      if(q.step!=='ADOPT'||q.operationSha256!==o.nativeOperationSha256||q.sessionBinding!==e.sessionBinding||
         q.bindingSha256!==e.bindingSha256||q.intentSha256!==e.intentSha256||hash(canonical(q.producer))!==e.producerSha256||
         !nz(expectedProofSha256))deny('NX10_TERMINAL_REQUEST');
      const prepared=await this.#boundary.prepared(signal);live();
      const t=structuredClone(prepared.terminal),publication=Object.freeze({...prepared.publication}),proof=Buffer.from(prepared.terminalProof),confirmation=Buffer.from(prepared.confirmationProof),receipt=Buffer.from(prepared.receiptBytes);
      if(!exact(publication,['payload','signature'])||typeof publication.payload!=='string'||typeof publication.signature!=='string'||
         publication.payload.length<1||publication.payload.length>43692||!/^[A-Za-z0-9_-]+$/.test(publication.payload)||!/^[A-Za-z0-9_-]{86}$/.test(publication.signature))deny('NX10_PUBLICATION_ENCODING');
      const publicationBytes=Buffer.from(publication.payload,'base64url'),publicationSignature=Buffer.from(publication.signature,'base64url');
      if(publicationBytes.toString('base64url')!==publication.payload||publicationSignature.length!==64||publicationSignature.toString('base64url')!==publication.signature)deny('NX10_PUBLICATION_ENCODING');
      if(!t||!exact(t,terminalKeys)||t.outcome!=='APPLIED'||t.reservationSha256!==o.reservationSha256||
         t.operationSha256!==o.operation.intentSha256||t.nativeOwnerSha256!==o.nativeOwnerSha256||t.nativeOperationSha256!==o.nativeOperationSha256||
         t.stageIdentitySha256!==o.target.stageIdentitySha256||t.nativeReceiptIdentitySha256!==e.nativeReceiptIdentitySha256||
         t.receiptBytesSha256!==q.receiptBytesSha256||receipt.length!==q.receiptBytes||hash(receipt)!==q.receiptBytesSha256||
         t.receiptSemanticSha256!==snapshotReceipt(receipt,o)||t.publicationEvidenceSha256!==hash(publicationBytes)||
         proof.length!==64||confirmation.length!==64||hash(proof)!==expectedProofSha256||t.signedTerminalSha256!==expectedProofSha256)
        deny('NX10_TERMINAL_CORRESPONDENCE');
      // AI03 detached Ed25519 original proof and distinct CONFIRM proof.
      // Verify their exact bytes, not simply their declared digests.
      const {signedTerminalSha256:_proofSha,...semantic}=t;
      if(!verify(null,canonical(semantic),this.#key,proof)||!verify(null,canonical(['CONFIRM',t]),this.#key,confirmation))
        deny('NX10_TERMINAL_SIGNATURE');
      const terminalSha256=hash(canonical(t));
      const input=Object.freeze({requestId:o.target.intent.requestId,nativeOperationSha256:o.nativeOperationSha256,
        signedTerminalSha256:expectedProofSha256,nativeOwnerSha256:o.nativeOwnerSha256,installationId:o.installationId,
        stageIdentitySha256:o.target.stageIdentitySha256,nativeReceiptIdentitySha256:e.nativeReceiptIdentitySha256,receiptBytesSha256:q.receiptBytesSha256});
      this.#retained=Object.freeze({proof:Buffer.from(proof),confirmation:Buffer.from(confirmation),receipt:Buffer.from(receipt),terminalSha256,terminal:Object.freeze(structuredClone(t)),input,extent:q.receiptBytes,adoptNonce:q.nonce});
      // No automatic retry or confirmPrimary recovery on ambiguity. The
      // provider must be the corrected independent SQL implementation.
      const pending=await this.#provider.prepareTerminal(structuredClone(o),publication,Buffer.from(receipt),e.nativeReceiptIdentitySha256,Buffer.from(proof),signal);live();
      if(!pending||typeof pending!=='object'||!exact(pending,['status','terminalSha256','effectAuthorized'])||
         (pending as Record<string,unknown>).status!=='PENDING_TERMINAL'||(pending as Record<string,unknown>).terminalSha256!==terminalSha256||
         (pending as Record<string,unknown>).effectAuthorized!==false)deny('NX10_PRIMARY_PREPARE_DIVERGED');
      const settled=await this.#provider.settlePrimary(structuredClone(o),terminalSha256,Buffer.from(receipt),Buffer.from(confirmation),signal);live();
      if(!matchingResult(settled,'PRIMARY_CONFIRMED',terminalSha256)||(settled as Record<string,unknown>).outcome!=='APPLIED')deny('NX10_PRIMARY_NOT_CONFIRMED');
      const commit=(settled as Record<string,unknown>).commit;
      if(!commit||typeof commit!=='object'||!exact(commit,['jobId','requestId','epoch','sha256','commitId']))deny('NX10_COMMIT_FIELDS');
      const c=commit as Record<string,unknown>,b=o.target.binding,p=o.target.intent;
      if(c.jobId!==b.id||c.requestId!==p.requestId||c.commitId!==p.requestId||c.epoch!==p.epoch||c.sha256!==b.sha256)deny('NX10_COMMIT_CORRESPONDENCE');
      this.#state='SETTLED';
    }catch{this.invalidate();return deny('NX10_TERMINAL_UNKNOWN');}
  }
  /** FINISH performs a single native dispatch inside fresh primary/external
   * correspondence. No detached proof-return API and no second settlement. */
  async dispatchFinish<T>(raw:Buffer,expectedProofSha256:string,signal:AbortSignal,assertOriginalHeld:()=>void,dispatch:(proof:Buffer)=>Promise<T>):Promise<T>{
    const saved=this.#retained;
    if(this.#state!=='SETTLED'||!saved){this.invalidate();return deny('NX10_TERMINAL_UNKNOWN');}
    this.#state='VERIFYING';
    try{
      const start=this.#clock.sample(),e=this.#e,o=e.original,q=parseOriginalReceiptRequest(Buffer.from(raw));
      const live=()=>{signal.throwIfAborted();if(this.#state!=='VERIFYING')deny('NX10_TERMINAL_UNKNOWN');this.#boundary.assertLive();assertOriginalHeld();signal.throwIfAborted();this.#clock.checked(start);};
      live();
      if(q.step!=='FINISH'||q.nonce===saved.adoptNonce||q.operationSha256!==o.nativeOperationSha256||q.sessionBinding!==e.sessionBinding||
         q.bindingSha256!==e.bindingSha256||q.intentSha256!==e.intentSha256||hash(canonical(q.producer))!==e.producerSha256||
         q.receiptBytes!==saved.extent||q.receiptBytesSha256!==saved.input.receiptBytesSha256||hash(saved.receipt)!==q.receiptBytesSha256||
         expectedProofSha256!==saved.input.signedTerminalSha256||hash(saved.proof)!==expectedProofSha256)
        deny('NX10_FINISH_CORRESPONDENCE');
      const {signedTerminalSha256:_proofSha,...semantic}=saved.terminal;
      if(hash(canonical(saved.terminal))!==saved.terminalSha256||
         !verify(null,canonical(semantic),this.#key,saved.proof)||
         !verify(null,canonical(['CONFIRM',saved.terminal]),this.#key,saved.confirmation))deny('NX11_RETAINED_SIGNATURE');
      let calls=0,completed=false;
      const result=await this.#provider.withFreshTerminalForNativeOwner({
        original:structuredClone(o),input:Object.freeze({...saved.input}),terminalSha256:saved.terminalSha256,
        receiptBytes:Buffer.from(saved.receipt),terminalProof:Buffer.from(saved.proof),confirmationProof:Buffer.from(saved.confirmation)
      },signal,async()=>{
        live();if(++calls!==1)return deny('NX11_FINISH_REPLAY');
        const r=await dispatch(Buffer.from(saved.proof));live();completed=true;return r;
      });live();
      if(calls!==1||!completed)deny('NX11_FINISH_DISPATCH_NOT_CONFIRMED');
      this.#state='CONFIRMED';return result;
    }catch{this.invalidate();return deny('NX10_TERMINAL_UNKNOWN');}
  }
}
