import {createHash,type KeyObject} from 'node:crypto';
import {assertRecoveryRuntimeClock,type RuntimeClock} from './recovery-runtime-clock.js';
import {OriginalReceiptAckIssuer,type ReceiptIssuerEnrollment,type ReceiptRequest} from './original-receipt-ack-issuer.js';
import {OriginalTerminalContinuation,type OriginalTransferTerminalScope} from './original-terminal-continuation.js';

const hash=(b:Uint8Array)=>createHash('sha256').update(b).digest('hex');
const canonical=(v:unknown):Buffer=>Buffer.from(JSON.stringify(v,(_k,x:unknown)=>x!==null&&typeof x==='object'&&!Array.isArray(x)?
  Object.fromEntries(Object.keys(x).sort().map(k=>[k,(x as Record<string,unknown>)[k]])):x),'utf8');
export interface ExactNativeReceiptBoundary{
  assertLive():void;
  assertOriginalHeld(raw:Buffer,phase:'BEFORE'|'AFTER'):void;
  evidence(raw:Buffer,challenge:string,signal:AbortSignal):Promise<Buffer>;
  /** Actual native wire adapter requires raw request and raw original proof;
   * proofSha is independently verified, not a substitute for proof bytes. */
  dispatchExact(raw:Buffer,requestSha256:string,terminalProof:Buffer|null,terminalProofSha256:string|null,signal:AbortSignal):
    Promise<Readonly<{requestSha256:string;status:'LOCAL_CUSTODY_STATUS_ONLY'}>>;
  /** Mandatory native loss notification; quarantine original custody. */
  deliveryLost():void;
}
/** V10 protected composition, no status-only or V9 digest-only fallback.
 * The independently enrolled SQL continuation is invoked once by the
 * existing settlement-while-held guard after ADOPT, never by FINISH.
 * The wire issuer can only perform readback and dispatch exact proof bytes.
 */
export function createExactOriginalReceiptAckIssuer<Original extends OriginalTransferTerminalScope>(
    enrollment:ReceiptIssuerEnrollment,signer:KeyObject,terminal:OriginalTerminalContinuation<Original>,
    native:ExactNativeReceiptBoundary,clock:RuntimeClock){
  assertRecoveryRuntimeClock(clock);
  if(!(terminal instanceof OriginalTerminalContinuation)||Object.getPrototypeOf(terminal)!==OriginalTerminalContinuation.prototype||
     !native||!['assertLive','assertOriginalHeld','evidence','dispatchExact','deliveryLost'].every(k=>typeof (native as unknown as Record<string,unknown>)[k]==='function'))
    throw Error('NX10_ISSUER_ENROLLMENT');
  OriginalTerminalContinuation.prototype.assertIssuerScope.call(terminal,enrollment,clock);
  const boundary=Object.freeze({assertLive:native.assertLive.bind(native),assertOriginalHeld:native.assertOriginalHeld.bind(native),evidence:native.evidence.bind(native),
    dispatchExact:native.dispatchExact.bind(native),deliveryLost:native.deliveryLost.bind(native)});
  let unknown=false,adoptedRequest:Buffer|undefined,settlementStarted=false;
  const retain=()=>{
    if(unknown)return;unknown=true;
    try{terminal.invalidate();}finally{boundary.deliveryLost();}
  };
  const live=()=>{if(unknown)throw Error('NX10_DELIVERY_UNKNOWN');boundary.assertLive();};
  const issuer=new OriginalReceiptAckIssuer(enrollment,signer,{
    assertLive:live,async evidence(raw:Buffer,challenge:string,signal:AbortSignal){
      live();signal.throwIfAborted();boundary.assertOriginalHeld(Buffer.from(raw),'BEFORE');
      const proof=await boundary.evidence(Buffer.from(raw),challenge,signal);
      live();signal.throwIfAborted();boundary.assertOriginalHeld(Buffer.from(raw),'BEFORE');return proof;
    },
    async dispatch(q:ReceiptRequest,requestSha256:string,proofSha:string|null,signal:AbortSignal){
      live();signal.throwIfAborted();
      const raw=canonical(q);
      if(hash(raw)!==requestSha256)throw Error('NX10_REQUEST_BYTES');
      let proof:Buffer|null=null;
      if(q.step==='FINISH'){
        if(!proofSha)throw Error('NX10_TERMINAL_REQUIRED');
        proof=await terminal.verifyFinish(raw,proofSha,signal,()=>boundary.assertOriginalHeld(Buffer.from(raw),'BEFORE'));
        if(hash(proof)!==proofSha)throw Error('NX10_TERMINAL_BYTES');
      }else if(proofSha!==null)throw Error('NX10_UNEXPECTED_TERMINAL');
      live();signal.throwIfAborted();boundary.assertOriginalHeld(Buffer.from(raw),'BEFORE');
      const result=await boundary.dispatchExact(Buffer.from(raw),requestSha256,proof?Buffer.from(proof):null,proofSha,signal);
      live();signal.throwIfAborted();boundary.assertOriginalHeld(Buffer.from(raw),'AFTER');
      return result;
    },
    invalidate:retain
  },clock);
  return Object.freeze({
    async issue(raw:Buffer,signal:AbortSignal){
      try{live();const request=Buffer.from(raw),ack=await issuer.issue(request,signal);live();
        if(JSON.parse(request.toString('utf8')).step==='ADOPT')adoptedRequest=Buffer.from(request);
        return ack;
      }catch{retain();throw Error('NX10_ACK_UNKNOWN');}
    },
    /** Existing protected guard calls only after the producer confirms
     * ADOPT delivery, while original custody remains held. No caller raw
     * request substitution and no implicit FINISH mutation. */
    async settleCompletedWhileHeld(expectedProofSha256:string,signal:AbortSignal){
      try{live();if(!adoptedRequest||settlementStarted)throw Error('NX10_SETTLEMENT_ORDER');
        settlementStarted=true;const original=Buffer.from(adoptedRequest);
        await terminal.settleWhileHeld(original,expectedProofSha256,signal,()=>boundary.assertOriginalHeld(Buffer.from(original),'AFTER'));live();
      }catch{retain();throw Error('NX10_ACK_UNKNOWN');}
    },
    deliveryLost:retain
  });
}
