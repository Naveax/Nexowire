import {createHash} from 'node:crypto';
import {parseOriginalReceiptRequest,type ReceiptRequest,type OriginalReceiptAuthorityBoundary} from './original-receipt-ack-issuer.js';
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
export type ReceiptDispatchRequest=ReceiptRequest;
export interface OriginalReceiptNativeDispatch {
  assertPeerAndOwnerLive():void;
  assertOriginalHeld(request:ReceiptDispatchRequest,stage:'BEFORE'|'AFTER'):void;
  dispatch(request:ReceiptDispatchRequest,requestSha256:string,terminalProofSha256:string|null,signal:AbortSignal):Promise<void>;
  markDeliveryUnknown():void;
}
export interface PrimaryReceiptTerminalGate {
  confirm(request:ReceiptDispatchRequest,signal:AbortSignal,assertHeld:()=>void):Promise<string>;
}
/** Independent existing proof issuer, not the ACK signer. This callback ONLY
 * authenticates original native custody and signs the per-step evidence. It
 * must not settle primary again. FINISH supplies the exact proof digest
 * obtained by the one-shot primary gate, never request-derived evidence. */
export interface OriginalReceiptEvidenceIssuer {
  assertLive():void;
  evidence(raw:Buffer,challenge:string,confirmedTerminalProofSha256:string|null,signal:AbortSignal):Promise<Buffer>;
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


/** AI01 owns the canonical parser, freshness and ACK signing. This adapter
 * has no signing key, timer tolerance, retry, alternate transport or release
 * API. The separately enrolled evidence issuer and native dispatcher are
 * mandatory; their fixture implementations are not runtime provisioning. */
export function bindPrimaryReceiptAuthorityBoundary(native:OriginalReceiptNativeDispatch,evidence:OriginalReceiptEvidenceIssuer,terminal:PrimaryReceiptTerminalGate):OriginalReceiptAuthorityBoundary{
  let unknown=false,busy=false,completed=false,stepIndex=0;
  let pending:Readonly<{requestSha256:string;proofSha256:string|null;step:ReceiptRequest['step']}>|undefined;
  const owner=Object.freeze({assertPeerAndOwnerLive:native.assertPeerAndOwnerLive.bind(native),assertOriginalHeld:native.assertOriginalHeld.bind(native),dispatch:native.dispatch.bind(native),markDeliveryUnknown:native.markDeliveryUnknown.bind(native)});
  const provider=Object.freeze({assertLive:evidence.assertLive.bind(evidence),evidence:evidence.evidence.bind(evidence)});
  const confirm=terminal.confirm.bind(terminal);
  const invalidate=()=>{if(!unknown){unknown=true;try{owner.markDeliveryUnknown();}catch{/* never release */}}};
  const live=()=>{need(!unknown,'ORIGINAL_DISPATCH_UNKNOWN');owner.assertPeerAndOwnerLive();provider.assertLive();};
  const held=(q:ReceiptRequest,signal:AbortSignal,stage:'BEFORE'|'AFTER')=>{signal.throwIfAborted();live();owner.assertOriginalHeld(q,stage);signal.throwIfAborted();live();};
  live();
  return Object.freeze({
    assertLive:live,invalidate,
    async evidence(raw:Buffer,challenge:string,signal:AbortSignal){
      try{
        need(!busy&&!pending&&!completed,'ORIGINAL_DISPATCH_REPLAY');busy=true;
        const bytes=Buffer.from(raw),q=parseOriginalReceiptRequest(bytes);
        need(q.step===(['CAPTURE','ADOPT','FINISH'] as const)[stepIndex]&&hex(challenge),'ORIGINAL_DISPATCH_SEQUENCE');
        held(q,signal,'BEFORE');
        const proofSha256=q.step==='FINISH'?await confirm(q,signal,()=>held(q,signal,'BEFORE')):null;
        held(q,signal,'BEFORE');
        need(q.step!=='FINISH'||hex(proofSha256),'ORIGINAL_DISPATCH_TERMINAL_DENIED');
        const signed=await provider.evidence(Buffer.from(bytes),challenge,proofSha256,signal);held(q,signal,'BEFORE');
        need(Buffer.isBuffer(signed)&&signed.length>=1&&signed.length<=32768,'ORIGINAL_DISPATCH_EVIDENCE_DENIED');
        pending=Object.freeze({requestSha256:digest(bytes),proofSha256,step:q.step});
        return Buffer.from(signed);
      }catch(e){invalidate();throw e;}finally{busy=false;}
    },
    async dispatch(q:ReceiptRequest,requestSha256:string,proofSha256:string|null,signal:AbortSignal){
      try{
        need(!busy&&!completed&&!!pending&&pending.step===q.step&&pending.requestSha256===requestSha256&&digest(canonical(q))===requestSha256&&pending.proofSha256===proofSha256,'ORIGINAL_DISPATCH_EVIDENCE_MISMATCH');
        busy=true;pending=undefined;held(q,signal,'BEFORE');
        await owner.dispatch(q,requestSha256,proofSha256,signal);held(q,signal,'AFTER');
        stepIndex++;completed=q.step==='FINISH';
        return Object.freeze({requestSha256,status:'LOCAL_CUSTODY_STATUS_ONLY' as const});
      }catch(e){invalidate();throw e;}finally{busy=false;}
    },
  });
}
