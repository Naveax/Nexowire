// Shared type-only contract extracted from exact V3 review implementation.
// This module contains no runtime orchestration, key material or effect APIs.
// Historical review source stays byte-identical for its accepted fixture;
// AI08 owns excluding review-only implementation from all release artifacts.
import type {DispatchStoreConnection} from '../agent/postgres-broker-dispatch-authority.js';

export type RecoveryPurpose = 'rollback' | 'coordinated-uninstall';
export type Scope = Readonly<{
  authorityId:string; storeId:string; ownerAccountId:string; ownerEpoch:string;
  directoryHead:string; deviceId:string; installationLineageId:string;
  resourceId:string; bootId:string; sessionEpoch:string; generation:string;
  purpose:RecoveryPurpose; transactionSha256:string; authorizationId:string;
  attemptId:string; requestId:string; challenge:string; requestSha256:string;
  bindingSha256:string; envelopeSha256:string; signerSpkiSha256:string;
  deadlineMs:number;
}>;
export type Head = Readonly<{sequence:string; hash:string}>;
export type Transition = Readonly<{kind:'CONSUME'|'TERMINAL'; scope:Scope;
  leaseId:string; previous:Head; next:Head; originalConsume?:Head; terminal?:Readonly<{outcome:'APPLIED'|'NO_EFFECT'; evidenceSha256:string}>; operator?:Readonly<{ownerAccountId:string;ownerEpoch:string;directoryHead:string}>}>;
// Exact, independently authenticated participant receipts. All relevant writers
// must be fenced or permanently drained; no implicit waiver for missing paths.
export type Writer='PRELOGIN_AGENT'|'NATIVE_AGENT'|'SYSTEM_HUB'|'BROKER'|'HELPER_RUNTIME'|
  'HELPER_DEPLOYMENT'|'MANUAL'|'SCHEDULER_FORWARD'|'SCHEDULER_RELEASE'|'TRANSFER_SOURCE'|
  'TRANSFER_TARGET'|'CORE_WRITER'|'OWNER_DIRECTORY';
export type WriterFence=Readonly<{authorityId:string;storeId:string;deviceId:string;installationLineageId:string;
  resourceId:string;bootId:string;generation:string;directoryHead:string;head:Head;nativeFenceSha256:string;
  expiresMs:number;participants:readonly Readonly<{writer:Writer;state:'FENCED'|'DRAINED';evidenceSha256:string}>[]}>;
// Production implementations MUST authenticate exact bytes and validate independent
// directory, signer inventory, custody, evidence and native fence; no boolean-only
// provenance shim and no default implementation. External CAS also compares
// current owner directory head and atomically rejects stale generation/scope.
export interface IndependentRecoveryBoundary {
  admit(raw:Uint8Array):Promise<Scope>;
  // Must use bounded I/O and finish all access to db before returning/throwing.
  verifyLocked(db:DispatchStoreConnection, scope:Scope, head:Head):Promise<WriterFence>;
  // Durable, restore-external pending reservation before any SQL staging or
  // append. Persist exact transition and deny new admission even on lost reply.
  // A terminal may replace only its exact already consumed original pending.
  // Prepare does not advance the committed witness head or issue permission.
  preparePending(t:Transition):Promise<Readonly<{transitionSha256:string;state:'PENDING'}>>;
  // Provider atomically compares owner directory head, original resource generation
  // and previous head; records durable pending transition before replying. A
  // terminal append compares separately authenticated CURRENT operator epoch.
  compareAndAppend(t:Transition):Promise<Readonly<{head:Head; transitionKind:Transition['kind']; leaseId:string; directoryHead:string}>>;
  // Must persist freeze outside PG backup domain. A failed freeze RPC never
  // licenses retry: provider must deny pending/unresolved attempts on admission.
  freezeUnknown(t:Transition,reason:string):Promise<void>;
  verifyTerminalLocked(db:DispatchStoreConnection, original:Transition, terminal:NonNullable<Transition['terminal']>, operatorEvidence:Uint8Array):Promise<NonNullable<Transition['operator']>>; // independently authenticate current operator and original native drain
  readback(t:Transition):Promise<void>; // independent head + exact DB commit + current owner/fence
}
export type EffectAck = Readonly<{domain:'nexowire.recovery.consume-ack.v1'; scope:Scope;
  leaseId:string; head:Head; state:'CONSUMED'; issuedMs:number; expiresMs:number}>;
export interface RecoveryAckBoundary {
  // Separate recovery key, exact signed bytes, independently enrolled SPKI.
  signCommitted(ack:EffectAck):Promise<Uint8Array>;
  verifyForNativeEffect(bytes:Uint8Array, expected:EffectAck):Promise<void>;
}
