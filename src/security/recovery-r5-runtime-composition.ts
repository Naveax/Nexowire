import {isIP} from 'node:net';
import {assertIndependentRecoverySigner,type ProtectedTransferServicesStartup} from './protected-transfer-services-startup.js';
import {prepareProtectedRecoveryRuntimeComposition,ProtectedRecoveryRuntimeAdmission} from './recovery-provider-runtime-admission.js';
import {observeInstallerLedgerSqliteCorrespondence,type InstallerObserverCorrespondenceInput,type InstallerObserverCorrespondenceRequest} from './installer-observer-correspondence.js';

// Only the evidence-preparation part of the existing composition root.
// Never open a pool/listener, invoke a native callback, or return a permit.
function inspect(c:ProtectedTransferServicesStartup):readonly unknown[]{
  const {core,transfer,selection,rollbackGuard}=c;
  const databases=[core.database,transfer.database,selection.database];
  const d=databases[0];
  if(!d||!d.host||!d.database||!d.caPem||!Number.isInteger(d.port)||d.port<1||d.port>65535||
    databases.some(v=>!v||v.host!==d.host||v.port!==d.port||v.database!==d.database||v.caPem!==d.caPem))
    throw Error('R5_COMPOSITION_DATABASE_DIVERGED');
  const hosts=[core.host,c.transferHost,c.selectionHost],ports=[core.port,c.transferPort,c.selectionPort];
  if(hosts.some(v=>typeof v!=='string'||isIP(v)===0)||ports.some(v=>!Number.isInteger(v)||v<1||v>65535)||new Set(ports).size!==3)
    throw Error('R5_COMPOSITION_ENDPOINT_DENIED');
  const callbacks=[core.verifyProvenance,core.readProtectedBroker,core.verifyOwnerRevocation,core.verifyNativeDrain,
    core.readNativeDrainProof,c.verifyTransferRuntimeDrain,transfer.server.verifyIndependentProvenance,selection.authority.verifyProvenance];
  if(!rollbackGuard||!core.nativeCompletion||!selection.nativeEvidence||callbacks.some(v=>typeof v!=='function'))
    throw Error('R5_COMPOSITION_POLICY_MISSING');
  const keys={recoveryObserverPublicKeyPem:rollbackGuard.observerPublicKeyPem,
    coreObserverPublicKeyPem:core.nativeCompletion.observerPublicKeyPem,
    coreDispatchPrivateKeyPem:core.privateKeyPem,helperObserverPublicKeyPem:selection.nativeEvidence.observerPublicKeyPem};
  assertIndependentRecoverySigner(keys);
  // Compare the inspected values after asynchronous readback. This is a
  // configuration drift check, not an immutable OS configuration or custody.
  return [core,transfer,selection,rollbackGuard,core.nativeCompletion,selection.nativeEvidence,
    core.tls,core.credentials,transfer.authority,transfer.server,selection.authority,c.startupScope,
    ...databases,...databases.flatMap(v=>[v.host,v.port,v.database,v.caPem]),...hosts,...ports,...callbacks,
    ...Object.values(keys)];
}

export async function prepareR5ThreeListenerComposition(c:ProtectedTransferServicesStartup,
  provider:ProtectedRecoveryRuntimeAdmission,raw:Uint8Array,signal?:AbortSignal){
  signal?.throwIfAborted();if(c.r6RuntimeAdmission!==undefined&&c.r6RuntimeAdmission!==provider)throw Error('R6_COMPOSITION_PROVIDER_MISMATCH');const before=inspect(c);
  const result=await prepareProtectedRecoveryRuntimeComposition(c,provider,raw,signal);
  signal?.throwIfAborted();const after=inspect(c);
  if(before.length!==after.length||before.some((v,i)=>!Object.is(v,after[i])))
    throw Error('R5_COMPOSITION_CHANGED_DURING_READBACK');
  return Object.freeze({...result,status:'R5_THREE_LISTENER_PREFLIGHT_ONLY' as const,
    providerCustodyVerified:false as const,listenerStarted:false as const});
}

/** Bind the actual startup configuration to the same R6 provider identity.
 * This is a configuration object, not a cached permit or an activation API.
 * The real factory denies anchored R6 until its positive supervisor and all
 * participating writers exist. No legacy fallthrough. */
export function bindR6ThreeListenerRuntimeConfiguration(c:ProtectedTransferServicesStartup,provider:ProtectedRecoveryRuntimeAdmission){
  if(!(provider instanceof ProtectedRecoveryRuntimeAdmission)||
     (c.r6RuntimeAdmission!==undefined&&c.r6RuntimeAdmission!==provider))throw Error('R6_COMPOSITION_PROVIDER_MISMATCH');
  inspect(c);const bound=provider.bindCompositionClock(c);
  return Object.freeze({...bound,r6RuntimeAdmission:provider});
}

/** LAB compatibility only: existing callback-based signed evidence tests.
 * Do not use for product observer enrollment; use the authenticated method below.
 * Existing composition and existing independent recovery observer pin.
 * The new action must be provided by that protected observer, not by an
 * alternate signer or ledger. This pre-reservation evidence cannot open the
 * anchored startup gate or replace operation-specific native custody. */
export async function prepareR6InstallerObserverCorrespondence(c:ProtectedTransferServicesStartup,
  provider:ProtectedRecoveryRuntimeAdmission,input:InstallerObserverCorrespondenceInput,
  requestProof:InstallerObserverCorrespondenceRequest,signal?:AbortSignal){
  signal?.throwIfAborted();
  if(provider.hasAuthenticatedInstallerObserverEnrollment())throw Error('INSTALLER_OBSERVER_CALLBACK_DENIED');
  const bound=bindR6ThreeListenerRuntimeConfiguration(c,provider),before=inspect(c);
  const guard=c.rollbackGuard,approved=JSON.stringify(guard.approved);
  const operation=Object.freeze({...input.operation,head:Object.freeze({...input.operation.head})});
  provider.verifyEnrolledInstallerIntent(operation);
  const witness=bound.core.recoveryWitness;
  if(!witness)throw Error('R6_COMPOSITION_WITNESS_REQUIRED');
  const result=await observeInstallerLedgerSqliteCorrespondence({
    authorityId:witness.authorityId,storeId:witness.storeId,deviceId:bound.startupScope.targetDeviceId,
    observerPublicKeyPem:guard.observerPublicKeyPem,approved:guard.approved,clock:provider.runtimeClock(),requestProof,
  },{...input,operation},signal);
  provider.assertComposition(c);const after=inspect(c);
  if(before.length!==after.length||before.some((v,i)=>!Object.is(v,after[i]))||
     approved!==JSON.stringify(c.rollbackGuard.approved))throw Error('R5_COMPOSITION_CHANGED_DURING_READBACK');
  signal?.throwIfAborted();
  if(result.expiresMs<=provider.runtimeClock().now())throw Error('INSTALLER_OBSERVER_CORRESPONDENCE_DENIED');
  return result;
}

/** Product-facing read-only correspondence via the already enrolled provider.
 * No callback or endpoint supplied at the operation boundary. Positive native
 * custody and real anchored activation remain independent mandatory gates. */
export async function prepareR6AuthenticatedInstallerObserverCorrespondence(c:ProtectedTransferServicesStartup,
  provider:ProtectedRecoveryRuntimeAdmission,input:InstallerObserverCorrespondenceInput,signal?:AbortSignal){
  signal?.throwIfAborted();
  bindR6ThreeListenerRuntimeConfiguration(c,provider);const before=inspect(c);
  const approved=JSON.stringify(c.rollbackGuard.approved),guard=c.rollbackGuard;
  const result=await provider.observeAuthenticatedInstallerCorrespondence(input,guard,signal);
  provider.assertComposition(c);const after=inspect(c);
  if(before.length!==after.length||before.some((v,i)=>!Object.is(v,after[i]))||
    approved!==JSON.stringify(c.rollbackGuard.approved))throw Error('R5_COMPOSITION_CHANGED_DURING_READBACK');
  signal?.throwIfAborted();
  if(result.expiresMs<=provider.runtimeClock().now())throw Error('INSTALLER_OBSERVER_CORRESPONDENCE_DENIED');
  return result;
}
