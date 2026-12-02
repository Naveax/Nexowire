// Non-authorizing bridge into the existing independent recovery evidence
// verifier. No scheduler mutation, provider factory, signing key, ledger
// transition or activation. Native observer inputs are not trusted merely
// because this module can parse them.
import {createHash} from 'node:crypto';
import {bindRecoveryEvidence,type RecoveryEvidenceBinding} from '../../src/security/recovery-evidence-binding.js';
import type {DispatchStoreConnection} from '../../src/agent/postgres-broker-dispatch-authority.js';
import type {Head,Scope,WriterFence} from '../../src/security/recovery-authority-contract.js';
import type {ProtectedRecoveryBoundaryEvidence,RecoveryEvidenceChallenge,AuthenticatedBoundaryEvidence} from '../../src/security/recovery-boundary-evidence.js';

export type PreloginNativeTaskBinding=Readonly<{
  taskName:'Nexowire Prelogin Agent';
  taskMarker:string;
  taskDefinitionSha256:string;
  launcherSha256:string;
  helperSha256:string;
  launcherIdentity:string;
  helperIdentity:string;
}>;
export type PreloginNativeAssignmentDrain=Readonly<{
  attemptId:string;
  rootPid:number;rootCreationFiletime:string;
  guardianPid:number;guardianCreationFiletime:string;
  sessionId:0;
  jobIdentitySha256:string;terminalReceiptSha256:string;
  activeProcessCount:0;rootSignaled:true;guardianSignaled:true;
}>;
export type PreloginNativeDrainObservation=Readonly<PreloginNativeTaskBinding&{
  domain:'nexowire.lifecycle.prelogin-native-drain.v1';
  nonce:string;
  scopeSha256:string;
  nativeFenceSha256:string;
  principalSid:'S-1-5-18';
  sessionId:0;
  observationKind:'HELD_JOB_AND_WRITER_INVENTORY';
  recoveryTerminalReceiptSha256:string;
  assignmentInventorySha256:string;
  assignments:readonly PreloginNativeAssignmentDrain[];
  assignmentCount:number;
  drainedAssignmentCount:number;
  liveAssignmentCount:0;
  pendingAssignmentCount:0;
  unknownAssignmentCount:0;
  schedulerState:'DISABLED_NO_SCHEDULER_INSTANCES';
}>;

const hash=/^[a-f0-9]{64}$/;
const stamp=/^[0-9]+:[0-9]+:[0-9]+:-?[0-9]+:-?[0-9]+$/;
const uuid='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const attemptPattern=new RegExp('^'+uuid+'$');
const marker=new RegExp('^Nexowire controlled prelogin agent v1 '+uuid+'(?: install-attempt:'+uuid+')?$');
const taskFields=['taskName','taskMarker','taskDefinitionSha256','launcherSha256','helperSha256','launcherIdentity','helperIdentity'] as const;
const observationFields=[...taskFields,'domain','nonce','scopeSha256','nativeFenceSha256','principalSid','sessionId','observationKind',
  'recoveryTerminalReceiptSha256','assignmentInventorySha256','assignments','assignmentCount','drainedAssignmentCount','liveAssignmentCount','pendingAssignmentCount','unknownAssignmentCount','schedulerState'];
const requiredWriters=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'] as const;
const canonical=(v:unknown):unknown=>Array.isArray(v)?v.map(canonical):v!==null&&typeof v==='object'?
  Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,canonical(x)])):v;
const digest=(v:unknown)=>createHash('sha256').update(JSON.stringify(canonical(v))).digest('hex');
const deny=(why:string):never=>{throw Error('PRELOGIN_NATIVE_DRAIN_'+why);};
const isHash=(v:unknown):v is string=>typeof v==='string'&&hash.test(v);
const isStamp=(v:unknown):boolean=>typeof v==='string'&&v.length<=160&&stamp.test(v);
const count=(v:unknown):boolean=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0;
const equal=(a:unknown,b:unknown)=>JSON.stringify(canonical(a))===JSON.stringify(canonical(b));

function checkBinding(value:PreloginNativeTaskBinding):void{
  if(value.taskName!=='Nexowire Prelogin Agent'||typeof value.taskMarker!=='string'||!marker.test(value.taskMarker)||
     !isHash(value.taskDefinitionSha256)||!isHash(value.launcherSha256)||!isHash(value.helperSha256)||
     !isStamp(value.launcherIdentity)||!isStamp(value.helperIdentity))deny('TASK_BINDING_DENIED');
}

const assignmentFields=['attemptId','rootPid','rootCreationFiletime','guardianPid','guardianCreationFiletime','sessionId',
  'jobIdentitySha256','terminalReceiptSha256','activeProcessCount','rootSignaled','guardianSignaled'];
const isPid=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>0&&v<=0xffffffff;
const isTicks=(v:unknown):v is string=>typeof v==='string'&&/^[1-9][0-9]{11,18}$/.test(v)&&BigInt(v)<=0x7fffffffffffffffn;
/** Check the exact raw inventory carried by the independently signed
 * observation. An empty inventory is not independently proven absence:
 * the enrolled observer still must establish completeness under custody. */
export function preloginNativeAssignmentInventorySha256(assignments:readonly PreloginNativeAssignmentDrain[]):string{
  if(!Array.isArray(assignments)||assignments.length>4096)deny('INVENTORY_DENIED');
  let last='';
  for(const a of assignments){
    if(!a||!equal(Object.keys(a).sort(),[...assignmentFields].sort())||
       typeof a.attemptId!=='string'||!attemptPattern.test(a.attemptId)||a.attemptId==='00000000-0000-0000-0000-000000000000'||a.attemptId<=last||
       !isPid(a.rootPid)||!isPid(a.guardianPid)||a.rootPid===a.guardianPid||
       !isTicks(a.rootCreationFiletime)||!isTicks(a.guardianCreationFiletime)||BigInt(a.guardianCreationFiletime)>BigInt(a.rootCreationFiletime)||
       a.sessionId!==0||!isHash(a.jobIdentitySha256)||!isHash(a.terminalReceiptSha256)||
       a.activeProcessCount!==0||a.rootSignaled!==true||a.guardianSignaled!==true)deny('INVENTORY_DENIED');
    last=a.attemptId;
  }
  return digest(assignments);
}

/** The digest is placed inside the existing PRELOGIN_AGENT signed
 * participant evidenceSha256 field by its independently enrolled observer.
 * This local function does not sign or attest the underlying facts. */
export function preloginNativeDrainObservationSha256(observation:PreloginNativeDrainObservation):string{
  if(!observation||!equal(Object.keys(observation).sort(),[...observationFields].sort()))deny('FORMAT_DENIED');
  checkBinding(observation);
  if(observation.domain!=='nexowire.lifecycle.prelogin-native-drain.v1'||
     !isHash(observation.nonce)||!isHash(observation.scopeSha256)||!isHash(observation.nativeFenceSha256)||
     observation.principalSid!=='S-1-5-18'||observation.sessionId!==0||
     observation.observationKind!=='HELD_JOB_AND_WRITER_INVENTORY'||!isHash(observation.recoveryTerminalReceiptSha256)||!isHash(observation.assignmentInventorySha256)||
     !count(observation.assignmentCount)||!count(observation.drainedAssignmentCount)||
     observation.assignmentCount!==observation.drainedAssignmentCount||observation.liveAssignmentCount!==0||
     observation.pendingAssignmentCount!==0||observation.unknownAssignmentCount!==0||
     observation.schedulerState!=='DISABLED_NO_SCHEDULER_INSTANCES')deny('NOT_DRAINED');
  if(preloginNativeAssignmentInventorySha256(observation.assignments)!==observation.assignmentInventorySha256||
     observation.assignments.length!==observation.assignmentCount)deny('INVENTORY_DENIED');
  return digest(observation);
}

/** Reuse the existing exact-byte recovery commitment. The terminal
 * receipt is pre-existing authenticated evidence; the fresh challenge
 * re-attests its digest, not a nonce-dependent replacement commitment. */
export function reviewPreloginRecoveryCommitment(scope:Scope,binding:RecoveryEvidenceBinding):string{
  const snapshot=structuredClone(binding);
  if(scope.purpose!=='coordinated-uninstall'||snapshot.purpose!==scope.purpose||
     !(snapshot.terminalReceipt instanceof Uint8Array))return deny('RECOVERY_COMMITMENT_DENIED');
  const commitment=bindRecoveryEvidence(snapshot);
  if(commitment.transactionSha256!==scope.transactionSha256||commitment.bindingSha256!==scope.bindingSha256)
    return deny('RECOVERY_COMMITMENT_DENIED');
  return createHash('sha256').update(snapshot.terminalReceipt).digest('hex');
}

/** Pure, status-only binding check. A structurally correct WriterFence passed
 * directly here is NOT authenticated; use the locked wrapper for real
 * signature/witness verification. No mutation caller may consume this result. */
export function reviewPreloginNativeDrainBinding(scope:Scope,head:Head,challenge:RecoveryEvidenceChallenge,
  fence:WriterFence,expected:PreloginNativeTaskBinding,observation:PreloginNativeDrainObservation,nowMs:number,expectedTerminalReceiptSha256:string){
  checkBinding(expected);
  const evidenceSha256=preloginNativeDrainObservationSha256(observation);
  if(scope.purpose!=='coordinated-uninstall'||challenge.domain!=='nexowire.lifecycle.boundary-evidence.v1'||
     challenge.authorityId!==scope.authorityId||challenge.storeId!==scope.storeId||challenge.scopeSha256!==digest(scope)||
     !equal(challenge.head,head)||challenge.nonce!==observation.nonce||observation.scopeSha256!==challenge.scopeSha256||
     !Number.isSafeInteger(nowMs)||!Number.isSafeInteger(scope.deadlineMs)||!Number.isSafeInteger(fence.expiresMs)||
     fence.expiresMs<=nowMs||fence.expiresMs>scope.deadlineMs||
     fence.authorityId!==scope.authorityId||fence.storeId!==scope.storeId||fence.deviceId!==scope.deviceId||
     fence.installationLineageId!==scope.installationLineageId||fence.resourceId!==scope.resourceId||
     fence.bootId!==scope.bootId||fence.generation!==scope.generation||fence.directoryHead!==scope.directoryHead||
     !equal(fence.head,head)||fence.nativeFenceSha256!==observation.nativeFenceSha256)deny('FENCE_SCOPE_DENIED');
  for(const field of taskFields)if(expected[field]!==observation[field])deny('TASK_BINDING_DENIED');
  if(!isHash(expectedTerminalReceiptSha256)||observation.recoveryTerminalReceiptSha256!==expectedTerminalReceiptSha256)
    deny('RECOVERY_COMMITMENT_DENIED');
  if(!Array.isArray(fence.participants)||!equal(fence.participants.map(x=>x.writer).sort(),[...requiredWriters].sort())||
     fence.participants.some(x=>(x.state!=='FENCED'&&x.state!=='DRAINED')||!isHash(x.evidenceSha256)))deny('WRITERS_INCOMPLETE');
  const prelogin=fence.participants.find(x=>x.writer==='PRELOGIN_AGENT');
  if(prelogin?.state!=='DRAINED'||prelogin.evidenceSha256!==evidenceSha256)deny('EVIDENCE_BINDING_DENIED');
  return Object.freeze({status:'NATIVE_DRAIN_EVIDENCE_MATCHED_MUTATION_UNAVAILABLE' as const,
    evidenceSha256,activationAuthorized:false as const,uninstallAuthorized:false as const,leaseReleaseAuthorized:false as const});
}

/** For the protected service's EXISTING lock/verification path. It obtains
 * the nonce from the real verifier, uses its actual signed proof + witness
 * checks and binds the independently observed task/inventory bytes to the
 * signed participant. Expected identity is from protected enrollment and
 * native readback, not an API caller. A live OS fence through effect and
 * terminal CAS still need the real provider. This function never unregisters. */
export async function reviewPreloginNativeDrainLocked(
  boundary:ProtectedRecoveryBoundaryEvidence,db:DispatchStoreConnection,scope:Scope,head:Head,
  expected:PreloginNativeTaskBinding,binding:RecoveryEvidenceBinding,
  readProof:(challenge:RecoveryEvidenceChallenge,signal:AbortSignal)=>Promise<Readonly<{
    proof:AuthenticatedBoundaryEvidence;nativeObservation:PreloginNativeDrainObservation;
  }>>,
){
  const frozenScope=Object.freeze({...scope}),frozenHead=Object.freeze({...head}),frozenExpected=Object.freeze({...expected});
  if(frozenScope.purpose!=='coordinated-uninstall')deny('FENCE_SCOPE_DENIED');
  checkBinding(frozenExpected);
  const terminalReceiptSha256=reviewPreloginRecoveryCommitment(frozenScope,binding);
  // Require the actual protected verifier implementation, not a caller
  // object's verifyLocked-shaped method. In-process protected service trust
  // remains required; this is not a sandbox against hostile JavaScript.
  const {ProtectedRecoveryBoundaryEvidence:Verifier}=await import('../../src/security/recovery-boundary-evidence.js');
  if(!(boundary instanceof Verifier))deny('PROVIDER_UNAVAILABLE');
  let captured:Readonly<{challenge:RecoveryEvidenceChallenge;observation:PreloginNativeDrainObservation}>|undefined;
  const fence=await Verifier.prototype.verifyLocked.call(boundary,db,frozenScope,frozenHead,async(challenge,signal)=>{
    if(captured||signal.aborted)deny('READBACK_UNKNOWN');
    const reply=await readProof(challenge,signal);
    if(signal.aborted)deny('READBACK_UNKNOWN');
    const observation=Object.freeze(structuredClone(reply.nativeObservation));
    preloginNativeDrainObservationSha256(observation);
    captured=Object.freeze({challenge:Object.freeze({...challenge,head:Object.freeze({...challenge.head})}),observation});
    return structuredClone(reply.proof);
  });
  if(!captured)return deny('READBACK_UNKNOWN');
  return reviewPreloginNativeDrainBinding(frozenScope,frozenHead,captured.challenge,fence,frozenExpected,captured.observation,Date.now(),terminalReceiptSha256);
}
