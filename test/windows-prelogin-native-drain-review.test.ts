import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {bindRecoveryEvidence,type RecoveryEvidenceBinding} from '../src/security/recovery-evidence-binding.js';
import type {Head,Scope,WriterFence} from '../src/security/recovery-authority-contract.js';
import type {RecoveryEvidenceChallenge} from '../src/security/recovery-boundary-evidence.js';
import {reviewPreloginRecoveryCommitment,preloginNativeAssignmentInventorySha256,preloginNativeDrainObservationSha256,reviewPreloginNativeDrainBinding,type PreloginNativeDrainObservation,type PreloginNativeTaskBinding,type PreloginNativeAssignmentDrain} from '../src/security/windows-prelogin-native-drain-review.js';

// Structural binding fixtures only; no signed provider or native drain is
// simulated as production acceptance. The locked wrapper uses AI02's verifier.
const h=(c:string)=>c.repeat(64);
const id='11111111-1111-4111-8111-111111111111';
const scope:Scope={authorityId:id,storeId:id,ownerAccountId:id,ownerEpoch:'1',directoryHead:h('a'),deviceId:id,
  installationLineageId:id,resourceId:id,bootId:id,sessionEpoch:id,generation:'1',purpose:'coordinated-uninstall',
  transactionSha256:h('b'),authorizationId:id,attemptId:id,requestId:id,challenge:h('c'),requestSha256:h('d'),
  bindingSha256:h('e'),envelopeSha256:h('f'),signerSpkiSha256:h('1'),deadlineMs:5000};
const head:Head={sequence:'1',hash:h('2')};
const scopeHash=createHash('sha256').update(JSON.stringify(Object.fromEntries(Object.entries(scope).sort(([a],[b])=>a<b?-1:a>b?1:0)))).digest('hex');
const challenge:RecoveryEvidenceChallenge={domain:'nexowire.lifecycle.boundary-evidence.v1',authorityId:id,storeId:id,scopeSha256:scopeHash,head,nonce:h('3')};
const expected:PreloginNativeTaskBinding={taskName:'Nexowire Prelogin Agent',taskMarker:'Nexowire controlled prelogin agent v1 '+id,
  taskDefinitionSha256:h('4'),launcherSha256:h('5'),helperSha256:h('6'),launcherIdentity:'1:2:3:4:5',helperIdentity:'6:7:8:9:10'};
const assignments:readonly PreloginNativeAssignmentDrain[]=[
  {attemptId:id,rootPid:21,rootCreationFiletime:'133000000000000001',guardianPid:20,guardianCreationFiletime:'133000000000000000',
    sessionId:0,jobIdentitySha256:h('a'),terminalReceiptSha256:h('b'),activeProcessCount:0,rootSignaled:true,guardianSignaled:true},
  {attemptId:'22222222-2222-4222-8222-222222222222',rootPid:31,rootCreationFiletime:'133000000000000003',guardianPid:30,guardianCreationFiletime:'133000000000000002',
    sessionId:0,jobIdentitySha256:h('c'),terminalReceiptSha256:h('d'),activeProcessCount:0,rootSignaled:true,guardianSignaled:true},
];
const observation:PreloginNativeDrainObservation={...expected,domain:'nexowire.lifecycle.prelogin-native-drain.v1',nonce:challenge.nonce,
  scopeSha256:scopeHash,nativeFenceSha256:h('7'),principalSid:'S-1-5-18',sessionId:0,observationKind:'HELD_JOB_AND_WRITER_INVENTORY',
  recoveryTerminalReceiptSha256:h('8'),assignmentInventorySha256:preloginNativeAssignmentInventorySha256(assignments),assignments,assignmentCount:2,drainedAssignmentCount:2,liveAssignmentCount:0,pendingAssignmentCount:0,
  unknownAssignmentCount:0,schedulerState:'DISABLED_NO_SCHEDULER_INSTANCES'};
const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'] as const;
const fence:WriterFence={authorityId:id,storeId:id,deviceId:id,installationLineageId:id,resourceId:id,bootId:id,generation:'1',
  directoryHead:scope.directoryHead,head,nativeFenceSha256:observation.nativeFenceSha256,expiresMs:4000,
  participants:writers.map(writer=>({writer,state:writer==='PRELOGIN_AGENT'?'DRAINED':'FENCED',
    evidenceSha256:writer==='PRELOGIN_AGENT'?preloginNativeDrainObservationSha256(observation):h('9')}))};
const review=(f:WriterFence=fence,o:PreloginNativeDrainObservation=observation,e:PreloginNativeTaskBinding=expected,now=1000)=>
  reviewPreloginNativeDrainBinding(scope,head,challenge,f,e,o,now,observation.recoveryTerminalReceiptSha256);

test('matching native evidence remains status only and never permits removal or release',()=>{
  const r=review();
  assert.equal(r.status,'NATIVE_DRAIN_EVIDENCE_MATCHED_MUTATION_UNAVAILABLE');
  assert.equal(r.activationAuthorized,false);assert.equal(r.uninstallAuthorized,false);assert.equal(r.leaseReleaseAuthorized,false);
});
test('foreign definition, launcher, helper or marker denies exact task binding',()=>{
  for(const key of ['taskDefinitionSha256','launcherSha256','helperSha256'] as const)
    assert.throws(()=>review(fence,observation,{...expected,[key]:h('0')}),/TASK_BINDING_DENIED/);
  assert.throws(()=>review(fence,observation,{...expected,taskMarker:expected.taskMarker+' install-attempt:'+id}),/TASK_BINDING_DENIED/);
});
test('scheduler-only, pending, unknown, live or incomplete inventory cannot prove native drain',()=>{
  for(const change of [{observationKind:'SCHEDULER_ONLY'},{pendingAssignmentCount:1},{unknownAssignmentCount:1},
    {liveAssignmentCount:1},{drainedAssignmentCount:1},{assignmentInventorySha256:''},{sessionId:1}]){
    assert.throws(()=>review(fence,{...observation,...change} as PreloginNativeDrainObservation),/NOT_DRAINED/);
  }
});
test('different boot, generation, resource, head, nonce or expired fence denies',()=>{
  for(const change of [{bootId:'other'},{generation:'2'},{resourceId:'other'},{head:{sequence:'2',hash:h('2')}},{nativeFenceSha256:h('0')}])
    assert.throws(()=>review({...fence,...change}),/FENCE_SCOPE_DENIED/);
  assert.throws(()=>review(fence,{...observation,nonce:h('0')}),/FENCE_SCOPE_DENIED/);
  assert.throws(()=>review(fence,observation,expected,4000),/FENCE_SCOPE_DENIED/);
});
test('all writer proofs and exact signed prelogin inventory digest required',()=>{
  assert.throws(()=>review({...fence,participants:fence.participants.filter(x=>x.writer!=='SCHEDULER_RELEASE')}),/WRITERS_INCOMPLETE/);
  assert.throws(()=>review({...fence,participants:[...fence.participants.slice(0,-1),fence.participants[0]!]}),/WRITERS_INCOMPLETE/);
  assert.throws(()=>review({...fence,participants:fence.participants.map(p=>p.writer==='PRELOGIN_AGENT'?{...p,state:'FENCED'}:p)}),/EVIDENCE_BINDING_DENIED/);
  assert.throws(()=>review(fence,{...observation,assignmentInventorySha256:h('0')}),/INVENTORY_DENIED/);
  const changed=[{...assignments[0]!,terminalReceiptSha256:h('0')},assignments[1]!];
  assert.throws(()=>review(fence,{...observation,assignments:changed,assignmentInventorySha256:preloginNativeAssignmentInventorySha256(changed)}),/EVIDENCE_BINDING_DENIED/);
});

test('raw assignment inventory rejects duplicate/reordered attempt, wrong incarnation and undrained job',()=>{
  assert.throws(()=>preloginNativeAssignmentInventorySha256([assignments[0]!,assignments[0]!]),/INVENTORY_DENIED/);
  assert.throws(()=>preloginNativeAssignmentInventorySha256([...assignments].reverse()),/INVENTORY_DENIED/);
  for(const change of [{rootPid:20},{rootCreationFiletime:'133000000000000000',guardianCreationFiletime:'133000000000000001'},
    {activeProcessCount:1},{rootSignaled:false},{guardianSignaled:false},{terminalReceiptSha256:''}]){
    assert.throws(()=>preloginNativeAssignmentInventorySha256([{...assignments[0]!,...change} as PreloginNativeAssignmentDrain]),/INVENTORY_DENIED/);
  }
  assert.throws(()=>review(fence,{...observation,assignmentCount:1,drainedAssignmentCount:1}),/INVENTORY_DENIED/);
});

test('existing recovery binding commits exact terminal receipt and rejects substitution',()=>{
  const b=Buffer.from('fixture-only independently observed evidence');
  const binding:RecoveryEvidenceBinding={purpose:'coordinated-uninstall',transactionIdentity:b,scope:b,ownerApproval:b,
    sqliteContinuity:b,writerFence:b,recoveryTaskAbsence:b,activationFence:b,runtimeManifest:b,
    releaseAnchor:b,runtimeHeldIdentity:b,helperHeldIdentity:b,terminalReceipt:b};
  const bound={...scope,...bindRecoveryEvidence(binding)};
  assert.equal(reviewPreloginRecoveryCommitment(bound,binding),createHash('sha256').update(b).digest('hex'));
  assert.throws(()=>reviewPreloginRecoveryCommitment(bound,{...binding,terminalReceipt:Buffer.from('changed')}),/RECOVERY_COMMITMENT_DENIED/);
  const {terminalReceipt:_,...missing}=binding;
  assert.throws(()=>reviewPreloginRecoveryCommitment(bound,missing),/RECOVERY_COMMITMENT_DENIED/);
  assert.throws(()=>review(fence,{...observation,recoveryTerminalReceiptSha256:h('0')}),/RECOVERY_COMMITMENT_DENIED/);
});
