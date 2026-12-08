// Owner-side measurement adapter, placed next to AI05's existing scripts.
// No request object enters this function. The independently protected observer
// must own the already verified lifecycle review, original intent, enrollment,
// signed anchor reader and native held-state context. No new signing key or IPC.
// Existing AI05/AI04/AI02 exact verifiers are used; no replacement tree codec.
import {reviewInstallerProductEvidence} from './native-installer-release-review.mjs';
import {collectOfflineRecoveryEvidence} from './ai02-offline-recovery-evidence.js';
const deny=()=>{throw Error('INSTALLER_CORRESPONDENCE_MEASUREMENT_DENIED');};
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!=='0'.repeat(64);
const same=(a,b)=>a===b;
export async function measureEnrolledInstallerCorrespondence(owner,deadlineNs,signal){
  // owner is a protected composition object, not a request parameter or
  // public API. checkHeld must authenticate the already-held native session,
  // actual state/ledger/13-artifact identities, independent anchor and fence.
  if(!owner||typeof owner.checkHeld!=='function'||typeof deadlineNs!=='bigint'||!owner.input||!owner.approved)deny();
  const active=new AbortController();
  const abort=()=>active.abort();signal?.addEventListener('abort',abort,{once:true});
  const check=()=>{if(signal?.aborted||active.signal.aborted||process.hrtime.bigint()>=deadlineNs)deny();};
  const left=deadlineNs-process.hrtime.bigint();if(left<=0n||left>2500000000n){signal?.removeEventListener('abort',abort);deny();}
  const timer=setTimeout(abort,Math.max(1,Number(left/1000000n)));
  try{
    check();const before=await owner.checkHeld(active.signal);check();
    const keys=['sessionBinding','ledgerIdentitySha256','heldArtifactsSha256','stateInventorySha256','anchorReadbackSha256','fenceEvidenceSha256','scopeSha256'];
    if(!before||!keys.every(k=>hash(before[k]))||before.effectAuthorized!==false)deny();
    const first=Object.freeze(Object.fromEntries(keys.map(k=>[k,before[k]])));
    // Re-run actual existing read-only product verification using independently
    // enrolled inputs, not the remote preparation or supplied digest fields.
    // This checks the exact signed target/rollback membership, accepted anchor,
    // NWJOB6 forward evidence and approved offline SQLite baseline.
    const preparation=await reviewInstallerProductEvidence(owner.review,owner.intent,{...owner.input,signal:active.signal});check();
    // Existing collector independently produces approved/current state digest
    // and SQLite status. Do not derive either from original ledger evidence.
    // Its approved state convention is treeSha256; any other convention is
    // unsupported until the existing independent verifier is provisioned.
    const evidence=await collectOfflineRecoveryEvidence({...owner.input.recovery,purpose:'rollback-review'});check();
    const approved=owner.approved;
    if(evidence.writerFenced!==false||evidence.productionRollbackAuthorized!==false||evidence.productionUninstallAuthorized!==false||
      evidence.currentStateSha256!==preparation.sqliteBaselineSha256||evidence.approvedStateSha256!==approved.approvedStateSha256||
      evidence.currentStateSha256!==approved.sqliteTreeSha256||evidence.sqliteStatus.sqliteRecords!==approved.sqliteRecords||
      evidence.runtimeManifestSha256!==preparation.rollbackRuntimeManifestSha256||evidence.sqliteStatus.unknown!==0||evidence.sqliteStatus.inProgress!==0||
      ['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'].some(k=>preparation[k]!==false))deny();
    const after=await owner.checkHeld(active.signal);check();
    if(!after||after.effectAuthorized!==false||!keys.every(k=>same(first[k],after[k])))deny();
    return Object.freeze({preparation,sqliteBaselineSha256:evidence.currentStateSha256,approvedStateSha256:evidence.approvedStateSha256,
      sqliteRecords:evidence.sqliteStatus.sqliteRecords,stateInventorySha256:first.stateInventorySha256,anchorReadbackSha256:first.anchorReadbackSha256});
  }finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);}
}
