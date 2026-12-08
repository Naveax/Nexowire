// Existing AI05/AI02/AI01 verifier composition, observer-owned inputs only.
// Place next to the existing scripts in the coordinated owner checkout.
import {reviewInstallerProductEvidence} from './native-installer-release-review.mjs';
import {inspectOfflineSqliteStatus,assertOfflineSqliteNoUnresolvedOperations} from '../src/hub/sqlite-rollback-offline-evidence.js';
import {compareAcceptedCoreRuntimeHeldInventory} from '../src/security/core-runtime-package-manifest.js';
const deny=()=>{throw Error('INSTALLER_CORRESPONDENCE_MEASUREMENT_DENIED');};
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!=='0'.repeat(64);
const canon=v=>JSON.stringify(v,undefined,0);
const keys=['sessionBinding','ledgerIdentitySha256','ledgerRawSha256','heldArtifactsSha256','stateInventorySha256','anchorReadbackSha256','fenceEvidenceSha256','scopeSha256'];
const runtimeKeys=['manifestSha256','signatureFileSha256','inventorySha256','files','payloadBytes'];
function runtime(v){
  if(!v||Object.keys(v).length!==5||!runtimeKeys.slice(0,3).every(k=>hash(v[k]))||!runtimeKeys.slice(3).every(k=>Number.isSafeInteger(v[k])&&v[k]>0))deny();
  return Object.freeze(Object.fromEntries(runtimeKeys.map(k=>[k,v[k]])));
}
export async function measureEnrolledInstallerCorrespondence(owner,deadlineNs,signal){
  if(!owner||typeof owner.checkHeld!=='function'||typeof owner.readAcceptedRuntime!=='function'||typeof deadlineNs!=='bigint'||!owner.input||!owner.approved)deny();
  const active=new AbortController(),abort=()=>active.abort();signal?.addEventListener('abort',abort,{once:true});
  const check=()=>{if(signal?.aborted||active.signal.aborted||process.hrtime.bigint()>=deadlineNs)deny();};
  const left=deadlineNs-process.hrtime.bigint();if(left<=0n||left>2500000000n){signal?.removeEventListener('abort',abort);deny();}
  const timer=setTimeout(abort,Math.max(1,Number(left/1000000n)));
  try{
    check();const before=await owner.checkHeld(active.signal);check();
    if(!before||!keys.every(k=>hash(before[k]))||before.effectAuthorized!==false)deny();
    const first=Object.freeze(Object.fromEntries(keys.map(k=>[k,before[k]]))),observed=runtime(before.acceptedRuntimeMeasurement);
    const approved=Object.freeze({...owner.approved}),r=owner.input.recovery,baseline=Object.freeze({...r.approved});
    const roots=[r.currentOfflineRoot,r.preservedOfflineRoot];
    // The existing AI02 collector convention uses the approved full-state
    // tree digest. It never equates this with original ledgerEvidenceSha256.
    if(approved.approvedStateSha256!==baseline.treeSha256||approved.sqliteTreeSha256!==baseline.treeSha256||approved.sqliteRecords!==baseline.sqliteRecords||!hash(baseline.runtimeManifestSha256))deny();
    // Existing AI01 exact 013cbfd3 accepted-only verifier. The private owner
    // must provide the actual retained manifest/signature bytes and the live
    // five-field native measurement; do not manufacture it from manifest JSON.
    const acceptedInput=await owner.readAcceptedRuntime(active.signal);check();
    if(!acceptedInput||!acceptedInput.candidate||!(acceptedInput.signatureFileBytes instanceof Uint8Array))deny();
    const accepted=await compareAcceptedCoreRuntimeHeldInventory(acceptedInput.candidate,acceptedInput.signatureFileBytes,observed);check();
    if(accepted.status!=='ACCEPTED_RUNTIME_HELD_INVENTORY_MATCHED_STATUS_ONLY'||accepted.nativeCustodyVerified!==false||accepted.activationAuthorized!==false||accepted.effectAuthorized!==false||accepted.manifestSha256!==baseline.runtimeManifestSha256||accepted.inventorySha256!==observed.inventorySha256||accepted.signatureFileSha256!==observed.signatureFileSha256)deny();
    // Independently run the existing AI05 review over observer-owned inputs.
    // It already invokes readSqliteHelperRollbackReview -> collectOfflineRecoveryEvidence,
    // which verifies actual current/preserved tree, accepted anchor, schema,
    // terminal statuses and approved counts. Do not perform a redundant second
    // full tree/release review inside the short RPC deadline.
    const preparation=await reviewInstallerProductEvidence(owner.review,owner.intent,{...owner.input,signal:active.signal});check();
    if(preparation.rollbackRuntimeManifestSha256!==accepted.manifestSha256||preparation.acceptedReleaseManifestSha256!==accepted.manifestSha256||preparation.acceptedReleaseSequence!==accepted.releaseSequence||preparation.sqliteBaselineSha256!==baseline.treeSha256||['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'].some(k=>preparation[k]!==false))deny();
    // Independent current/preserved status readback under the same actual held
    // state; the existing collector has already authenticated the full tree.
    const a=inspectOfflineSqliteStatus(roots[0]);check();const b=inspectOfflineSqliteStatus(roots[1]);check();
    assertOfflineSqliteNoUnresolvedOperations(a);assertOfflineSqliteNoUnresolvedOperations(b);
    if(canon(a)!==canon(b)||a.sqliteRecords!==baseline.sqliteRecords||a.schemaVersion!==1)deny();
    const after=await owner.checkHeld(active.signal);check();
    if(!after||after.effectAuthorized!==false||!keys.every(k=>first[k]===after[k])||canon(runtime(after.acceptedRuntimeMeasurement))!==canon(observed)||canon(owner.approved)!==canon(approved)||canon(r.approved)!==canon(baseline)||r.currentOfflineRoot!==roots[0]||r.preservedOfflineRoot!==roots[1])deny();
    return Object.freeze({preparation,sqliteBaselineSha256:preparation.sqliteBaselineSha256,approvedStateSha256:baseline.treeSha256,sqliteRecords:a.sqliteRecords,stateInventorySha256:first.stateInventorySha256,anchorReadbackSha256:first.anchorReadbackSha256,acceptedRuntimeMeasurement:observed});
  }finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);}
}

// Protected owner converts its remaining monotonic budget at IPC dispatch.
// Never transfer an absolute Python monotonic epoch to another process.
// The outer server still enforces its original deadline, including transit.
export function measureEnrolledInstallerCorrespondenceRemaining(owner,remainingMs,signal){
  if(!Number.isSafeInteger(remainingMs)||remainingMs<=0||remainingMs>2500||signal?.aborted)deny();
  return measureEnrolledInstallerCorrespondence(owner,process.hrtime.bigint()+BigInt(remainingMs)*1000000n,signal);
}
