import {PostgresLifecycleWitness,type ScheduledWitnessEnrollment,type ScheduledWitnessNativeBoundary} from '../src/security/postgres-lifecycle-witness.js';
import type {ScheduledAgentV6Binding} from '../src/agent/windows-scheduled-v6-evidence.js';
import {reviewInstallerRecoveryEnrollment} from './installer-recovery-enrollment-review.js';

type ReviewArgs=Parameters<typeof reviewInstallerRecoveryEnrollment>;
const deny=():never=>{throw Error('INSTALLER_SCHEDULED_WITNESS_ENROLLMENT_DENIED');};
const taskFields=['deviceId','installationId','bootEpoch','sourceCommit','taskName','taskDefinitionSha256','principalSid','sessionId','runtimeManifestSha256','launcherSha256','helperSha256','launcherIdentity','helperIdentity'] as const;

/** Private composition of AI03's actual existing witness. Inputs must already
 * be authenticated by the independently enrolled provider, not HTTP/CLI
 * objects. No native-verifier fallback; no local ledger or new transport.
 * The returned methods are consumption/status only, not activation grants.
 */
export function bindInstallerScheduledWitness(witness:PostgresLifecycleWitness,
  enrollment:ScheduledWitnessEnrollment,native:ScheduledWitnessNativeBoundary,
  ...review:ReviewArgs){
  if(!(witness instanceof PostgresLifecycleWitness)||!native||
    typeof native.verifyForwardLocked!=='function'||typeof native.verifyReleaseLocked!=='function'||
    typeof native.verifyTerminalLocked!=='function')return deny();
  const e=structuredClone(enrollment),b:ScheduledAgentV6Binding=structuredClone(review[2]);
  const r=structuredClone(review[1]);
  if(!e?.task||!taskFields.every(k=>e.task[k]===b[k])||
    e.ownerAccountId!==r.ownerAccountId||e.ownerEpoch!==r.ownerEpoch||
    e.directoryHead!==r.directoryHead||e.deviceEpoch!==r.deviceEpoch||
    e.sessionEpoch!==r.sessionEpoch)return deny();
  const status=reviewInstallerRecoveryEnrollment(review[0],r,b,review[3],review[4],review[5]);
  // The actual witness owns provenance, locks, generation/restore-safe
  // consumption and terminal verification. Do not equate a consumed receipt
  // to a native creation, resume or cleanup permit.
  const scheduled=witness.bindScheduledV6(e,native);
  return Object.freeze({status,scheduled,activationAuthorized:false as const,
    releaseAuthorized:false as const,nativeTerminalFenceEstablished:false as const});
}
