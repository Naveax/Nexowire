import {ProtectedRecoveryRuntimeAdmission,type RecoveryRuntimeRegistration,type OperationParticipantReviewIdentity} from '../src/security/recovery-provider-runtime-admission.js';
import type {ScheduledAgentV6Binding} from '../src/agent/windows-scheduled-v6-evidence.js';

const hash=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&!/^0+$/.test(v);
const deny=():never=>{throw Error('INSTALLER_RECOVERY_ENROLLMENT_CORRESPONDENCE_DENIED');};

/** Private owner review only. Current registration and independently
 * authenticated boot association must be supplied by the actual provider
 * owner, never by HTTP/CLI input. No new enrollment, signer or consumption.
 * The existing provider compares its configured registration and role pins.
 * This comparison itself does NOT authenticate the source or prove custody. */
export function reviewInstallerRecoveryEnrollment(provider:ProtectedRecoveryRuntimeAdmission,
  current:RecoveryRuntimeRegistration,binding:ScheduledAgentV6Binding,
  enrolled:Readonly<{deviceId:string;installationId:string;bootEpoch:string;
    runtimeManifestSha256:string;hostPostSigningSha256:string}>,
  signedInventory:Readonly<{manifestSha256:string;hostPostSigningSha256:string}>,
  participants:Readonly<{forward:OperationParticipantReviewIdentity;release:OperationParticipantReviewIdentity}>){
  if(!(provider instanceof ProtectedRecoveryRuntimeAdmission))return deny();
  const r=structuredClone(current),b=structuredClone(binding),e=structuredClone(enrolled),
    inv=structuredClone(signedInventory),roles=structuredClone(participants);
  if(!roles?.forward||!roles?.release||
     roles.forward.participantSignerSpkiSha256===roles.release.participantSignerSpkiSha256||
     b.deviceId!==e.deviceId||b.installationId!==e.installationId||b.bootEpoch!==e.bootEpoch||
     r.deviceId!==e.deviceId||r.installationId!==e.installationId||
     b.principalSid!=='S-1-5-18'||b.sessionId!==0||
     !hash(e.runtimeManifestSha256)||!hash(e.hostPostSigningSha256)||
     b.runtimeManifestSha256!==e.runtimeManifestSha256||inv.manifestSha256!==e.runtimeManifestSha256||
     inv.hostPostSigningSha256!==e.hostPostSigningSha256)return deny();
  // bootId is not inferred to equal bootEpoch. Only the existing provider's
  // independently established boot association may supply e.bootEpoch.
  provider.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_FORWARD',r,b,roles.forward);
  provider.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_RELEASE',r,b,roles.release);
  return Object.freeze({status:'INSTALLER_RECOVERY_ENROLLMENT_MATCHED_STATUS_ONLY' as const,
    deviceId:b.deviceId,installationId:b.installationId,bootEpoch:b.bootEpoch,
    peerAuthenticated:false,bootAssociationAuthenticated:false,nativeCustodyVerified:false,
    releaseAuthorized:false,activationAuthorized:false});
}
