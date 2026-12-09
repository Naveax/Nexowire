import {ProtectedRecoveryRuntimeAdmission,type RecoveryRuntimeRegistration,
  type OperationParticipantReviewIdentity} from '../security/recovery-provider-runtime-admission.js';
import {reviewScheduledAgentV6ForwardEvidence,reviewScheduledAgentV6Evidence,
  type ScheduledAgentV6ForwardReviewInput,type ScheduledAgentV6ReviewInput} from './windows-scheduled-v6-evidence.js';
import {reviewSystemAgentV6ForwardEvidence,reviewSystemAgentV6ReleaseEvidence,
  type SystemAgentPreloginPlan} from './windows-prelogin-lifecycle.js';

type SchedulerParticipants=Readonly<{forward:OperationParticipantReviewIdentity;release:OperationParticipantReviewIdentity}>;

/** Owner-only reject-only composition, not a provider route.
 * Independently authenticated current registration, enrolled role identities
 * and native boot/assignment custody must come from the existing owners.
 * Configured pin matching alone authenticates neither peer nor native custody.
 * No consumption, activation, resume or grant. */
export function bindRegisteredScheduledProviderReview(provider:ProtectedRecoveryRuntimeAdmission,
  current:RecoveryRuntimeRegistration,participants:SchedulerParticipants){
  if(!(provider instanceof ProtectedRecoveryRuntimeAdmission))
    throw Error('SCHEDULED_TASK_REGISTRATION_PROVIDER_REQUIRED');
  if(!participants?.forward||!participants?.release)
    throw Error('SCHEDULED_TASK_PARTICIPANT_REVIEW_REQUIRED');
  const registered=Object.freeze(structuredClone(current));
  const roles=Object.freeze(structuredClone(participants));
  if(roles.forward.participantSignerSpkiSha256===roles.release.participantSignerSpkiSha256)
    throw Error('SCHEDULED_TASK_PARTICIPANT_REVIEW_REQUIRED');
  const clock=provider.runtimeClock();
  return Object.freeze({
    async reviewForward(plan:SystemAgentPreloginPlan,input:ScheduledAgentV6ForwardReviewInput){
      const start=clock.sample(),snapshot={...structuredClone(input),nowMs:start.wallMs};
      const signed=reviewScheduledAgentV6ForwardEvidence(snapshot);
      provider.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_FORWARD',registered,signed.verifiedBinding,roles.forward);
      const result=await reviewSystemAgentV6ForwardEvidence({...plan},snapshot);
      const time=clock.checked(start);
      reviewScheduledAgentV6ForwardEvidence({...snapshot,nowMs:time.expiryNow});
      provider.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_FORWARD',registered,result.verifiedBinding,roles.forward);
      return Object.freeze({...result,nativeCustodyVerified:false as const});
    },
    async reviewRelease(plan:SystemAgentPreloginPlan,input:ScheduledAgentV6ReviewInput){
      const start=clock.sample(),snapshot={...structuredClone(input),nowMs:start.wallMs};
      const signed=reviewScheduledAgentV6Evidence(snapshot);
      provider.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_RELEASE',registered,signed.verifiedBinding,roles.release);
      const result=await reviewSystemAgentV6ReleaseEvidence({...plan},snapshot);
      const time=clock.checked(start);
      reviewScheduledAgentV6Evidence({...snapshot,nowMs:time.expiryNow});
      provider.assertRegisteredScheduledTaskParticipantReviewIdentity('SCHEDULER_RELEASE',registered,result.verifiedBinding,roles.release);
      return Object.freeze({...result,nativeCustodyVerified:false as const});
    },
  });
}
