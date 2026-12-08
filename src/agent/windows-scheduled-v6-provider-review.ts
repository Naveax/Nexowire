import {ProtectedRecoveryRuntimeAdmission,type RecoveryRuntimeRegistration} from '../security/recovery-provider-runtime-admission.js';
import {reviewScheduledAgentV6ForwardEvidence,reviewScheduledAgentV6Evidence,
  type ScheduledAgentV6ForwardReviewInput,type ScheduledAgentV6ReviewInput} from './windows-scheduled-v6-evidence.js';
import {reviewSystemAgentV6ForwardEvidence,reviewSystemAgentV6ReleaseEvidence,
  type SystemAgentPreloginPlan} from './windows-prelogin-lifecycle.js';

/** Existing provider correspondence before local installed-file/COM review.
 * Owner configuration only, not an RPC/HTTP request. The caller must obtain
 * current from the actual independent authenticated registration authority.
 * This comparison cannot establish that provenance or kernel boot mapping.
 * No consumption, activation, resume, assignment attestation or grant. */
export function bindRegisteredScheduledProviderReview(provider:ProtectedRecoveryRuntimeAdmission,
  current:RecoveryRuntimeRegistration){
  if(!(provider instanceof ProtectedRecoveryRuntimeAdmission))
    throw Error('SCHEDULED_TASK_REGISTRATION_PROVIDER_REQUIRED');
  const registered=Object.freeze(structuredClone(current));
  return Object.freeze({
    async reviewForward(plan:SystemAgentPreloginPlan,input:ScheduledAgentV6ForwardReviewInput){
      const snapshot=structuredClone(input);
      const signed=reviewScheduledAgentV6ForwardEvidence(snapshot);
      provider.assertRegisteredScheduledTaskReviewIdentity(registered,signed.verifiedBinding);
      const result=await reviewSystemAgentV6ForwardEvidence({...plan},snapshot);
      provider.assertRegisteredScheduledTaskReviewIdentity(registered,result.verifiedBinding);
      return Object.freeze({...result,nativeCustodyVerified:false as const});
    },
    async reviewRelease(plan:SystemAgentPreloginPlan,input:ScheduledAgentV6ReviewInput){
      const snapshot=structuredClone(input);
      const signed=reviewScheduledAgentV6Evidence(snapshot);
      provider.assertRegisteredScheduledTaskReviewIdentity(registered,signed.verifiedBinding);
      const result=await reviewSystemAgentV6ReleaseEvidence({...plan},snapshot);
      provider.assertRegisteredScheduledTaskReviewIdentity(registered,result.verifiedBinding);
      return Object.freeze({...result,nativeCustodyVerified:false as const});
    },
  });
}
