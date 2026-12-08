// The installer preparation result is never accepted from a caller here.
// Reuse the existing protected AI02 composition and independent rollback
// observer; this function does not reserve, launch, settle or mutate.
import {reviewInstallerProductEvidence} from './native-installer-release-review.mjs';
import {bindR6ThreeListenerRuntimeConfiguration,prepareR6AuthenticatedInstallerObserverCorrespondence} from '../src/security/recovery-r5-runtime-composition.js';

export async function reviewInstallerProductObserverCorrespondence(review,intent,input,observer){
  const {signal}=input,{composition,provider}=observer;
  if(Object.hasOwn(observer,'requestProof'))throw Error('INSTALLER_OBSERVER_CALLBACK_DENIED');
  signal?.throwIfAborted();
  // This verifies the target against the actual provider's enrolled device,
  // not a second caller-provided device pin. Boot/task identity and durable
  // consume/release still require the independent scheduled authority.
  bindR6ThreeListenerRuntimeConfiguration(composition,provider);
  const deviceId=composition.startupScope.targetDeviceId;
  const operation=structuredClone(input.operation),original=structuredClone(input.original),scheduled=structuredClone(input.scheduled);
  if(!scheduled?.observed||scheduled.observed.deviceId!==deviceId)throw Error('INSTALLER_SCHEDULED_DEVICE_BINDING_DENIED');
  const preparation=await reviewInstallerProductEvidence(review,intent,{...input,operation,original,scheduled,signal});
  if(composition.startupScope.targetDeviceId!==deviceId)throw Error('INSTALLER_SCHEDULED_DEVICE_BINDING_DENIED');
  signal?.throwIfAborted();
  const correspondence=await prepareR6AuthenticatedInstallerObserverCorrespondence(composition,provider,
    {binding:intent.binding,operation,original,preparation},signal);
  signal?.throwIfAborted();
  return Object.freeze({preparation,correspondence});
}
