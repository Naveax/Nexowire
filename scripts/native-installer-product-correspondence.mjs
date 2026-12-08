// The installer preparation result is never accepted from a caller here.
// Reuse the existing protected AI02 composition and independent rollback
// observer; this function does not reserve, launch, settle or mutate.
import {reviewInstallerProductEvidence} from './native-installer-release-review.mjs';
import {prepareR6AuthenticatedInstallerObserverCorrespondence} from '../src/security/recovery-r5-runtime-composition.js';

export async function reviewInstallerProductObserverCorrespondence(review,intent,input,observer){
  const {signal}=input,{composition,provider}=observer;
  if(Object.hasOwn(observer,'requestProof'))throw Error('INSTALLER_OBSERVER_CALLBACK_DENIED');
  signal?.throwIfAborted();
  const operation=structuredClone(input.operation),original=structuredClone(input.original);
  const preparation=await reviewInstallerProductEvidence(review,intent,{...input,operation,original,signal});
  signal?.throwIfAborted();
  const correspondence=await prepareR6AuthenticatedInstallerObserverCorrespondence(composition,provider,
    {binding:intent.binding,operation,original,preparation},signal);
  signal?.throwIfAborted();
  return Object.freeze({preparation,correspondence});
}
