import {ScheduledAgentV6UseLedger} from './windows-scheduled-v6-use-ledger.js';
import type {ScheduledAgentV6Binding} from './windows-scheduled-v6-evidence.js';

// The private off-host provider must provision this scope independently of
// any forward/release request and authenticate the actual OS observations.
// No guessed bootId/bootEpoch mapping, task XML codec or local installer DB.
type RegisteredTask=Readonly<Omit<ScheduledAgentV6Binding,'attemptId'|'fenceGeneration'|'fenceSha256'>>;
const fields=['deviceId','installationId','bootEpoch','sourceCommit','taskName',
  'taskDefinitionSha256','principalSid','sessionId','runtimeManifestSha256',
  'launcherSha256','helperSha256','launcherIdentity','helperIdentity'] as const satisfies readonly (keyof RegisteredTask)[];
const deny=():never=>{throw Error('SCHEDULED_AGENT_V6_REGISTERED_TASK_BINDING_DENIED');};

type ForwardInput=Parameters<ScheduledAgentV6UseLedger['consumeForward']>[0];
type ReleaseInput=Parameters<ScheduledAgentV6UseLedger['consumeRelease']>[0];

/** Existing ledger composition only. No route, schema, signer, effect grant
 * or native launch. Do not construct from operation input. The existing
 * provider must separately authenticate the enrollment, held task definition,
 * unique boot epoch and suspended assignment, and protect against DB restore.
 * An accepted signed binding is not proof of these external facts. */
export function bindRegisteredScheduledAgentV6Use(ledger:ScheduledAgentV6UseLedger,registered:RegisteredTask){
  if(!(ledger instanceof ScheduledAgentV6UseLedger)||!registered)deny();
  const scope=Object.freeze(structuredClone(registered));
  if(Object.keys(scope).length!==fields.length||!fields.every(k=>Object.hasOwn(scope,k))||
     !['Nexowire Prelogin Agent','Nexowire Native Agent'].includes(scope.taskName)||
     !Number.isSafeInteger(scope.sessionId)||scope.sessionId<0||
     fields.filter(k=>k!=='sessionId').some(k=>typeof scope[k]!=='string'||!scope[k])||
     ['deviceId','installationId','bootEpoch'].some(k=>(scope as Record<string,unknown>)[k]==='00000000-0000-0000-0000-000000000000')||
     !/^[a-f0-9]{64}$/.test(scope.taskDefinitionSha256)||scope.taskDefinitionSha256==='0'.repeat(64))
    deny();
  const checked=<T extends ForwardInput>(input:T):T=>{
    const snapshot=structuredClone(input);
    if(!snapshot.observed||!fields.every(k=>snapshot.observed[k]===scope[k]))deny();
    return snapshot;
  };
  return Object.freeze({
    consumeForward(input:ForwardInput){
      const result=ledger.consumeForward(checked(input));
      return Object.freeze({...result,registeredTaskBindingMatched:true as const,nativeCustodyVerified:false as const});
    },
    consumeRelease(input:ReleaseInput){
      const result=ledger.consumeRelease(checked(input));
      return Object.freeze({...result,registeredTaskBindingMatched:true as const,nativeCustodyVerified:false as const});
    },
  });
}
