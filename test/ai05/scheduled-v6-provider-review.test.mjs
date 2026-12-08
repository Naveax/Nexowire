import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {readFileSync,realpathSync} from 'node:fs';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';
import {ProtectedRecoveryRuntimeAdmission} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import {bindRegisteredScheduledProviderReview} from '../../src/agent/windows-scheduled-v6-provider-review.js';
import {scheduledAgentV6ForwardSigningBytes,scheduledAgentV6ReleaseSigningBytes,scheduledAgentV6ForwardEnvelopeSha256} from '../../src/agent/windows-scheduled-v6-evidence.js';
const sha=v=>createHash('sha256').update(v).digest('hex'),uid=randomUUID;
function key(){const k=generateKeyPairSync('ed25519'),der=k.publicKey.export({type:'spki',format:'der'});return {...k,der:der.toString('base64'),pin:{publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:sha(der)}};}
function fixture(){
 const r={authorityId:uid(),storeId:uid(),ownerAccountId:uid(),ownerEpoch:'4',directoryHead:sha('dir'),deviceId:uid(),installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',directoryId:uid(),directoryGeneration:'11',restoreEpoch:uid(),registrationSha256:sha('reg'),installationId:uid(),enrollmentId:uid(),grantOwnerId:uid(),deviceEpoch:uid()};
 const directory=key(),original=key(),restore=key(),ack=key(),forward=key(),release=key();
 const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
 const ps=Object.fromEntries(writers.map(w=>[w,w==='OWNER_DIRECTORY'?directory:key()]));
 // No network call is made; these placeholder TLS strings are configuration-only
 // for the actual provider constructor. Neither a TLS nor a native proof.
 const ep=(k,p)=>({...k.pin,endpoint:'https://127.0.0.1:1'+p,caPem:'-----BEGIN CERTIFICATE-----',clientCertificatePem:'-----BEGIN CERTIFICATE-----',clientKeyPem:'-----BEGIN PRIVATE KEY-----',serverSpkiSha256:sha('LAB unreachable TLS endpoint')});
 const w=new ProtectedRecoveryWitnessReadback({...ep(restore,'/v1/lifecycle/readback'),authorityId:r.authorityId,storeId:r.storeId,witnessPublicKeyPem:restore.pin.publicKeyPem,witnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256});
 const c={registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:directory.pin,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness:w,participants:Object.fromEntries(writers.map(n=>[n,ps[n].pin])),originalAuthorizationSignerSpkiSha256:original.pin.spkiSha256,restoreWitnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256},originalSigner:original.pin,directory:ep(directory,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(writers.map(n=>[n,ep(ps[n],'/v1/lifecycle/writer-evidence')])),ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:{serviceIdentity:'lab-ack',registrationReceiptSha256:sha('reg ack'),custodyReceiptSha256:sha('custody ack')}};
 const modulePath=process.platform==='win32'?realpathSync.native(process.env.NX_TEST_PRECISE_CLOCK_PATH):undefined;
 const clock=createRecoveryRuntimeClock(modulePath?{modulePath,moduleSha256:sha(readFileSync(modulePath))}:undefined);
 const provider=new ProtectedRecoveryRuntimeAdmission({...c,sharedClock:clock});
 const binding={deviceId:r.deviceId,installationId:r.installationId,bootEpoch:uid(),attemptId:uid(),sourceCommit:'a'.repeat(40),fenceGeneration:1,fenceSha256:sha('fence'),taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:sha('task'),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:sha('runtime'),launcherSha256:sha('launcher'),helperSha256:sha('helper'),launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:4:4:5'};
 return {provider,r,c,binding,forward,release};
}
// New owner-facing composition only: valid signatures do not permit a
// foreign installation or stale provider registration to reach local I/O.
// Existing durable-use adapter and ledger tests are not rerun here.
test('registered provider preflight denies signed foreign installation and stale current scope before prelogin readback',async()=>{
 const f=fixture(),r={...f.r};
 const pins={forwardSpkiBase64:f.forward.der,forwardSpkiSha256:f.forward.pin.spkiSha256,releaseSpkiBase64:f.release.der,releaseSpkiSha256:f.release.pin.spkiSha256};
 const plan=new Proxy({},{ownKeys(){assert.fail('local installed plan read before registration denial')},get(){assert.fail('local installed plan read before registration denial')}});
 const issue=b=>{const payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding:b,issuedAtMs:Date.now()-10,expiresAtMs:Date.now()+120000};return {...pins,nowMs:Date.now(),observed:b,forwardEnvelope:{payload,signature:sign(null,scheduledAgentV6ForwardSigningBytes(payload),f.forward.privateKey).toString('base64url')}};};
 const release=input=>{const assignment={rootPid:100,rootCreationFiletime:'133000000000000001',guardianPid:99,guardianCreationFiletime:'133000000000000000',sessionId:0};
  const payload={kind:'nexowire.scheduled-agent-v6.release.v1',binding:input.observed,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(input.forwardEnvelope),issuedAtMs:input.nowMs,expiresAtMs:input.nowMs+20000};
  return {...input,observedAssignment:assignment,releaseEnvelope:{payload,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(payload),f.release.privateKey).toString('base64url')}};
 };
 const review=bindRegisteredScheduledProviderReview(f.provider,r);
 for(const patch of [{installationId:uid()},{installationId:r.installationLineageId},{deviceId:uid()}]){
  const input=issue({...f.binding,...patch});
  await assert.rejects(review.reviewForward(plan,input),/SCHEDULED_TASK_REGISTRATION_DENIED/);
  await assert.rejects(review.reviewRelease(plan,release(input)),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 }
 const stale={...r,registrationSha256:sha('stale')};
 const frozen=bindRegisteredScheduledProviderReview(f.provider,stale);
 stale.registrationSha256=r.registrationSha256;
 await assert.rejects(frozen.reviewForward(plan,issue(f.binding)),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 await assert.rejects(frozen.reviewRelease(plan,release(issue(f.binding))),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 assert.throws(()=>bindRegisteredScheduledProviderReview({},r),/SCHEDULED_TASK_REGISTRATION_PROVIDER_REQUIRED/);
});
