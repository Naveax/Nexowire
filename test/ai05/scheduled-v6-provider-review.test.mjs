import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,X509Certificate} from 'node:crypto';
import {readFileSync,realpathSync,mkdtempSync,rmSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';
import {ProtectedRecoveryRuntimeAdmission} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import {bindRegisteredScheduledProviderReview} from '../../src/agent/windows-scheduled-v6-provider-review.js';
import {scheduledAgentV6ForwardSigningBytes,scheduledAgentV6ReleaseSigningBytes,scheduledAgentV6ForwardEnvelopeSha256} from '../../src/agent/windows-scheduled-v6-evidence.js';
const sha=v=>createHash('sha256').update(v).digest('hex'),uid=randomUUID;
function key(){const k=generateKeyPairSync('ed25519'),der=k.publicKey.export({type:'spki',format:'der'});return {...k,der:der.toString('base64'),pin:{publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:sha(der)}};}
function fixture(t){
 const r={authorityId:uid(),storeId:uid(),ownerAccountId:uid(),ownerEpoch:'4',directoryHead:sha('dir'),deviceId:uid(),installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',directoryId:uid(),directoryGeneration:'11',restoreEpoch:uid(),registrationSha256:sha('reg'),installationId:uid(),enrollmentId:uid(),grantOwnerId:uid(),deviceEpoch:uid()};
 const directory=key(),original=key(),restore=key(),ack=key(),forward=key(),release=key();
 const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
 const ps=Object.fromEntries(writers.map(w=>[w,w==='OWNER_DIRECTORY'?directory:key()]));
 // Disposable actual X509 certificate bytes and distinct enrolled role pins.
 // No network service, authenticated session or production private key.
 const root=mkdtempSync(path.join(os.tmpdir(),'nx-sched-role-review-'));
 t.after(()=>rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:100}));
 const certs=Object.fromEntries(['general','forward','release'].map(name=>{
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.pem','-days','1','-subj','/CN=NX LAB '+name],{cwd:root,windowsHide:true,stdio:'ignore',timeout:15000});
  const cert=readFileSync(path.join(root,name+'.pem'),'utf8'),key=readFileSync(path.join(root,name+'.key'),'utf8');
  return [name,{caPem:cert,clientCertificatePem:cert,clientKeyPem:key}];
 }));
 const ep=(k,p,side='general')=>({...k.pin,...certs[side],endpoint:'https://127.0.0.1:1'+p,serverSpkiSha256:sha('LAB unreachable TLS endpoint')});
 const w=new ProtectedRecoveryWitnessReadback({...ep(restore,'/v1/lifecycle/readback'),authorityId:r.authorityId,storeId:r.storeId,witnessPublicKeyPem:restore.pin.publicKeyPem,witnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256});
 const c={registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:directory.pin,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness:w,participants:Object.fromEntries(writers.map(n=>[n,ps[n].pin])),originalAuthorizationSignerSpkiSha256:original.pin.spkiSha256,restoreWitnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256},originalSigner:original.pin,directory:ep(directory,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(writers.map(n=>[n,ep(ps[n],'/v1/lifecycle/writer-evidence',n==='SCHEDULER_FORWARD'?'forward':n==='SCHEDULER_RELEASE'?'release':'general')])),ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:{serviceIdentity:'lab-ack',registrationReceiptSha256:sha('reg ack'),custodyReceiptSha256:sha('custody ack')}};
 const modulePath=process.platform==='win32'?realpathSync.native(process.env.NX_TEST_PRECISE_CLOCK_PATH):undefined;
 const clock=createRecoveryRuntimeClock(modulePath?{modulePath,moduleSha256:sha(readFileSync(modulePath))}:undefined);
 const tenantId=uid();
 const provider=new ProtectedRecoveryRuntimeAdmission({...c,sharedClock:clock,durableOperations:{
  tenantId,fileIdentitySha256:sha('LAB file identity'),writer:ep(restore,'/v1/lifecycle/ordinary-writer'),issuance:ep(restore,'/v1/lifecycle/ack-issuance')}});
 const participant=role=>({registration:structuredClone(r),tenantId,principalSha256:sha(new X509Certificate(certs[role==='SCHEDULER_FORWARD'?'forward':'release'].clientCertificatePem).raw),participantSignerSpkiSha256:ps[role].pin.spkiSha256});
 const roles={forward:participant('SCHEDULER_FORWARD'),release:participant('SCHEDULER_RELEASE')};
 const binding={deviceId:r.deviceId,installationId:r.installationId,bootEpoch:uid(),attemptId:uid(),sourceCommit:'a'.repeat(40),fenceGeneration:1,fenceSha256:sha('fence'),taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:sha('task'),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:sha('runtime'),launcherSha256:sha('launcher'),helperSha256:sha('helper'),launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:4:4:5'};
 return {provider,r,c,binding,forward,release,roles,clock};
}
// New owner-facing composition only: valid signatures do not permit a
// foreign installation or stale provider registration to reach local I/O.
// Existing durable-use adapter and ledger tests are not rerun here.
test('registered provider role and live clock review denies mismatches before prelogin readback',async t=>{
 const f=fixture(t),r={...f.r};
 const pins={forwardSpkiBase64:f.forward.der,forwardSpkiSha256:f.forward.pin.spkiSha256,releaseSpkiBase64:f.release.der,releaseSpkiSha256:f.release.pin.spkiSha256};
 const plan=new Proxy({},{ownKeys(){assert.fail('local installed plan read before registration denial')},get(){assert.fail('local installed plan read before registration denial')}});
 const issue=(b,now=f.clock.now())=>{const payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding:b,issuedAtMs:now-10,expiresAtMs:now+120000};return {...pins,nowMs:now,observed:b,forwardEnvelope:{payload,signature:sign(null,scheduledAgentV6ForwardSigningBytes(payload),f.forward.privateKey).toString('base64url')}};};
 const release=input=>{const assignment={rootPid:100,rootCreationFiletime:'133000000000000001',guardianPid:99,guardianCreationFiletime:'133000000000000000',sessionId:0};
  const payload={kind:'nexowire.scheduled-agent-v6.release.v1',binding:input.observed,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(input.forwardEnvelope),issuedAtMs:input.nowMs,expiresAtMs:input.nowMs+20000};
  return {...input,observedAssignment:assignment,releaseEnvelope:{payload,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(payload),f.release.privateKey).toString('base64url')}};
 };
 const review=bindRegisteredScheduledProviderReview(f.provider,r,f.roles);
 for(const patch of [{installationId:uid()},{installationId:r.installationLineageId},{deviceId:uid()}]){
  const input=issue({...f.binding,...patch});
  await assert.rejects(review.reviewForward(plan,input),/SCHEDULED_TASK_REGISTRATION_DENIED/);
  await assert.rejects(review.reviewRelease(plan,release(input)),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 }
 const stale={...r,registrationSha256:sha('stale')};
 const frozen=bindRegisteredScheduledProviderReview(f.provider,stale,f.roles);
 stale.registrationSha256=r.registrationSha256;
 await assert.rejects(frozen.reviewForward(plan,issue(f.binding)),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 await assert.rejects(frozen.reviewRelease(plan,release(issue(f.binding))),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 assert.throws(()=>bindRegisteredScheduledProviderReview({},r,f.roles),/SCHEDULED_TASK_REGISTRATION_PROVIDER_REQUIRED/);
 assert.throws(()=>bindRegisteredScheduledProviderReview(f.provider,r),/SCHEDULED_TASK_PARTICIPANT_REVIEW_REQUIRED/);
 assert.throws(()=>bindRegisteredScheduledProviderReview(f.provider,r,{forward:f.roles.forward,release:f.roles.forward}),/SCHEDULED_TASK_PARTICIPANT_REVIEW_REQUIRED/);
 const swap=bindRegisteredScheduledProviderReview(f.provider,r,{forward:f.roles.release,release:f.roles.forward});
 await assert.rejects(swap.reviewForward(plan,issue(f.binding)),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
 await assert.rejects(swap.reviewRelease(plan,release(issue(f.binding))),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
 const foreignPrincipal=structuredClone(f.roles);
 foreignPrincipal.forward.principalSha256=f.roles.release.principalSha256;
 await assert.rejects(bindRegisteredScheduledProviderReview(f.provider,r,foreignPrincipal).reviewForward(plan,issue(f.binding)),/OPERATION_PARTICIPANT_REVIEW_DENIED/);
 const expired=issue(f.binding,f.clock.now()-121000);
 await assert.rejects(review.reviewForward(plan,expired),/EXPIRED_OR_FUTURE/);
 await assert.rejects(review.reviewRelease(plan,release(expired)),/EXPIRED_OR_FUTURE/);
 // Positive configured role match reaches the existing read-only plan boundary,
 // not a manufactured installed file or native authority.
 const reached=new Proxy({},{ownKeys(){throw Error('LAB_LOCAL_REVIEW_BOUNDARY');}});
 await assert.rejects(review.reviewForward(reached,issue(f.binding)),/LAB_LOCAL_REVIEW_BOUNDARY/);
 await assert.rejects(review.reviewRelease(reached,release(issue(f.binding))),/LAB_LOCAL_REVIEW_BOUNDARY/);
 t.diagnostic('Existing provider exact role guard + precise clock; stale caller time cannot revive expired signature; no native effect or ledger use');
});
