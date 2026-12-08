import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {ProtectedRecoveryRuntimeAdmission} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import {ScheduledAgentV6UseLedger} from '../../src/agent/windows-scheduled-v6-use-ledger.js';
// AI05 exact source is copied into disposable CI workspace ONLY, never an alternate ledger.
import {bindRegisteredScheduledAgentV6Use} from '../../src/agent/windows-scheduled-v6-registered-use.js';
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
 const provider=new ProtectedRecoveryRuntimeAdmission(c);
 const binding={deviceId:r.deviceId,installationId:r.installationId,bootEpoch:uid(),attemptId:uid(),sourceCommit:'a'.repeat(40),fenceGeneration:1,fenceSha256:sha('fence'),taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:sha('task'),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:sha('runtime'),launcherSha256:sha('launcher'),helperSha256:sha('helper'),launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:4:4:5'};
 return {provider,r,c,binding,forward,release};
}
test('private configured registration rejects foreign installation, lineage alias and stale registration without claiming kernel boot mapping',()=>{
 const f=fixture(),r={...f.r},b={...f.binding},guard=(reg,task)=>f.provider.assertRegisteredScheduledTaskReviewIdentity(reg,task);
 assert.notEqual(b.bootEpoch,r.bootId);assert.equal(guard(r,b),undefined);
 for(const task of [{...b,deviceId:uid()},{...b,installationId:uid()},{...b,installationId:r.installationLineageId},{...b,bootEpoch:'00000000-0000-0000-0000-000000000000'}])assert.throws(()=>guard(r,task),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 for(const patch of [{bootId:uid()},{registrationSha256:sha('new reg')},{restoreEpoch:uid()},{installationId:uid()},{deviceEpoch:uid()},{generation:'8'}])assert.throws(()=>guard({...r,...patch},b),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 f.c.registration.installationId=uid();
 assert.throws(()=>guard(f.c.registration,{...b,installationId:f.c.registration.installationId}),/SCHEDULED_TASK_REGISTRATION_DENIED/);
 assert.equal(guard(r,b),undefined);
});
test('configured registration reject-only guard plus exact AI05 adapter and existing WAL/FULL consumption, no execution authority',t=>{
 const f=fixture(),r={...f.r},b=f.binding,root=mkdtempSync(path.join(os.tmpdir(),'nx-ai02-sched-'));
 const file=path.join(root,'provider.sqlite');let db=new DatabaseSync(file);
 t.after(()=>{if(db.isOpen)db.close();rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});});
 const pins={forwardSpkiBase64:f.forward.der,forwardSpkiSha256:f.forward.pin.spkiSha256,releaseSpkiBase64:f.release.der,releaseSpkiSha256:f.release.pin.spkiSha256};
 db.exec(readFileSync(new URL('../../sql/scheduled-agent-v6-use-ledger.sql',import.meta.url),'utf8'));
 db.prepare('INSERT INTO scheduled_v6_metadata(singleton,authority_id,store_id,forward_pin,release_pin) VALUES(1,?,?,?,?)').run(r.authorityId,r.storeId,pins.forwardSpkiSha256,pins.releaseSpkiSha256);
 const ledger=()=>new ScheduledAgentV6UseLedger(db,{authorityId:r.authorityId,storeId:r.storeId,pins});
 // Acceptance-only composition of actual AI02 scope guard and AI05 adapter.
 // Current registration is a trusted LAB snapshot, not real OS or provider custody.
 function bind(reg,task){
   const {attemptId,fenceGeneration,fenceSha256,...registered}=task;
   f.provider.assertRegisteredScheduledTaskReviewIdentity(reg,registered);
   return bindRegisteredScheduledAgentV6Use(ledger(),registered);
 }
 const issue=task=>{const payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding:task,issuedAtMs:Date.now()-10,expiresAtMs:Date.now()+120000};return {observed:task,forwardEnvelope:{payload,signature:sign(null,scheduledAgentV6ForwardSigningBytes(payload),f.forward.privateKey).toString('base64url')}};};
 const n=()=>Number(db.prepare('SELECT count(*) AS n FROM scheduled_v6_uses').get().n);
 const foreign={...b,installationId:uid()};
 assert.throws(()=>bind(r,foreign).consumeForward(issue(foreign)),/SCHEDULED_TASK_REGISTRATION_DENIED/);assert.equal(n(),0);
 const use=bind(r,b),input=issue(b),v=use.consumeForward(input);
 assert.equal(v.forwardConsumed,true);assert.equal(v.activationAuthorized,false);assert.equal(v.releaseAuthorized,false);assert.equal(v.nativeCustodyVerified,false);
 db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');
 const active=bind(r,b);
 assert.throws(()=>active.consumeForward(input),/REPLAY|STALE/);
 const assignment={rootPid:100,rootCreationFiletime:'133000000000000001',guardianPid:99,guardianCreationFiletime:'133000000000000000',sessionId:0};
 const payload={kind:'nexowire.scheduled-agent-v6.release.v1',binding:b,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(input.forwardEnvelope),issuedAtMs:Date.now(),expiresAtMs:Date.now()+20000};
 const released={...input,observedAssignment:assignment,releaseEnvelope:{payload,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(payload),f.release.privateKey).toString('base64url')}};
 assert.throws(()=>active.consumeRelease({...released,observedAssignment:{...assignment,rootCreationFiletime:'133000000000000002'}}),/ASSIGNMENT_MISMATCH/);
 assert.equal(db.prepare('SELECT state FROM scheduled_v6_uses').get().state,'FORWARD_CONSUMED');
 const x=active.consumeRelease(released);assert.equal(x.releaseConsumed,true);assert.equal(x.activationAuthorized,false);assert.equal(x.releaseAuthorized,false);assert.equal(x.nativeCustodyVerified,false);
 db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');
 assert.throws(()=>bind(r,b).consumeRelease(released),/REPLAY|DENIED/);
 assert.equal(n(),1);assert.equal(db.prepare('SELECT state FROM scheduled_v6_uses').get().state,'RELEASE_CONSUMED');
});
