import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,X509Certificate} from 'node:crypto';
import {readFileSync,realpathSync,mkdtempSync,rmSync,mkdirSync,writeFileSync,copyFileSync,lstatSync,existsSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {planSystemAgentPrelogin,reviewSystemAgentV6InstalledIdentity} from '../../src/agent/windows-prelogin-lifecycle.js';
import {createWindowsPreloginAgentIdentity} from '../../src/agent/windows-prelogin-bootstrap.js';
import {writeProtectedSecretFile} from '../../src/security/protected-secret-files.js';
import {assertScheduledAgentJobMigrationAdmission} from '../../src/agent/windows-job-owner.js';
import {reviewScheduledAgentV6ForwardEvidence,reviewScheduledAgentV6Evidence} from '../../src/agent/windows-scheduled-v6-evidence.js';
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

const enabled=process.platform==='win32'&&process.env.GITHUB_ACTIONS==='true'&&
  process.env.RUNNER_ENVIRONMENT==='github-hosted'&&process.env.NX_AI05_DISPOSABLE_SCHEDULER_LAB==='1';
const icacls='C:\\Windows\\System32\\icacls.exe';
function acl(p,directory){
 const rights=directory?'(OI)(CI)F':'F';
 const run=(...args)=>execFileSync(icacls,[p,...args],{windowsHide:true,stdio:'ignore',timeout:15000});
 run('/inheritance:r','/grant:r','*S-1-5-18:'+rights,'*S-1-5-32-544:'+rights,
   '/remove:g','*S-1-5-32-545','*S-1-5-11','*S-1-1-0','*S-1-5-4');
 run('/setowner','*S-1-5-32-544');
}
async function installedFixture(t){
 const root='C:\\ProgramData\\Nexowire';
 // Never overlay or remove a pre-existing product root. All runtime and task
 // artifacts below are disposable, inert and never executed.
 assert.equal(existsSync(root),false,'AI05_LAB_PRODUCT_ROOT_ALREADY_EXISTS');
 mkdirSync(root);const identity=lstatSync(root,{bigint:true});
 t.after(()=>{
  const now=lstatSync(root,{bigint:true});
  assert.ok(now.isDirectory()&&!now.isSymbolicLink()&&now.dev===identity.dev&&now.ino===identity.ino,'LAB_ROOT_CHANGED');
  rmSync(root,{recursive:true,force:false,maxRetries:5,retryDelay:100});
 });
 acl(root,true);
 const runtime=path.join(root,'runtime-lab'),cliDir=path.join(runtime,'dist'),nativeDir=path.join(runtime,'native');
 for(const d of [runtime,cliDir,nativeDir]){mkdirSync(d);acl(d,true);}
 const exe=path.join(runtime,'node.exe'),cli=path.join(cliDir,'cli.js');
 copyFileSync(process.execPath,exe);
 writeFileSync(cli,"throw Error('AI05_LAB_NEVER_EXECUTE');\n",{flag:'wx'});
 writeFileSync(path.join(runtime,'package.json'),'{"type":"module","private":true}',{flag:'wx'});
 const plan=planSystemAgentPrelogin(exe,cli);
 const built=process.env.NX_AI05_JOB_HELPER_EXE;assert.ok(built);
 copyFileSync(built,plan.jobHelper);
 copyFileSync(built.replace(/\.exe$/i,'.sha256'),path.join(nativeDir,'windows-job-owner.sha256'));
 for(const p of [exe,cli,path.join(runtime,'package.json'),plan.jobHelper,path.join(nativeDir,'windows-job-owner.sha256')])acl(p,false);
 mkdirSync(plan.root);acl(plan.root,true);
 mkdirSync(plan.stateRoot);acl(plan.stateRoot,true);
 const launcher=Buffer.from("# NEXOWIRE_AGENT_TASK_JOB_GUARD_V6\r\nthrow 'AI05_LAB_NEVER_EXECUTE'\r\n",'utf8');
 writeFileSync(plan.launcher,launcher,{flag:'wx'});
 writeFileSync(plan.manifest,JSON.stringify({version:1,marker:process.env.NX_AI05_LAB_STAGE_MARKER,runtimeSha256:sha(launcher),createdAt:new Date().toISOString()}),{flag:'wx'});
 writeFileSync(plan.identityFile,JSON.stringify(createWindowsPreloginAgentIdentity()),{flag:'wx'});
 await writeProtectedSecretFile(plan.tokenFile,'agent-bearer-token',uid(),{scope:'local-machine'});
 for(const p of [plan.launcher,plan.manifest,plan.identityFile,plan.tokenFile])acl(p,false);
 const observed=await reviewSystemAgentV6InstalledIdentity(plan,{launcherSha256:sha(launcher),helperSha256:sha(readFileSync(plan.jobHelper))});
 assert.equal(observed.activationAuthorized,false);assert.equal(observed.releaseAuthorized,false);
 return {plan,observed};
}
test('real installed prelogin forward and release expire after successful readback', {skip:!enabled,timeout:300000},async t=>{
 const f=fixture(t),{plan,observed}=await installedFixture(t);
 const binding={...f.binding,taskDefinitionSha256:process.env.NX_AI05_LAB_DEFINITION_SHA256,
   launcherSha256:observed.launcherSha256,helperSha256:observed.helperSha256,
   launcherIdentity:observed.launcherIdentity,helperIdentity:observed.helperIdentity};
 const review=bindRegisteredScheduledProviderReview(f.provider,f.r,f.roles);
 const pins={forwardSpkiBase64:f.forward.der,forwardSpkiSha256:f.forward.pin.spkiSha256,
   releaseSpkiBase64:f.release.der,releaseSpkiSha256:f.release.pin.spkiSha256};
 const forward=(ttl)=>{const now=f.clock.now(),payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding,issuedAtMs:now-10,expiresAtMs:now+ttl};
  return {...pins,nowMs:now,observed:binding,forwardEnvelope:{payload,signature:sign(null,scheduledAgentV6ForwardSigningBytes(payload),f.forward.privateKey).toString('base64url')}};};
 const release=(input,ttl)=>{
  // LAB-only assignment observation: not a real guardian or suspended root.
  const assignment={rootPid:100,rootCreationFiletime:'133000000000000001',guardianPid:99,guardianCreationFiletime:'133000000000000000',sessionId:0};
  const now=f.clock.now(),payload={kind:'nexowire.scheduled-agent-v6.release.v1',binding,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(input.forwardEnvelope),issuedAtMs:now,expiresAtMs:now+ttl};
  return {...input,nowMs:now,observedAssignment:assignment,releaseEnvelope:{payload,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(payload),f.release.privateKey).toString('base64url')}};
 };
 // Pin the actual post-readback call site, not a mocked observer, plan
 // callback or injected time source. The initial pure review is valid and
 // the error must originate at the second review after the real await.
 const source=readFileSync(new URL('../../src/agent/windows-scheduled-v6-provider-review.ts',import.meta.url),'utf8').split(/\r?\n/);
 const postLine=name=>{
  const hits=source.flatMap((l,i)=>l.includes(name+'({...snapshot,nowMs:time.expiryNow})')?[i+1]:[]);
  assert.equal(hits.length,1);return hits[0];
 };
 const postExpired=(line)=>e=>e instanceof Error&&e.message==='SCHEDULED_AGENT_V6_EXPIRED_OR_FUTURE'&&
   e.stack?.includes('windows-scheduled-v6-provider-review.ts:'+line+':');
 const live=forward(290000);
 const positive=await review.reviewForward(plan,live);
 assert.equal(positive.installed.taskDefinition.definitionSha256,binding.taskDefinitionSha256);
 assert.equal(positive.installed.taskDefinition.marker,process.env.NX_AI05_LAB_RECEIPT_MARKER);
 assert.equal(positive.installed.taskDefinition.taskState,'Disabled');
 assert.equal(positive.nativeCustodyVerified,false);
 assert.equal(positive.activationAuthorized,false);assert.equal(positive.releaseAuthorized,false);assert.equal(positive.consumed,false);
 const fshort=forward(500);
 assert.equal(reviewScheduledAgentV6ForwardEvidence(fshort).signaturesVerified,true);
 await assert.rejects(review.reviewForward(plan,fshort),postExpired(postLine('reviewScheduledAgentV6ForwardEvidence')));
 t.diagnostic('NX_AI05_POST_READBACK_FORWARD_EXPIRATION PASS');
 const rshort=release(forward(290000),500);
 assert.equal(reviewScheduledAgentV6Evidence(rshort).signaturesVerified,true);
 await assert.rejects(review.reviewRelease(plan,rshort),postExpired(postLine('reviewScheduledAgentV6Evidence')));
 assert.ok(f.clock.now()<rshort.forwardEnvelope.payload.expiresAtMs,'release expired independently of forward');
 t.diagnostic('NX_AI05_POST_READBACK_RELEASE_EXPIRATION PASS');
 assert.throws(()=>assertScheduledAgentJobMigrationAdmission(),/NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED/);
 t.diagnostic('NX_AI05_INSTALLED_READBACK_REAL_ACL_DPAPI_HELPER_COM_STATUS_ONLY PASS');
});
