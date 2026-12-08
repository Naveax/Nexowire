import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {execFileSync,spawn} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readFileSync,writeFileSync,existsSync,rmSync} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {ScheduledAgentV6UseLedger} from '../../src/agent/windows-scheduled-v6-use-ledger.js';
import {bindRegisteredScheduledAgentV6Use} from '../../src/agent/windows-scheduled-v6-registered-use.js';
import {parseWindowsJobV6Assignment,verifyWindowsJobHelperBinary,assertSameWindowsJobHelperIdentity,
 assertScheduledAgentJobMigrationAdmission} from '../../src/agent/windows-job-owner.js';
import {verifyWindowsKernelJob} from '../../src/agent/windows-job-kernel-attestation.js';
import {scheduledAgentV6ForwardSigningBytes,scheduledAgentV6ReleaseSigningBytes,scheduledAgentV6ForwardEnvelopeSha256} from '../../src/agent/windows-scheduled-v6-evidence.js';
const enabled=process.platform==='win32'&&process.env.GITHUB_ACTIONS==='true'&&process.env.RUNNER_ENVIRONMENT==='github-hosted'&&process.env.NX_AI05_ASSIGNMENT_ORDER_LAB==='1';
const sha=v=>createHash('sha256').update(v).digest('hex'),uid=randomUUID;
const key=()=>{const k=generateKeyPairSync('ed25519'),der=k.publicKey.export({format:'der',type:'spki'});return {...k,der:der.toString('base64'),pin:sha(der)};};
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

test('actual isolated NWJOB6 assignment between durable forward and release burns without resume', {skip:!enabled,timeout:60000},async t=>{
 const root=mkdtempSync(path.join(os.tmpdir(),'nx-scheduled-order-'));
 const file=path.join(root,'provider.sqlite');let db=new DatabaseSync(file);
 t.after(()=>{if(db.isOpen)db.close();rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});});
 const helper=process.env.NX_AI05_JOB_HELPER_EXE;assert.ok(helper);
 const helperIdentity=await verifyWindowsJobHelperBinary(helper);
 // Actual local token SID/session, not a claimed SYSTEM session.
 const ps='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
 const token=execFileSync(ps,['-NoLogo','-NoProfile','-NonInteractive','-Command',
  "[Console]::WriteLine([Security.Principal.WindowsIdentity]::GetCurrent().User.Value+'|'+[Diagnostics.Process]::GetCurrentProcess().SessionId)"],
  {encoding:'utf8',windowsHide:true,timeout:15000}).trim().split('|');
 assert.match(token[0],/^S-1-(?:[0-9]+-)*[0-9]+$/);const sessionId=Number(token[1]);assert.ok(Number.isInteger(sessionId)&&sessionId>=0);
 if(sessionId===0)assert.equal(token[0],'S-1-5-18','no simulated SYSTEM token');
 const forward=key(),release=key(),authorityId=uid(),storeId=uid();
 const pins={forwardSpkiBase64:forward.der,forwardSpkiSha256:forward.pin,releaseSpkiBase64:release.der,releaseSpkiSha256:release.pin};
 db.exec(readFileSync(new URL('../../sql/scheduled-agent-v6-use-ledger.sql',import.meta.url),'utf8'));
 db.prepare('INSERT INTO scheduled_v6_metadata(singleton,authority_id,store_id,forward_pin,release_pin) VALUES(1,?,?,?,?)').run(authorityId,storeId,forward.pin,release.pin);
 // The native Agent registration/boot/task/anchor here are explicit LAB pins.
 // No genuine scheduled task provider or restore-safe authority is asserted.
 const binding={deviceId:uid(),installationId:uid(),bootEpoch:uid(),attemptId:uid(),sourceCommit:'a'.repeat(40),
   fenceGeneration:1,fenceSha256:sha('LAB fence'),taskName:'Nexowire Native Agent',taskDefinitionSha256:sha('LAB task'),
   principalSid:token[0],sessionId,runtimeManifestSha256:sha('LAB runtime'),launcherSha256:sha('LAB inert launcher'),
   helperSha256:helperIdentity.digest,launcherIdentity:'1:2:3:4:5',helperIdentity:helperIdentity.signature};
 const {attemptId,fenceGeneration,fenceSha256,...registered}=binding;
 const use=()=>bindRegisteredScheduledAgentV6Use(new ScheduledAgentV6UseLedger(db,{authorityId,storeId,pins}),registered);
 const state=()=>db.prepare('SELECT state FROM scheduled_v6_uses WHERE attempt_id=?').get(binding.attemptId)?.state;
 const now=Date.now(),payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding,issuedAtMs:now-10,expiresAtMs:now+120000};
 const input={observed:binding,forwardEnvelope:{payload,signature:sign(null,scheduledAgentV6ForwardSigningBytes(payload),forward.privateKey).toString('base64url')}};
 const assignedFile=path.join(root,'assigned.txt'),gate=path.join(root,'never-release.ok'),sentinel=path.join(root,'root-ran.txt');
 const first=use().consumeForward(input);
 assert.equal(first.forwardConsumed,true);assert.equal(first.releaseAuthorized,false);assert.equal(state(),'FORWARD_CONSUMED');
 db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');
 assert.equal(state(),'FORWARD_CONSUMED');assert.equal(existsSync(assignedFile),false);
 t.diagnostic('NX_AI05_FORWARD_DURABLE_BEFORE_PROCESS_CREATE PASS');
 // Existing native helper, actual CREATE_SUSPENDED and unnamed Job.
 // Never create the release marker, even on success. The only possible
 // payload effect is an inert sentinel inside the disposable LAB directory.
 const child=spawn(helper,['--status',assignedFile,'--cwd',root,'--parent',String(process.pid),'--release',gate,
  '--lifecycle-v6','30000','--',process.execPath,'-e','require("fs").writeFileSync(process.argv[1],"ran")',sentinel],
  {shell:false,windowsHide:true,stdio:['pipe','pipe','pipe']});
 // Exact managed guardian contract requires three FILE_TYPE_PIPE handles.
 // Retain stdin until the guardian exits; it receives no commands.
 child.stdout.resume();let stderr='';child.stderr.on('data',v=>{stderr=(stderr+v.toString()).slice(-1024);});
 let error,exited=false;
 const done=new Promise(resolve=>{child.once('error',e=>{error=e;exited=true;resolve({error:e.message});});child.once('exit',(code,signal)=>{exited=true;resolve({code,signal});});});
 const started=process.hrtime.bigint();
 try{
  let raw;
  while(!exited&&process.hrtime.bigint()-started<4000000000n){
   try{raw=readFileSync(assignedFile,'utf8');break;}catch(e){if(!['ENOENT','EBUSY','EACCES','EPERM'].includes(e.code))throw e;}
   await pause(20);
  }
  if(!raw)throw Error('LAB_NATIVE_ASSIGNMENT_UNAVAILABLE '+(error?.message??stderr));
  const a=parseWindowsJobV6Assignment(raw);
  assert.equal(a.sessionId,sessionId);assert.ok(child.pid&&a.pid!==child.pid);
  assert.equal(state(),'FORWARD_CONSUMED');assert.equal(existsSync(gate),false);
  await verifyWindowsKernelJob(a.pid,a.creationFiletime,child.pid,a.jobHandle,{creationFiletime:a.guardianCreationFiletime,sessionId:a.sessionId});
  assertSameWindowsJobHelperIdentity(helperIdentity,await verifyWindowsJobHelperBinary(helper));
  assert.equal(exited,false);assert.equal(readFileSync(assignedFile,'utf8'),raw);assert.equal(existsSync(gate),false);assert.equal(existsSync(sentinel),false);
  assert.ok(process.hrtime.bigint()-started<9500000000n,'existing guardian gate budget exhausted');
  const assignment={rootPid:a.pid,rootCreationFiletime:a.creationFiletime,guardianPid:child.pid,guardianCreationFiletime:a.guardianCreationFiletime,sessionId:a.sessionId};
  t.diagnostic('NX_AI05_ACTUAL_NWJOB6_KERNEL_MEMBERSHIP_AND_LIVE_GUARDIAN PASS');
  const issued=Date.now(),r={kind:'nexowire.scheduled-agent-v6.release.v1',binding,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(input.forwardEnvelope),issuedAtMs:issued,expiresAtMs:issued+20000};
  const consumed=use().consumeRelease({...input,observedAssignment:assignment,releaseEnvelope:{payload:r,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(r),release.privateKey).toString('base64url')}});
  assert.equal(consumed.releaseConsumed,true);assert.equal(consumed.nativeCustodyVerified,false);
  assert.equal(consumed.activationAuthorized,false);assert.equal(consumed.releaseAuthorized,false);
  assert.equal(state(),'RELEASE_CONSUMED');
  db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');assert.equal(state(),'RELEASE_CONSUMED');
  assert.equal(existsSync(gate),false);assert.equal(existsSync(sentinel),false);
  t.diagnostic('NX_AI05_RELEASE_DURABLE_AFTER_ASSIGNMENT_BEFORE_ANY_RESUME PASS');
 }finally{
  // Cancel only this exact owned LAB guardian. Do not write its release gate.
  if(!exited)writeFileSync(assignedFile+'.cancel','stop',{flag:'wx'});
  let timer;
  const result=await Promise.race([done,new Promise(resolve=>{timer=setTimeout(()=>resolve(null),12000);})]);
  clearTimeout(timer);
  if(result===null){child.kill();await done;throw Error('LAB_GUARDIAN_CANCEL_TIMEOUT');}
  assert.equal(existsSync(gate),false);assert.equal(existsSync(sentinel),false);
 }
 assert.throws(()=>assertScheduledAgentJobMigrationAdmission(),/NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED/);
 t.diagnostic('NX_AI05_LAB_NO_RESUME_NO_PRODUCTION_ASSIGNMENT_AUTHORITY PASS');
});
