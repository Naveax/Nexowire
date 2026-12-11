import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {ScheduledAgentV6UseLedger} from '../../src/agent/windows-scheduled-v6-use-ledger.js';
import {bindRegisteredScheduledAgentV6Use} from '../../src/agent/windows-scheduled-v6-registered-use.js';
import {scheduledAgentV6ForwardSigningBytes,scheduledAgentV6ReleaseSigningBytes,scheduledAgentV6ForwardEnvelopeSha256} from '../../src/agent/windows-scheduled-v6-evidence.js';
import {assertScheduledAgentJobMigrationAdmission} from '../../src/agent/windows-job-owner.js';
const sha=v=>createHash('sha256').update(v).digest('hex');
const uid=randomUUID;
function key(){
  const k=generateKeyPairSync('ed25519'),der=k.publicKey.export({format:'der',type:'spki'});
  return {...k,base64:der.toString('base64'),pin:sha(der)};
}
function fixture(t){
  const f=key(),r=key(),authorityId=uid(),storeId=uid();
  const pins={forwardSpkiBase64:f.base64,forwardSpkiSha256:f.pin,releaseSpkiBase64:r.base64,releaseSpkiSha256:r.pin};
  const dir=mkdtempSync(path.join(os.tmpdir(),'nx-ai01-scheduled-')),file=path.join(dir,'authority.sqlite');
  let db=new DatabaseSync(file);
  db.exec(readFileSync(new URL('../../sql/scheduled-agent-v6-use-ledger.sql',import.meta.url),'utf8'));
  db.prepare('INSERT INTO scheduled_v6_metadata(singleton,authority_id,store_id,forward_pin,release_pin) VALUES(1,?,?,?,?)').run(authorityId,storeId,f.pin,r.pin);
  t.after(()=>{if(db.isOpen)db.close();rmSync(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});});
  const b={deviceId:uid(),installationId:uid(),bootEpoch:uid(),attemptId:uid(),sourceCommit:'a'.repeat(40),fenceGeneration:1,fenceSha256:sha('fence'),taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:sha('task'),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:sha('manifest'),launcherSha256:sha('launcher'),helperSha256:sha('helper'),launcherIdentity:'1:2:3:4:5',helperIdentity:'1:3:3:4:5'};
  const bind=(binding,connection=db)=>{
    const {attemptId,fenceGeneration,fenceSha256,...registered}=binding;
    return bindRegisteredScheduledAgentV6Use(new ScheduledAgentV6UseLedger(connection,{authorityId,storeId,pins}),registered);
  };
  const forward=(binding=b,expired=false)=>{
    const now=Date.now(),payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding,issuedAtMs:now-(expired?2000:100),expiresAtMs:now+(expired?-1000:120000)};
    return {observed:binding,forwardEnvelope:{payload,signature:sign(null,scheduledAgentV6ForwardSigningBytes(payload),f.privateKey).toString('base64url')}};
  };
  const assignment={rootPid:100,rootCreationFiletime:'133000000000000001',guardianPid:99,guardianCreationFiletime:'133000000000000000',sessionId:0};
  const release=(input,observedAssignment=assignment)=>{
    const now=Date.now(),payload={kind:'nexowire.scheduled-agent-v6.release.v1',binding:input.observed,assignment,forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(input.forwardEnvelope),issuedAtMs:now,expiresAtMs:now+20000};
    return {...input,observedAssignment,releaseEnvelope:{payload,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(payload),r.privateKey).toString('base64url')}};
  };
  const rows=()=>db.prepare('SELECT attempt_id,state,fence_generation FROM scheduled_v6_uses ORDER BY fence_generation').all().map(x=>({...x}));
  const reopen=()=>{db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');};
  const next=(patch={})=>({...b,attemptId:uid(),fenceGeneration:2,fenceSha256:sha('fence2'),...patch});
  return {b,bind,forward,release,assignment,rows,reopen,next,file};
}
const blocked=/PREVIOUS_ATTEMPT_TERMINAL_AUTHORITY_REQUIRED/;
test('first consumption remains status-only, migration gate remains unconditional',t=>{
  const x=fixture(t),result=x.bind(x.b).consumeForward(x.forward());
  assert.equal(result.forwardConsumed,true);assert.equal(result.activationAuthorized,false);
  assert.equal(result.releaseAuthorized,false);assert.equal(result.nativeCustodyVerified,false);
  assert.throws(assertScheduledAgentJobMigrationAdmission,/NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED/);
});
test('duplicate owner: higher signed fence rejected before release; original forward unchanged',t=>{
  const x=fixture(t),i=x.forward();x.bind(x.b).consumeForward(i);
  const before=x.rows(),b=x.next();
  assert.throws(()=>x.bind(b).consumeForward(x.forward(b)),blocked);
  assert.deepEqual(x.rows(),before);
  const v=x.bind(x.b).consumeRelease(x.release(i));
  assert.equal(v.releaseConsumed,true);assert.equal(v.releaseAuthorized,false);assert.equal(v.nativeCustodyVerified,false);
});
test('release consumed is not terminal: higher generation denied after DB reopen',t=>{
  const x=fixture(t),i=x.forward();x.bind(x.b).consumeForward(i);x.bind(x.b).consumeRelease(x.release(i));
  const before=x.rows();x.reopen();const b=x.next();
  assert.throws(()=>x.bind(b).consumeForward(x.forward(b)),blocked);
  assert.deepEqual(x.rows(),before);
});
test('new boot epoch and installation UUID cannot discard unresolved same-device task',t=>{
  const x=fixture(t);x.bind(x.b).consumeForward(x.forward());
  const before=x.rows();
  for(const patch of [{bootEpoch:uid()},{installationId:uid()},{bootEpoch:uid(),installationId:uid()}]){
    const b=x.next(patch);assert.throws(()=>x.bind(b).consumeForward(x.forward(b)),blocked);
  }
  assert.deepEqual(x.rows(),before);
});
test('separate SQLite connection cannot replace an unresolved attempt',t=>{
  const x=fixture(t);x.bind(x.b).consumeForward(x.forward());const before=x.rows();
  const db=new DatabaseSync(x.file);db.exec('PRAGMA synchronous=FULL');
  try{const b=x.next();assert.throws(()=>x.bind(b,db).consumeForward(x.forward(b)),blocked);}
  finally{db.close();}
  assert.deepEqual(x.rows(),before);
});
test('PID reuse and guardian incarnation substitutions do not consume release',t=>{
  const x=fixture(t),i=x.forward();x.bind(x.b).consumeForward(i);const before=x.rows();
  for(const patch of [{rootCreationFiletime:'133000000000000002'},{guardianCreationFiletime:'132999999999999999'},{guardianPid:98},{sessionId:1}]){
    assert.throws(()=>x.bind(x.b).consumeRelease(x.release(i,{...x.assignment,...patch})),/ASSIGNMENT_MISMATCH/);
  }
  assert.deepEqual(x.rows(),before);
});
test('orphan release without matching durable forward and stale signed forward are denied',t=>{
  const x=fixture(t),i=x.forward();
  assert.throws(()=>x.bind(x.b).consumeRelease(x.release(i)),/RELEASE_DENIED_OR_REPLAY/);
  assert.throws(()=>x.bind(x.b).consumeForward(x.forward(x.b,true)),/EXPIRED_OR_FUTURE/);
  assert.deepEqual(x.rows(),[]);
});
test('same attempt replay remains denied; no global lockout of unrelated devices',t=>{
  const x=fixture(t),i=x.forward();x.bind(x.b).consumeForward(i);
  assert.throws(()=>x.bind(x.b).consumeForward(i),/FENCE_REPLAY_OR_STALE/);
  const b=x.next({deviceId:uid(),installationId:uid(),fenceGeneration:1});
  assert.equal(x.bind(b).consumeForward(x.forward(b)).activationAuthorized,false);
  assert.equal(x.rows().length,2);
});
