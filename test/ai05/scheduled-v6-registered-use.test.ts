import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {ScheduledAgentV6UseLedger} from '../../src/agent/windows-scheduled-v6-use-ledger.js';
import {bindRegisteredScheduledAgentV6Use} from '../../src/agent/windows-scheduled-v6-registered-use.js';
import {scheduledAgentV6ForwardSigningBytes,scheduledAgentV6ReleaseSigningBytes,scheduledAgentV6ForwardEnvelopeSha256,
  type ScheduledAgentV6Binding,type ScheduledAgentV6Forward,type ScheduledAgentV6Release} from '../../src/agent/windows-scheduled-v6-evidence.js';

// Real existing schema/ledger, disposable off-host LAB store; no installed
// task, native boot identity, production keys or effect.
test('registered installation, boot and task identity bind existing durable forward and release burns',t=>{
  const root=mkdtempSync(path.join(os.tmpdir(),'nx-registered-scheduled-use-'));
  const file=path.join(root,'provider.sqlite');let db=new DatabaseSync(file);
  t.after(()=>{if(db.isOpen)db.close();rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});});
  const sha=(v:Uint8Array)=>createHash('sha256').update(v).digest('hex');
  const key=()=>{const k=generateKeyPairSync('ed25519');const der=k.publicKey.export({type:'spki',format:'der'});
    return {...k,der:der.toString('base64'),pin:sha(der)};};
  const forward=key(),release=key(),authorityId=randomUUID(),storeId=randomUUID();
  const pins={forwardSpkiBase64:forward.der,forwardSpkiSha256:forward.pin,releaseSpkiBase64:release.der,releaseSpkiSha256:release.pin};
  db.exec(readFileSync(new URL('../../sql/scheduled-agent-v6-use-ledger.sql',import.meta.url),'utf8'));
  db.prepare('INSERT INTO scheduled_v6_metadata(singleton,authority_id,store_id,forward_pin,release_pin) VALUES(1,?,?,?,?)').run(authorityId,storeId,forward.pin,release.pin);
  const binding:ScheduledAgentV6Binding={deviceId:randomUUID(),installationId:randomUUID(),bootEpoch:randomUUID(),attemptId:randomUUID(),
    sourceCommit:'a'.repeat(40),fenceGeneration:1,fenceSha256:'b'.repeat(64),taskName:'Nexowire Prelogin Agent',taskDefinitionSha256:'c'.repeat(64),
    principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:'d'.repeat(64),launcherSha256:'e'.repeat(64),helperSha256:'f'.repeat(64),
    launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:4:4:5'};
  const {attemptId:_,fenceGeneration:__,fenceSha256:___,...registered}=binding;
  const ledger=()=>new ScheduledAgentV6UseLedger(db,{authorityId,storeId,pins});
  const use=bindRegisteredScheduledAgentV6Use(ledger(),registered);
  const issue=(b:ScheduledAgentV6Binding)=>{
    const p:ScheduledAgentV6Forward={kind:'nexowire.scheduled-agent-v6.forward.v1',binding:b,issuedAtMs:Date.now()-10,expiresAtMs:Date.now()+120000};
    return {observed:b,forwardEnvelope:{payload:p,signature:sign(null,scheduledAgentV6ForwardSigningBytes(p),forward.privateKey).toString('base64url')}};
  };
  const count=()=>Number(db.prepare('SELECT count(*) AS n FROM scheduled_v6_uses').get()?.n);
  // Even genuinely signed foreign identity must not burn the enrolled task.
  for(const patch of [{installationId:randomUUID()},{bootEpoch:randomUUID()},{taskDefinitionSha256:'1'.repeat(64)},{launcherIdentity:'1:2:9:4:5'}]){
    assert.throws(()=>use.consumeForward(issue({...binding,...patch})),/REGISTERED_TASK_BINDING_DENIED/);assert.equal(count(),0);
  }
  const input=issue(binding),first=use.consumeForward(input);
  assert.equal(first.forwardConsumed,true);assert.equal(first.releaseConsumed,false);
  assert.equal(first.registeredTaskBindingMatched,true);assert.equal(first.nativeCustodyVerified,false);
  assert.equal(first.activationAuthorized,false);assert.equal(first.releaseAuthorized,false);assert.equal(count(),1);
  // Reopen the same existing store. No reissue or clearing on restart.
  db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');
  const reopened=bindRegisteredScheduledAgentV6Use(ledger(),registered);
  assert.throws(()=>reopened.consumeForward(input),/REPLAY|STALE/);
  const assignment={rootPid:100,rootCreationFiletime:'133000000000000001',guardianPid:99,guardianCreationFiletime:'133000000000000000',sessionId:0};
  const releaseInput=(f:ReturnType<typeof issue>)=>{
    const p:ScheduledAgentV6Release={kind:'nexowire.scheduled-agent-v6.release.v1',binding:f.observed,assignment,
      forwardSha256:scheduledAgentV6ForwardEnvelopeSha256(f.forwardEnvelope),issuedAtMs:Date.now(),expiresAtMs:Date.now()+20000};
    return {...f,observedAssignment:assignment,releaseEnvelope:{payload:p,signature:sign(null,scheduledAgentV6ReleaseSigningBytes(p),release.privateKey).toString('base64url')}};
  };
  for(const patch of [{installationId:randomUUID()},{bootEpoch:randomUUID()},{taskDefinitionSha256:'2'.repeat(64)}]){
    assert.throws(()=>reopened.consumeRelease(releaseInput(issue({...binding,...patch}))),/REGISTERED_TASK_BINDING_DENIED/);
    assert.equal(db.prepare('SELECT state FROM scheduled_v6_uses').get()?.state,'FORWARD_CONSUMED');
  }
  const released=releaseInput(input),second=reopened.consumeRelease(released);
  assert.equal(second.forwardConsumed,true);assert.equal(second.releaseConsumed,true);assert.equal(second.nativeCustodyVerified,false);
  assert.equal(second.activationAuthorized,false);assert.equal(second.releaseAuthorized,false);
  assert.equal(db.prepare('SELECT state FROM scheduled_v6_uses').get()?.state,'RELEASE_CONSUMED');
  db.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL');
  const terminal=bindRegisteredScheduledAgentV6Use(ledger(),registered);
  assert.throws(()=>terminal.consumeRelease(released),/REPLAY|DENIED/);assert.equal(count(),1);
  t.diagnostic('Existing WAL/FULL ledger forward/release durable reopen; foreign installation/boot/task definition denied; no native authority');
});
