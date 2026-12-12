import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,verify} from 'node:crypto';
import {openSync,closeSync,writeSync,readSync,fstatSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
// Disposable evidence only; production signer and PostgreSQL trust are external.
import {OriginalReceiptAckIssuer,ORIGINAL_RECEIPT_EVIDENCE} from '../../src/security/original-receipt-ack-issuer.js';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';
import {bindPrimaryReceiptAuthorityBoundary,bindPrimaryReceiptTerminal} from '../../src/security/original-receipt-dispatch-boundary.js';

import {VerifiedOriginalReceiptHostSession,originalReceiptV1Bytes} from '../../src/agent/original-receipt-host-session.js';

// Real Ed25519 verification and a single OS file descriptor. Native Windows
// custody, enrolled production signer and actual PostgreSQL are NOT fixtures
// this test can substitute. The primary contract adapter below is synthetic.
const sha=v=>createHash('sha256').update(v).digest('hex');
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const h=c=>c.repeat(64);
function fixture(t,opts={}){
  const dir=mkdtempSync(path.join(tmpdir(),'nx-v9-dispatch-'));
  const fd=openSync(path.join(dir,'receipt'),'wx+',0o600),initial=fstatSync(fd,{bigint:true});
  let closed=false;t.after(()=>{if(!closed)closeSync(fd);rmSync(dir,{recursive:true,force:true});});
  const keys=generateKeyPairSync('ed25519');
  const b=Object.freeze({ownerId:randomUUID(),projectId:randomUUID(),sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id:randomUUID(),sourcePath:'source',targetPath:'target',stagePath:'stage',sha256:h('a'),size:7});
  const p=Object.freeze({kind:'publish',requestId:randomUUID(),sha256:b.sha256,epoch:1,offset:7,length:0,dispatched:true});
  const r=Object.freeze({jobId:b.id,requestId:p.requestId,epoch:1,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:7,sha256:b.sha256,proof:'c'.repeat(86)});
  const raw=originalReceiptV1Bytes(r),digest=sha(raw);
  const identity=Object.freeze({handle:BigInt(fd+1),pid:process.pid,creation100ns:123456n,session:0,volumeSerial:42n,fileId:'b'.repeat(32)});
  const e=Object.freeze({operationSha256:h('1'),sessionBinding:h('2'),bindingSha256:sha(canon(b)),intentSha256:sha(canon(p)),signerPublicKeyPem:keys.publicKey.export({type:'spki',format:'pem'}).toString(),signerSpkiSha256:sha(keys.publicKey.export({type:'spki',format:'der'}))});
  const proof=Buffer.alloc(64,33),confirm=Buffer.alloc(64,34),terminal=h('d');
  const original={nativeOperationSha256:e.operationSha256,nativeOwnerSha256:h('3'),installationId:randomUUID(),target:{binding:b,intent:p,stageIdentitySha256:h('4')}};
  const evidence={original,publication:{payload:'fixture',signature:'fixture'},receiptBytes:raw,nativeReceiptIdentitySha256:h('5'),terminalProof:proof,confirmationProof:confirm};
  const events=[];let unknown=0,phase='pending',peer=true,lastAck;
  const descriptorLive=()=>{assert.equal(closed,false);const now=fstatSync(fd,{bigint:true});assert.equal(now.ino,initial.ino);assert.equal(now.dev,initial.dev);};
  const native={assertPeerAndOwnerLive(){descriptorLive();if(!peer)throw Error('fixture peer dead');},
    assertOriginalHeld(q){descriptorLive();assert.equal(q.producer.handle,String(identity.handle));if(q.step!=='CAPTURE'){const actual=Buffer.alloc(raw.length);assert.equal(readSync(fd,actual,0,actual.length,0),actual.length);assert.deepEqual(actual,raw);}},
    async dispatch(q,requestSha,proofSha){events.push(q.step);assert.match(requestSha,/^[a-f0-9]{64}$/);if(q.step==='FINISH'){assert.equal(proofSha,sha(proof));assert.equal(phase,'confirmed');}else assert.equal(proofSha,null);if(opts.nativeFailure===q.step)throw Error('fixture native failure');},
    markDeliveryUnknown(){unknown++;events.push('UNKNOWN');}};
  const provider={async prepareTerminal(o,pub,bytes,nativeIdentity,proofBytes){events.push('PREPARE');assert.equal(phase,'pending');assert.equal(o.target.intent.requestId,p.requestId);assert.deepEqual(bytes,raw);assert.equal(nativeIdentity,evidence.nativeReceiptIdentitySha256);assert.deepEqual(proofBytes,proof);phase='prepared';return {status:'PENDING_TERMINAL',terminalSha256:terminal,effectAuthorized:false};},
    async settlePrimary(o,t,bytes,confirmation){events.push('SETTLE');assert.equal(phase,'prepared');assert.equal(t,terminal);assert.deepEqual(bytes,raw);assert.deepEqual(confirmation,confirm);if(opts.lostSettlement)throw Error('ambiguous primary response');phase='confirmed';if(opts.dieDuringSettlement)peer=false;return {status:opts.badPrimary?'PRIMARY_STAGED':'PRIMARY_CONFIRMED',outcome:'APPLIED',terminalSha256:terminal,commit:{jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:opts.badCommit?'wrong':p.requestId},effectAuthorized:false,releaseAuthorized:false};},
    async verifyTerminalForNativeOwner(input,confirmation){events.push('READBACK');assert.equal(phase,'confirmed');assert.equal(input.signedTerminalSha256,sha(proof));assert.equal(input.receiptBytesSha256,digest);assert.equal(input.requestId,p.requestId);assert.deepEqual(confirmation,confirm);return {status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY',terminalSha256:opts.badReadback?h('e'):terminal,effectAuthorized:false,releaseAuthorized:false};}};
  const gate=bindPrimaryReceiptTerminal(provider,async()=>opts.badBytes?{...evidence,receiptBytes:Buffer.from('wrong')}:evidence);
  const clock=createRecoveryRuntimeClock(),providerKeys=generateKeyPairSync('ed25519');
  const enrolled={...e,providerPublicKeyPem:providerKeys.publicKey.export({type:'spki',format:'pem'}).toString(),providerSpkiSha256:sha(providerKeys.publicKey.export({type:'spki',format:'der'})),producerPid:identity.pid,producerCreation100ns:String(identity.creation100ns),producerSession:identity.session};
  const authority=bindPrimaryReceiptAuthorityBoundary(native,{assertLive(){},async evidence(request,challenge,terminalProofSha256){
    const q=JSON.parse(request),issuedMs=clock.now();
    const payload=canon({domain:ORIGINAL_RECEIPT_EVIDENCE,step:q.step,operationSha256:q.operationSha256,sessionBinding:q.sessionBinding,requestSha256:sha(request),challenge,producerSha256:sha(canon(q.producer)),receiptBytes:q.receiptBytes,receiptBytesSha256:q.receiptBytesSha256,issuedMs,expiresMs:issuedMs+1500,terminalProofSha256:opts.wrongTerminal&&q.step==='FINISH'?h('f'):terminalProofSha256,effectAuthorized:false,releaseAuthorized:false,status:'ORIGINAL_CUSTODY_EVIDENCE'});
    return canon({payload:payload.toString('base64url'),signature:sign(null,payload,opts.badSigner?generateKeyPairSync('ed25519').privateKey:providerKeys.privateKey).toString('base64url')});
  }},gate);
  const issuer=new OriginalReceiptAckIssuer(enrolled,keys.privateKey,authority,clock);
  const dispatch={assertLive:()=>authority.assertLive(),invalidate:()=>authority.invalidate(),async exchange(q,s){const reply=await issuer.issue(q,s);events.push('SIGN_'+JSON.parse(q).step);return reply;}};
  const transport={assertLive:()=>dispatch.assertLive(),invalidate:()=>dispatch.invalidate(),async exchange(q,s){const reply=await dispatch.exchange(q,s);lastAck=reply;if(opts.lostAck===JSON.parse(q).step)throw Error('fixture lost delivery');if(opts.timeoutAck===JSON.parse(q).step)await new Promise((_,reject)=>{if(s.aborted)reject(Error('already aborted'));else s.addEventListener('abort',()=>reject(Error('fixture timeout')),{once:true});});if(opts.tamperAck===JSON.parse(q).step){const env=JSON.parse(reply);const body=JSON.parse(Buffer.from(env.payload,'base64url'));body.terminalProofSha256=h('f');return canon({...env,payload:canon(body).toString('base64url')});}return reply;}};
  const session=new VerifiedOriginalReceiptHostSession(e,transport,clock);
  return {b,p,r,raw,digest,identity,session,dispatch,events,descriptorLive,proof,keys,e,get unknown(){return unknown;},get lastAck(){return lastAck;},killPeer(){peer=false;},write(){assert.equal(writeSync(fd,raw,0,raw.length,0),raw.length);},closeExplicit(){closeSync(fd);closed=true;},async capture(){await session.capture(b,p,identity);},async adopt(){await session.adopt(b,p,identity,r,raw.length,digest);},async finish(){await session.finish(b,p,identity,digest);},async prepare(){await this.capture();this.write();await this.adopt();}};
}
const fail=async f=>assert.rejects(f,/ORIGINAL_ACK_UNKNOWN/);
test('three signed ACKs bind fixture primary prepared/settled/readback proof before native FINISH',async t=>{
  const f=fixture(t);await f.prepare();await f.finish();
  assert.deepEqual(f.events,['CAPTURE','SIGN_CAPTURE','ADOPT','SIGN_ADOPT','PREPARE','SETTLE','READBACK','FINISH','SIGN_FINISH']);
  const envelope=JSON.parse(f.lastAck),payload=Buffer.from(envelope.payload,'base64url'),ack=JSON.parse(payload);
  assert.ok(verify(null,payload,f.keys.publicKey,Buffer.from(envelope.signature,'base64url')));
  assert.equal(ack.terminalProofSha256,sha(f.proof));assert.equal(ack.effectAuthorized,false);assert.equal(ack.releaseAuthorized,false);
  f.descriptorLive();f.closeExplicit();
});
for(const step of ['CAPTURE','ADOPT','FINISH'])test(`lost ${step} ACK remains sticky UNKNOWN; original descriptor retained`,async t=>{
  const f=fixture(t,{lostAck:step});if(step==='CAPTURE')await fail(f.capture());else{await f.capture();f.write();if(step==='ADOPT')await fail(f.adopt());else{await f.adopt();await fail(f.finish());}}
  f.descriptorLive();const before=f.events.slice();await fail(f.capture());await fail(f.finish());assert.deepEqual(f.events,before);assert.equal(f.unknown,1);
});
for(const [name,options,unexpected] of [
  ['prepared receipt bytes differ',{badBytes:true},'PREPARE'],
  ['primary commit acknowledgement lost',{lostSettlement:true},'READBACK'],
  ['primary staged status is not confirmed',{badPrimary:true},'READBACK'],
  ['primary commit original request differs',{badCommit:true},'READBACK'],
  ['native terminal readback digest differs',{badReadback:true},'FINISH'],
  ['receiver dies during primary settlement',{dieDuringSettlement:true},'READBACK'],
  ['native finish failure',{nativeFailure:'FINISH'},'SIGN_FINISH'],
  ['signed ACK tampering',{tamperAck:'FINISH'},null],
])test(`${name}: no successful finish or implicit close`,async t=>{const f=fixture(t,options);await f.prepare();await fail(f.finish());f.descriptorLive();if(unexpected)assert.ok(!f.events.includes(unexpected));const before=f.events.slice();await fail(f.finish());assert.deepEqual(f.events,before);assert.equal(f.unknown,1);});
test('actual child process exit makes peer unavailable and prevents ADOPT',async t=>{
  const f=fixture(t);const child=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});const exited=once(child,'exit');t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill();});
  await f.capture();f.write();child.kill();await exited;f.killPeer();await fail(f.adopt());assert.ok(!f.events.includes('ADOPT'));f.descriptorLive();assert.equal(f.unknown,1);
});
test('different original writer rejected without a second dispatch',async t=>{const f=fixture(t);await f.capture();f.write();await fail(f.session.adopt(f.b,f.p,Object.freeze({...f.identity,handle:f.identity.handle+1n}),f.r,f.raw.length,f.digest));assert.ok(!f.events.includes('ADOPT'));f.descriptorLive();});
test('wrong signer cannot convert local capture status into ACK',async t=>{const f=fixture(t,{badSigner:true});await fail(f.capture());assert.equal(f.unknown,1);f.descriptorLive();});
test('malformed frame is sticky, even before native dispatch',async t=>{const f=fixture(t);await assert.rejects(f.dispatch.exchange(Buffer.from('{"a":1,"a":2}'),new AbortController().signal),/NX09_ACK_UNKNOWN/);assert.deepEqual(f.events,['UNKNOWN']);await fail(f.capture());f.descriptorLive();});

test('actual ACK deadline expires without retry or closing original descriptor',async t=>{const f=fixture(t,{timeoutAck:'FINISH'});await f.prepare();const started=performance.now();await fail(f.finish());assert.ok(performance.now()-started>=1900);assert.equal(f.unknown,1);f.descriptorLive();const before=f.events.slice();await fail(f.finish());assert.deepEqual(f.events,before);});
test('actual writer factory denies unsupported POSIX before transport or native operations',{skip:process.platform==='win32'},async()=>{const {createProtectedOriginalReceiptWriter}=await import('../../src/agent/protected-original-receipt-factory.js');let calls=0;const trap=new Proxy({},{get(){calls++;throw Error('unexpected adapter access');}});assert.throws(()=>createProtectedOriginalReceiptWriter(trap,trap,trap),/TRANSFER_ORIGINAL_WRITER_REQUIRED/);assert.equal(calls,0);});

test('independent signed FINISH proof differing from confirmed primary digest never dispatches',async t=>{const f=fixture(t,{wrongTerminal:true});await f.prepare();await fail(f.finish());assert.ok(!f.events.includes('FINISH'));assert.equal(f.events.filter(x=>x==='SETTLE').length,1);f.descriptorLive();const before=f.events.slice();await fail(f.finish());assert.deepEqual(f.events,before);});
