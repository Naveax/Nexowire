// V8: real Ed25519 and inherited child-process pipes; fixture signer only.
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,generateKeyPairSync,sign} from 'node:crypto';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {ORIGINAL_RECEIPT_CONTRACT,ORIGINAL_RECEIPT_LIMIT,originalReceiptV1Bytes,VerifiedOriginalReceiptHostSession} from '../../src/agent/original-receipt-host-session.ts';
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const sha=v=>createHash('sha256').update(v).digest('hex');
const ack=(raw,key,pin,alter={})=>{
  const q=JSON.parse(raw),now=Date.now();
  const p=canon({domain:q.domain,step:q.step,operationSha256:q.operationSha256,sessionBinding:q.sessionBinding,
    nonce:q.nonce,requestSha256:sha(raw),signerSpkiSha256:pin,receiptBytes:q.receiptBytes,
    receiptBytesSha256:q.receiptBytesSha256,receiptLimit:q.receiptLimit,status:'ORIGINAL_CUSTODY_ACK',
    issuedMs:now,expiresMs:now+1500,terminalProofSha256:q.step==='FINISH'?'9'.repeat(64):null,
    effectAuthorized:false,releaseAuthorized:false,...alter});
  return canon({payload:p.toString('base64url'),signature:sign(null,p,key).toString('base64url')});
};
if(process.argv[2]==='--fixture-signer'){
  const lines=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
  const init=await lines.next(),cfg=JSON.parse(init.value),key=createPrivateKey(cfg.key);
  for(let n=0;n<3;n++){
    const l=await lines.next();if(l.done)throw Error('fixture EOF');
    const raw=Buffer.from(l.value);
    // Same machine, independent Node clocks: wait for a fresh signed
    // timestamp after actual request reception. No verifier tolerance added.
    await delay(25);
    process.stdout.write(ack(raw,key,cfg.pin).toString()+'\n');
  }
  // Remain live until test parent explicitly ends the fixture.
  await lines.next();
  process.exit(0);
}
const b=Object.freeze({ownerId:'owner',projectId:'project',sourceDeviceId:'source',targetDeviceId:'target',id:'job',
  sourcePath:'C:\\src',targetPath:'C:\\dst',stagePath:'C:\\stage',sha256:'a'.repeat(64),size:7});
const p=Object.freeze({kind:'publish',requestId:'request',sha256:b.sha256,epoch:1,offset:7,length:0,dispatched:true});
const i=Object.freeze({handle:123n,pid:1234,creation100ns:123456n,session:0,volumeSerial:42n,fileId:'b'.repeat(32)});
const r=Object.freeze({jobId:b.id,requestId:p.requestId,epoch:1,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:7,sha256:b.sha256,proof:'c'.repeat(86)});
const raw=originalReceiptV1Bytes(r),digest=sha(raw);
const keys=generateKeyPairSync('ed25519'),pin=sha(keys.publicKey.export({type:'spki',format:'der'}));
const e=Object.freeze({operationSha256:'1'.repeat(64),sessionBinding:'2'.repeat(64),bindingSha256:sha(canon(b)),intentSha256:sha(canon(p)),
  signerPublicKeyPem:keys.publicKey.export({type:'spki',format:'pem'}).toString(),signerSpkiSha256:pin});
let cases=0;
const ok=name=>{cases++;console.log('NX_V8_ACK_PASS '+name);};
const sized=(n,unicode=false)=>{
  const empty={...r,targetPath:''};
  const base=Buffer.byteLength(JSON.stringify(empty));
  const count=n-base;
  return Object.freeze({...empty,targetPath:unicode?'é'.repeat(Math.floor(count/2))+'a'.repeat(count%2):'a'.repeat(count)});
};
for(const n of [8191,8192,8193,16384,16385]){
  const x=sized(n);
  assert.equal(Buffer.byteLength(JSON.stringify(x)),n);
  if(n<=8192)assert.equal(originalReceiptV1Bytes(x).length,n);
  else assert.throws(()=>originalReceiptV1Bytes(x),/TRANSFER_RECEIPT_TOO_LARGE/);
  ok('utf8_extent_'+n);
}
assert.equal(originalReceiptV1Bytes(sized(8192,true)).length,8192);
assert.throws(()=>originalReceiptV1Bytes(sized(8193,true)),/TRANSFER_RECEIPT_TOO_LARGE/);
ok('multibyte_raw_not_character_count');
assert.equal(ORIGINAL_RECEIPT_LIMIT,8192);
assert.equal(ORIGINAL_RECEIPT_CONTRACT,'nexowire.transfer.original-receipt.v1');
assert.deepEqual(raw,Buffer.from(JSON.stringify(r)));
ok('canonical_existing_receipt_order_preserved');
function fixture(reply){
  let live=true,calls=0;
  const t={assertLive(){if(!live)throw Error('dead');},
    async exchange(raw,signal){if(signal.aborted||!live)throw Error('dead');calls++;return reply(raw,signal);},
    invalidate(){live=false;}};
  return {session:new VerifiedOriginalReceiptHostSession(e,t),get calls(){return calls;},get live(){return live;}};
}
for(const [name,reply] of [
  ['status_only_rejected',()=>canon({status:'SETTLED',effectAuthorized:false,releaseAuthorized:false})],
  ['signed_status_only_rejected',q=>ack(q,keys.privateKey,pin,{status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY'})],
  ['signed_wrong_operation_rejected',q=>ack(q,keys.privateKey,pin,{operationSha256:'3'.repeat(64)})],
  ['signed_wrong_session_rejected',q=>ack(q,keys.privateKey,pin,{sessionBinding:'3'.repeat(64)})],
  ['signed_wrong_nonce_rejected',q=>ack(q,keys.privateKey,pin,{nonce:'3'.repeat(64)})],
  ['signed_request_digest_mismatch',q=>ack(q,keys.privateKey,pin,{requestSha256:'3'.repeat(64)})],
  ['signed_wrong_version_rejected',q=>ack(q,keys.privateKey,pin,{domain:'nexowire.transfer.original-receipt.v2'})],
  ['signed_wrong_limit_rejected',q=>ack(q,keys.privateKey,pin,{receiptLimit:16384})],
  ['signed_effect_authority_rejected',q=>ack(q,keys.privateKey,pin,{effectAuthorized:true})],
  ['signed_owner_release_rejected',q=>ack(q,keys.privateKey,pin,{releaseAuthorized:true})],
  ['expired_ack_rejected',q=>ack(q,keys.privateKey,pin,{issuedMs:Date.now()-1000,expiresMs:Date.now()-1})],
  ['wrong_signer_rejected',q=>ack(q,generateKeyPairSync('ed25519').privateKey,pin)],
  ['tampered_signature_rejected',q=>{const a=JSON.parse(ack(q,keys.privateKey,pin));const s=Buffer.from(a.signature,'base64url');s[0]^=1;a.signature=s.toString('base64url');return canon(a);}]
]){
  const f=fixture(reply);
  await assert.rejects(f.session.capture(b,p,i),/ORIGINAL_ACK_UNKNOWN/);
  assert.equal(f.live,false);
  await assert.rejects(f.session.capture(b,p,i),/ORIGINAL_ACK_UNKNOWN/);
  assert.equal(f.calls,1);
  ok(name);
}
{
  const f=fixture(q=>ack(q,keys.privateKey,pin));
  await f.session.capture(b,p,i);
  await assert.rejects(f.session.adopt(b,p,i,r,raw.length+1,digest),/ORIGINAL_ACK_UNKNOWN/);
  assert.equal(f.calls,1);ok('extent_mismatch_before_dispatch');
}
{
  const f=fixture(q=>ack(q,keys.privateKey,pin));
  await f.session.capture(b,p,i);
  await assert.rejects(f.session.adopt(b,p,Object.freeze({...i,handle:124n}),r,raw.length,digest),/ORIGINAL_ACK_UNKNOWN/);
  assert.equal(f.calls,1);ok('original_handle_substitution_rejected');
}
{
  const f=fixture(q=>{const v=JSON.parse(q);return ack(q,keys.privateKey,pin,v.step==='FINISH'?{terminalProofSha256:null}:{});});
  await f.session.capture(b,p,i);await f.session.adopt(b,p,i,r,raw.length,digest);
  await assert.rejects(f.session.finish(b,p,i,digest),/ORIGINAL_ACK_UNKNOWN/);
  assert.equal(f.calls,3);ok('finish_requires_signed_terminal_proof_digest');
}
{
  let previous;
  const f=fixture(q=>{if(previous)return previous;previous=ack(q,keys.privateKey,pin);return previous;});
  await f.session.capture(b,p,i);
  await assert.rejects(f.session.adopt(b,p,i,r,raw.length,digest),/ORIGINAL_ACK_UNKNOWN/);
  ok('old_signed_ack_not_reusable');
}
{
  const f=fixture(async(_q,signal)=>new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(Error('lost')),{once:true})));
  await assert.rejects(f.session.capture(b,p,i),/ORIGINAL_ACK_UNKNOWN/);
  assert.equal(f.live,false);assert.equal(f.calls,1);ok('lost_delivery_timeout_sticky');
}
{
  const child=spawn(process.execPath,['--import','tsx',fileURLToPath(import.meta.url),'--fixture-signer'],{stdio:['pipe','pipe','inherit']});
  const exit=once(child,'exit');const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  let live=true,calls=0;
  const t={assertLive(){if(!live||child.exitCode!==null||child.stdin.destroyed)throw Error('dead');},
    async exchange(q,signal){this.assertLive();if(signal.aborted)throw Error('aborted');calls++;
      const sent=Date.now();child.stdin.write(q.toString()+'\n');const line=await lines.next();if(line.done)throw Error('EOF');
      const bytes=Buffer.from(line.value),env=JSON.parse(bytes),v=JSON.parse(Buffer.from(env.payload,'base64url'));
      // Diagnostic only: exact request correspondence and independent wall-clock observation.
      console.log('NX_V8_PIPE_FIXTURE '+JSON.parse(q).step+' requestMatch='+(v.requestSha256===sha(q))+' issuedAfterSendMs='+(v.issuedMs-sent)+' remainingMs='+(v.expiresMs-Date.now()));
      await delay(25);return bytes;},
    invalidate(){live=false;child.kill();}};
  try{
    child.stdin.write(JSON.stringify({key:keys.privateKey.export({type:'pkcs8',format:'pem'}),pin})+'\n');
    const s=new VerifiedOriginalReceiptHostSession(e,t);
    await s.capture(b,p,i);await s.adopt(b,p,i,r,raw.length,digest);await s.finish(b,p,i,digest);
    assert.equal(calls,3);ok('actual_child_pipe_three_signed_custody_acks');
    await assert.rejects(s.finish(b,p,i,digest),/ORIGINAL_ACK_UNKNOWN/);
    assert.equal(calls,3);ok('finish_one_shot_no_retry');
  }finally{child.stdin.end();if(child.exitCode===null)child.kill();await exit;}
}
console.log('NX_V8_ACK_TOTAL '+cases);
if(cases!==27)process.exitCode=2;
