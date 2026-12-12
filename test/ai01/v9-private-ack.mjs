// V9 disposable lab process entrypoints. No public listener, real keys or installation.
import {createRequire} from 'node:module';
import {createInterface} from 'node:readline';
import {createPrivateKey,createHash,generateKeyPairSync,sign} from 'node:crypto';
import {promises as fs} from 'node:fs';
import path from 'node:path';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.ts';
import {ProtectedTransferReceiptStore} from '../../src/agent/protected-transfer-receipt-store.ts';
import {finalTransferSigningBytes} from '../../src/agent/native-transfer-publisher.ts';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import {performance} from 'node:perf_hooks';
import assert from 'node:assert/strict';
import {OriginalReceiptWriter} from '../../src/agent/original-receipt-writer.ts';
import {VerifiedOriginalReceiptHostSession,originalReceiptV1Bytes} from '../../src/agent/original-receipt-host-session.ts';
import {OriginalReceiptAckIssuer,parseOriginalReceiptRequest} from '../../src/security/original-receipt-ack-issuer.ts';
const input=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
const next=async()=>{const v=await input.next();if(v.done)throw Error('LAB_EOF');return JSON.parse(v.value);};
const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
const sha=x=>createHash('sha256').update(x).digest('hex');
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const mode=process.argv[2];
const clockPath=process.argv[3],clockPin=process.argv[4];
const clock=createRecoveryRuntimeClock({modulePath:clockPath,moduleSha256:clockPin});
if(mode==='producer'){
  const cfg=await next(),b=Object.freeze(cfg.binding),p=Object.freeze(cfg.intent);
  const receiptKeys=generateKeyPairSync('ed25519');
  const fields=cfg.receipt,r=Object.freeze({...fields,proof:sign(null,finalTransferSigningBytes(b,fields),receiptKeys.privateKey).toString('base64url')});
  send({type:'receipt-enrollment',publicKeyPem:receiptKeys.publicKey.export({type:'spki',format:'pem'}).toString(),receipt:r});
  const native=createRequire(import.meta.url)(cfg.addon);
  let live=true;
  const session=new VerifiedOriginalReceiptHostSession(cfg.enrollment,{
    assertLive(){if(!live)throw Error('LAB_LOST');},
    async exchange(raw,signal){signal.throwIfAborted();send({type:'request',raw:raw.toString('base64')});const v=await next();signal.throwIfAborted();return Buffer.from(v.raw,'base64');},
    invalidate(){live=false;}
  },clock);
  const writer=new OriginalReceiptWriter(native,session);writer.reservePublication(b,p);
  let barriers=0;const root=path.dirname(cfg.file);
  const store=new ProtectedTransferReceiptStore(root,receiptKeys.publicKey,async dir=>{
    assert.equal(dir,root);barriers++;const fd=await fs.open(path.join(root,'fixture-namespace-barrier'),'wx');
    try{await fd.writeFile('disposable namespace fixture');await fd.sync();}finally{await fd.close();}
  },writer);
  const raw=originalReceiptV1Bytes(r);await store.persist(b,p,r);
  assert.equal(barriers,1);native.assertLive();
  // Fixture continuation: independently signed terminal evidence is required
  // by issuer before native FINISH. Not actual primary PG settlement.
  await writer.finish(b,p);writer.assertFinished(b,p);
  assert.throws(()=>native.assertLive());
  send({type:'finished',bytes:raw.length,sha:sha(raw),barriers});process.exit(0);
}else if(mode==='issuer'){
  const cfg=await next();let live=true;
  const issuer=new OriginalReceiptAckIssuer(cfg.enrollment,createPrivateKey(cfg.key),{
    assertLive(){if(!live)throw Error('LAB_LOST');},
    async evidence(raw,challenge,signal){signal.throwIfAborted();send({type:'evidence',raw:raw.toString('base64'),challenge});const v=await next();return Buffer.from(v.raw,'base64');},
    async dispatch(q,requestSha256,terminalProofSha256,signal){signal.throwIfAborted();send({type:'dispatch',q,requestSha256,terminalProofSha256});return await next();},
    invalidate(){live=false;}
  },clock);
  send({type:'ready'});
  for(let n=0;n<3;n++){const req=await next();const reply=await issuer.issue(Buffer.from(req.raw,'base64'),new AbortController().signal);send({type:'ack',raw:reply.toString('base64')});}
  process.exit(0);
}else if(mode==='clock-child'){
  for(let n=0;n<512;n++){await next();send({issuedMs:Date.now(),preciseMs:clock.now()});}process.exit(0);
}else if(mode==='clock-probe'){
  const child=spawn(process.execPath,['--import','tsx',fileURLToPath(import.meta.url),'clock-child',clockPath,clockPin],{stdio:['pipe','pipe','inherit']});
  const exit=once(child,'exit'),lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  let before=0,after=0,min=Infinity,max=-Infinity,preciseBefore=0,preciseAfter=0;
  for(let n=0;n<512;n++){const start=Date.now(),preciseStart=clock.now(),mono=performance.now();child.stdin.write('{}\n');const v=await lines.next();const preciseEnd=clock.now(),end=Date.now(),reply=JSON.parse(v.value),issued=reply.issuedMs;
    if(issued<start)before++;if(issued>end)after++;min=Math.min(min,issued-start);max=Math.max(max,issued-end);
    if(reply.preciseMs<preciseStart)preciseBefore++;if(reply.preciseMs>preciseEnd)preciseAfter++;assert(performance.now()>=mono);}
  child.stdin.end();assert.equal((await exit)[0],0);
  console.log('NX09_CLOCK samples=512 issued_before_send='+before+' issued_after_receive='+after+' min_send_delta_ms='+min+' max_receive_delta_ms='+max);
  console.log('NX09_PRECISE_CLOCK samples=512 issued_before_send='+preciseBefore+' issued_after_receive='+preciseAfter);
  assert.equal(preciseBefore+preciseAfter,0);
  console.log('NX09_PASS enrolled_precise_clock_causal_window');
  process.exit(0);
}else if(mode==='negative'){
  const key=generateKeyPairSync('ed25519'),provider=generateKeyPairSync('ed25519');
  const pin=k=>sha(k.export({type:'spki',format:'der'})),pem=k=>k.export({type:'spki',format:'pem'}).toString();
  const e={operationSha256:'1'.repeat(64),sessionBinding:'2'.repeat(64),bindingSha256:'3'.repeat(64),intentSha256:'4'.repeat(64),
    signerPublicKeyPem:pem(key.publicKey),signerSpkiSha256:pin(key.publicKey),providerPublicKeyPem:pem(provider.publicKey),providerSpkiSha256:pin(provider.publicKey),
    producerPid:123,producerCreation100ns:'456',producerSession:0};
  const q={domain:'nexowire.transfer.original-receipt.v1',step:'CAPTURE',operationSha256:e.operationSha256,sessionBinding:e.sessionBinding,bindingSha256:e.bindingSha256,intentSha256:e.intentSha256,
    nonce:'5'.repeat(64),producer:{handle:'12',pid:123,creation100ns:'456',session:0,volumeSerial:'99',fileId:'a'.repeat(32)},receiptBytes:0,receiptBytesSha256:'0'.repeat(64),receiptLimit:8192};
  const raw=canon(q);
  function proof(bytes,challenge,alter={},signer=provider.privateKey){
    const v=JSON.parse(bytes),now=clock.now(),payload=canon({domain:'nexowire.transfer.original-custody-evidence.v1',step:v.step,operationSha256:v.operationSha256,sessionBinding:v.sessionBinding,requestSha256:sha(bytes),challenge,
      producerSha256:sha(canon(v.producer)),receiptBytes:v.receiptBytes,receiptBytesSha256:v.receiptBytesSha256,issuedMs:now,expiresMs:now+1400,terminalProofSha256:null,
      effectAuthorized:false,releaseAuthorized:false,status:'ORIGINAL_CUSTODY_EVIDENCE',...alter});
    return canon({payload:payload.toString('base64url'),signature:sign(null,payload,signer).toString('base64url')});
  }
  for(const [name,reply,expectedDispatch] of [
    ['unsigned_status',()=>canon({status:'SETTLED'}),0],
    ['signed_status', (b,c)=>proof(b,c,{status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY'}),0],
    ['wrong_challenge',(b,c)=>proof(b,c,{challenge:'6'.repeat(64)}),0],
    ['wrong_request',(b,c)=>proof(b,c,{requestSha256:'6'.repeat(64)}),0],
    ['wrong_signer',(b,c)=>proof(b,c,{},key.privateKey),0],
    ['future_issued',(b,c)=>proof(b,c,{issuedMs:clock.now()+500,expiresMs:clock.now()+1000}),0],
    ['expired_issued',(b,c)=>proof(b,c,{issuedMs:clock.now()-1000,expiresMs:clock.now()-1}),0],
    ['release_grant',(b,c)=>proof(b,c,{releaseAuthorized:true}),0],
    ['local_digest_mismatch',(b,c)=>proof(b,c),1],
  ]){
    let count=0,lost=false;
    const i=new OriginalReceiptAckIssuer(e,key.privateKey,{assertLive(){if(lost)throw Error('lost');},async evidence(b,c){return reply(b,c);},
      async dispatch(){count++;return {status:'LOCAL_CUSTODY_STATUS_ONLY',requestSha256:'7'.repeat(64)};},invalidate(){lost=true;}},clock);
    await assert.rejects(i.issue(raw,new AbortController().signal),/NX09_ACK_UNKNOWN/);assert.equal(count,expectedDispatch);assert(lost);
    await assert.rejects(i.issue(raw,new AbortController().signal),/NX09_ACK_UNKNOWN/);assert.equal(count,expectedDispatch);
    console.log('NX09_PASS '+name);
  }
  for(const [name,x] of [['extra_field',canon({...q,extra:true})],['noncanonical',Buffer.from(JSON.stringify(q))],
    ['unknown_version',canon({...q,domain:'v2'})],['oversize',canon({...q,step:'ADOPT',receiptBytes:8193,receiptBytesSha256:'6'.repeat(64)})],
    ['duplicate_key',Buffer.from(raw.toString().replace('"step":"CAPTURE"','"step":"CAPTURE","step":"CAPTURE"'))]]){
    assert.throws(()=>parseOriginalReceiptRequest(x));console.log('NX09_PASS parser_'+name);
  }
  process.exit(0);
}else throw Error('LAB_MODE_DENIED');
