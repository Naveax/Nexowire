// Actual N-API producer + exact AI01 verifier + actual receipt store.
// This isolated pipe signer is a fixture; never provision it in production.
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {createRequire} from 'node:module';
import {createInterface} from 'node:readline';
import {promises as fs} from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {createVerifiedOriginalReceiptWriter,OriginalReceiptWriter} from '../../src/agent/original-receipt-writer.ts';
import {ProtectedTransferReceiptStore} from '../../src/agent/protected-transfer-receipt-store.ts';
import {finalTransferSigningBytes} from '../../src/agent/native-transfer-publisher.ts';
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const sha=v=>createHash('sha256').update(v).digest('hex');
const lines=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
const next=async()=>{const l=await lines.next();if(l.done)throw Error('fixture EOF');return l.value;};
const emit=o=>console.log(JSON.stringify(o));
if(process.argv[2]==='--signer'){
 const key=generateKeyPairSync('ed25519'),pin=sha(key.publicKey.export({type:'spki',format:'der'}));
 emit({pem:key.publicKey.export({type:'spki',format:'pem'}).toString(),pin});
 for(;;){
  const l=await lines.next();if(l.done)break;
  const raw=Buffer.from(l.value),q=JSON.parse(raw);assert.ok(raw.equals(canon(q)));
  await delay(25);const now=Date.now();
  // A separate fixture proof digest, not a PostgreSQL terminal attestation.
  const proof=q.step==='FINISH'?sha(sign(null,canon({fixtureOnly:true,operation:q.operationSha256,bytes:q.receiptBytesSha256}),key.privateKey)):null;
  const payload=canon({domain:q.domain,step:q.step,operationSha256:q.operationSha256,sessionBinding:q.sessionBinding,nonce:q.nonce,requestSha256:sha(raw),signerSpkiSha256:pin,receiptBytes:q.receiptBytes,receiptBytesSha256:q.receiptBytesSha256,receiptLimit:q.receiptLimit,status:'ORIGINAL_CUSTODY_ACK',issuedMs:now,expiresMs:now+1500,terminalProofSha256:proof,effectAuthorized:false,releaseAuthorized:false});
  console.log(canon({payload:payload.toString('base64url'),signature:sign(null,payload,key.privateKey).toString('base64url')}).toString());
 }
}else{
 const addon=createRequire(import.meta.url)(process.argv[2]),root=process.argv[3],mode=process.argv[4];
 const cfg=JSON.parse(await next()),id=randomUUID(),target=path.join(root,'target.bin');
 const b=Object.freeze({ownerId:randomUUID(),projectId:'v9-fixture',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id,sourcePath:path.join(root,'source.bin'),targetPath:target,stagePath:target+'.nexowire-upload-'+id+'.part',size:0,sha256:sha(Buffer.alloc(0))});
 const p=Object.freeze({kind:'publish',requestId:randomUUID(),epoch:1,offset:0,length:0,sha256:b.sha256,dispatched:true});
 const keys=generateKeyPairSync('ed25519'),fields={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
 const r=Object.freeze({...fields,proof:sign(null,finalTransferSigningBytes(b,fields),keys.privateKey).toString('base64url')});
 let live=true,calls=0,barriers=0;
 const transport={assertLive(){if(!live)throw Error('fixture channel invalidated');},async exchange(raw,signal){this.assertLive();calls++;console.log(raw.toString());const l=await next();signal.throwIfAborted();await delay(25);return Buffer.from(l);},invalidate(){live=false;}};
 assert.throws(()=>new OriginalReceiptWriter(addon,{capture:async()=>{},adopt:async()=>{},finish:async()=>{}}),/TRANSFER_ORIGINAL_WRITER_REQUIRED/);
 const writer=createVerifiedOriginalReceiptWriter(addon,{operationSha256:'1'.repeat(64),sessionBinding:'2'.repeat(64),bindingSha256:sha(canon(b)),intentSha256:sha(canon(p)),signerPublicKeyPem:cfg.pem,signerSpkiSha256:cfg.pin},transport);
 writer.reservePublication(b,p);
 assert.throws(()=>writer.reservePublication(b,p),/TRANSFER_ORIGINAL_WRITER_NOT_READY/);
 const store=new ProtectedTransferReceiptStore(root,keys.publicKey,async dir=>{
  assert.equal(dir,root);barriers++;
  const f=await fs.open(path.join(root,'fixture-barrier'),'w');try{await f.writeFile('fixture');await f.sync();}finally{await f.close();}
 },writer);
 const receiptFile=path.join(root,p.requestId+'.json');
 try{
  await store.persist(b,p,r);addon.assertLive();assert.equal(barriers,1);
  emit({event:'ADOPTED',bytesSha:sha(Buffer.from(JSON.stringify(r))),barriers});
  if(mode==='late_finish'){
   // Quarantine after request delivery but before its valid signed reply.
   // No state revival or close even if the in-flight ACK is genuine.
   setTimeout(()=>writer.quarantine(),50);
  }
  await writer.finish(b,p);
  writer.assertFinished(b,p);assert.throws(()=>addon.assertLive(),/NX07_WRITER_SLOT_DRIFT/);
  emit({event:'FINISHED',calls});
 }catch(e){
  if(mode==='success')throw e;
  addon.assertLive();assert.throws(()=>writer.assertReady(),/TRANSFER_ORIGINAL_WRITER_NOT_READY/);
  const before=calls;
  await assert.rejects(writer.finish(b,p),/TRANSFER_ORIGINAL_WRITER_FINISH_DENIED/);
  await assert.rejects(store.persist(b,p,r),/TRANSFER_ORIGINAL_WRITER_REPLAY/);
  assert.equal(calls,before);
  const bytes=await fs.readFile(receiptFile);
  assert.equal(bytes.length,mode==='lost_capture'?0:Buffer.byteLength(JSON.stringify(r)));
  emit({event:'UNKNOWN',calls,barriers,bytes:bytes.length,error:String(e.message)});
 }
 // Fixture owner controls receiver death; no automatic close on error.
 await next();
}
