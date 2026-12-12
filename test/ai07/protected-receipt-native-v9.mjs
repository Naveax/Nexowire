// Windows only. Real original Node addon/CRT/HANDLE; synthetic primary and
// host native-dispatch adapter; disposable Ed25519 signer. NOT signed host E2E.
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readSync,fstatSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createProtectedOriginalReceiptWriter} from '../../src/agent/protected-original-receipt-factory.js';
import {originalReceiptV1Bytes} from '../../src/agent/original-receipt-host-session.js';
// Disposable evidence only; production signer and PostgreSQL trust are external.
import {OriginalReceiptAckIssuer,ORIGINAL_RECEIPT_EVIDENCE} from '../../src/security/original-receipt-ack-issuer.js';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';
import {bindPrimaryReceiptAuthorityBoundary,bindPrimaryReceiptTerminal} from '../../src/security/original-receipt-dispatch-boundary.js';

const sha=v=>createHash('sha256').update(v).digest('hex');
const canon=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x));
const h=c=>c.repeat(64),cases=['success','CAPTURE','ADOPT','FINISH','primary-lost','terminal-mismatch'];
assert.equal(process.platform,'win32');
const addonPath=path.resolve(process.argv[2]),clockPath=path.resolve(process.argv[3]);
if(!process.argv[4]){
 const root=mkdtempSync(path.join(tmpdir(),'nx-v9-native-'));
 try{for(const mode of cases){const r=spawnSync(process.execPath,['--import','tsx',fileURLToPath(import.meta.url),addonPath,clockPath,mode,path.join(root,mode+'.json')],{encoding:'utf8',timeout:20000,windowsHide:true});if(r.error)throw r.error;assert.equal(r.status,0,r.stdout+'\n'+r.stderr);assert.equal(r.stdout.trim(),'NX_V10_NATIVE_PASS '+mode);console.log(r.stdout.trim());}}
 finally{rmSync(root,{recursive:true,force:true});}
 console.log('NX_V10_NATIVE_TOTAL '+cases.length);
}else{
 const mode=process.argv[4],file=process.argv[5];assert.ok(cases.includes(mode));
 const addon=createRequire(import.meta.url)(addonPath);let original,closed=0,unknown=0,phase='pending';
 const keys=generateKeyPairSync('ed25519'),providerKeys=generateKeyPairSync('ed25519'),clock=createRecoveryRuntimeClock({modulePath:clockPath,moduleSha256:sha(readFileSync(clockPath))});
 const b=Object.freeze({ownerId:randomUUID(),projectId:randomUUID(),sourceDeviceId:randomUUID(),targetDeviceId:randomUUID(),id:randomUUID(),sourcePath:'source',targetPath:'target',stagePath:'stage',sha256:h('a'),size:7});
 const p=Object.freeze({kind:'publish',requestId:randomUUID(),sha256:b.sha256,epoch:1,offset:7,length:0,dispatched:true});
 const r=Object.freeze({jobId:b.id,requestId:p.requestId,epoch:1,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:7,sha256:b.sha256,proof:'c'.repeat(86)});
 const raw=originalReceiptV1Bytes(r),digest=sha(raw),proof=Buffer.alloc(64,33),confirmation=Buffer.alloc(64,34),terminal=h('d');
 const e=Object.freeze({operationSha256:h('1'),sessionBinding:h('2'),bindingSha256:sha(canon(b)),intentSha256:sha(canon(p)),signerPublicKeyPem:keys.publicKey.export({type:'spki',format:'pem'}).toString(),signerSpkiSha256:sha(keys.publicKey.export({type:'spki',format:'der'}))});
 const native={create(name){assert.equal(name,file);assert.equal(original,undefined);original=addon.create(name);return original;},assertLive(){addon.assertLive();},closeAfterFinish(){addon.closeAfterFinish();closed++;}};
 const events=[];
 const nativeDispatch={assertPeerAndOwnerLive(){if(original)addon.assertLive();},assertOriginalHeld(q){assert.ok(original);addon.assertLive();assert.equal(q.producer.handle,String(original.handle));assert.equal(q.producer.pid,original.pid);assert.equal(q.producer.creation100ns,String(original.creation100ns));assert.equal(q.producer.session,original.session);assert.equal(q.producer.volumeSerial,String(original.volumeSerial));assert.equal(q.producer.fileId,original.fileId.toString('hex'));if(q.step!=='CAPTURE'){const bytes=Buffer.alloc(raw.length);assert.equal(fstatSync(original.fd).size,raw.length);assert.equal(readSync(original.fd,bytes,0,bytes.length,0),bytes.length);assert.deepEqual(bytes,raw);}},async dispatch(q,_requestSha,terminalProofSha){events.push(q.step);if(q.step==='FINISH'){assert.equal(phase,'confirmed');assert.equal(terminalProofSha,sha(proof));}},markDeliveryUnknown(){unknown++;}};
 const o={nativeOperationSha256:e.operationSha256,nativeOwnerSha256:h('3'),installationId:randomUUID(),target:{binding:b,intent:p,stageIdentitySha256:h('4')}};
 const provider={async prepareTerminal(){assert.equal(phase,'pending');phase='prepared';return {status:'PENDING_TERMINAL',terminalSha256:terminal,effectAuthorized:false};},async settlePrimary(){assert.equal(phase,'prepared');if(mode==='primary-lost')throw Error('fixture lost settlement');phase='confirmed';return {status:'PRIMARY_CONFIRMED',outcome:'APPLIED',terminalSha256:terminal,commit:{jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:p.requestId},effectAuthorized:false,releaseAuthorized:false};},async verifyTerminalForNativeOwner(input){assert.equal(input.signedTerminalSha256,sha(proof));return {status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY',terminalSha256:mode==='terminal-mismatch'?h('e'):terminal,effectAuthorized:false,releaseAuthorized:false};}};
 const gate=bindPrimaryReceiptTerminal(provider,async()=>({original:o,publication:{payload:'fixture',signature:'fixture'},receiptBytes:raw,nativeReceiptIdentitySha256:h('5'),terminalProof:proof,confirmationProof:confirmation}));
 // Native addon reports actual producer identity at creation; the fixture
 // bootstrap obtains process identity before enrolment from the same OS
 // process via its pre-established disposable test launcher.
 // A production host must provide this independently, not infer it from a request.
 let issuer;
 const authority=bindPrimaryReceiptAuthorityBoundary(nativeDispatch,{assertLive(){},async evidence(request,challenge,terminalProofSha256,signal){
  signal.throwIfAborted();const q=JSON.parse(request),issuedMs=clock.now();
  const payload=canon({domain:ORIGINAL_RECEIPT_EVIDENCE,step:q.step,operationSha256:q.operationSha256,sessionBinding:q.sessionBinding,requestSha256:sha(request),challenge,producerSha256:sha(canon(q.producer)),receiptBytes:q.receiptBytes,receiptBytesSha256:q.receiptBytesSha256,issuedMs,expiresMs:issuedMs+1500,terminalProofSha256,effectAuthorized:false,releaseAuthorized:false,status:'ORIGINAL_CUSTODY_EVIDENCE'});
  return canon({payload:payload.toString('base64url'),signature:sign(null,payload,providerKeys.privateKey).toString('base64url')});
 }},gate);
 const transport={assertLive:()=>authority.assertLive(),invalidate:()=>authority.invalidate(),async exchange(raw,signal){
  // Fixture only: derive the enrollment from the actual addon-created
  // original, not the incoming request. No production enrollment here.
  if(!issuer){assert.ok(original);issuer=new OriginalReceiptAckIssuer({...e,providerPublicKeyPem:providerKeys.publicKey.export({type:'spki',format:'pem'}).toString(),providerSpkiSha256:sha(providerKeys.publicKey.export({type:'spki',format:'der'})),producerPid:original.pid,producerCreation100ns:String(original.creation100ns),producerSession:original.session},keys.privateKey,authority,clock);}
  const out=await issuer.issue(raw,signal);if(JSON.parse(raw).step===mode)throw Error('fixture lost ACK');return out;
 }};
 assert.throws(()=>createProtectedOriginalReceiptWriter(native,e,transport,undefined),/RECOVERY_RUNTIME_CLOCK_INSTANCE_DENIED/);
 const writer=createProtectedOriginalReceiptWriter(native,e,transport,clock);
 writer.reservePublication(b,p);
 const run=async()=>{const f=await writer.open(file,b,p);await f.writeFile(raw);await f.sync();const bytes=Buffer.alloc(raw.length);assert.equal((await f.read(bytes,0,bytes.length,0)).bytesRead,bytes.length);assert.deepEqual(bytes,raw);await writer.adopt(r,raw.length,digest);await writer.finish(b,p);};
 if(mode==='success'){await run();writer.assertFinished(b,p);assert.equal(closed,1);assert.throws(()=>addon.assertLive());assert.deepEqual(events,['CAPTURE','ADOPT','FINISH']);}
 else{await assert.rejects(run());assert.equal(closed,0);assert.equal(unknown,1);addon.assertLive();assert.throws(()=>writer.assertReady());await assert.rejects(writer.finish(b,p));addon.assertLive();}
 console.log('NX_V10_NATIVE_PASS '+mode);
 // On ambiguous cases the disposable receiver exits with the original slot
 // held; no programmatic close is performed. Host death-retention requires
 // the separate cross-process original HANDLE fixture and native host glue.
}
