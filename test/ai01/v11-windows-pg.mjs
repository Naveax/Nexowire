// V11 disposable Windows producer + exact AI03 PostgreSQL worker.
// Original producer is a separate Node process with actual AI07 addon.
// Independent custody signer is the Python launcher; worker holds only
// disposable terminal/SQL/ACK keys. No production enrollment.
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {createInterface} from 'node:readline';
import {execFileSync} from 'node:child_process';
import {readFileSync,realpathSync} from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.ts';
import {createProtectedOriginalReceiptWriter} from '../../src/agent/protected-original-receipt-factory.ts';
import {originalReceiptV1Bytes} from '../../src/agent/original-receipt-host-session.ts';
import {OriginalTerminalContinuation} from '../../src/security/original-terminal-continuation.ts';
import {createExactOriginalReceiptAckIssuer} from '../../src/security/exact-original-receipt-ack-issuer.ts';
import {bindFreshPrimaryTerminalReadback} from '../../src/security/fresh-primary-terminal-readback.ts';
import {createV11PgFixture} from './v11-pg-fixture.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const canonical=v=>Buffer.from(JSON.stringify(v,(_k,x)=>x!==null&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x),'utf8');
const clock=createRecoveryRuntimeClock({modulePath:process.argv[3],moduleSha256:process.argv[4]});
const iter=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
const next=async()=>{const x=await iter.next();if(x.done)throw Error('LAB_EOF');return JSON.parse(x.value);};
const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
const signal=()=>new AbortController().signal;
const mode=process.argv[2];
if(mode==='producer'){
 const cfg=await next(),b=Object.freeze(cfg.binding),p=Object.freeze(cfg.intent),r=Object.freeze(cfg.receipt);
 const addon=createRequire(import.meta.url)(cfg.addon);let live=true;
 const writer=createProtectedOriginalReceiptWriter(addon,cfg.enrollment,{
   assertLive(){if(!live)throw Error('LAB_UNKNOWN');},
   async exchange(raw,abort){
     abort.throwIfAborted();send({type:'request',raw:raw.toString('base64')});const v=await next();abort.throwIfAborted();
     if(v.type==='denied')throw Error('LAB_DENIED');
     assert.equal(v.type,'ack');return Buffer.from(v.raw,'base64');
   },
   invalidate(){live=false;}
 },clock);
 const raw=originalReceiptV1Bytes(r);writer.reservePublication(b,p);
 const fd=await writer.open(cfg.file,b,p);
 await fd.writeFile(raw);await fd.sync();
 const st=await fd.stat({bigint:true}),read=Buffer.alloc(raw.length),got=await fd.read(read,0,read.length,0);
 assert(st.size===BigInt(raw.length)&&got.bytesRead===raw.length&&read.equals(raw));
 await writer.adopt(r,raw.length,hash(raw));addon.assertLive();
 send({type:'adopted',receiptBytes:raw.length,receiptBytesSha256:hash(raw)});
 assert.equal((await next()).type,'settled');
 if(cfg.scenario==='positive'){
   await writer.finish(b,p);writer.assertFinished(b,p);assert.throws(()=>addon.assertLive());
   send({type:'finished'});
 }else{
   await assert.rejects(writer.finish(b,p),/ORIGINAL_ACK_UNKNOWN/);
   addon.assertLive();assert.throws(()=>writer.assertFinished(b,p));await assert.rejects(writer.finish(b,p));
   send({type:'unknown',addonStillLive:true});
   // No automatic close on failure; keep actual native writer until
   // isolated harness explicitly destroys the disposable process.
   assert.equal((await next()).type,'dispose-fixture');addon.assertLive();
 }
 process.exit(0);
}else if(mode==='worker'){
 const cfg=await next(),root=realpathSync(cfg.root);
 assert.equal(readFileSync(path.join(root,'fixture.marker'),'utf8').trim(),'NX11_DISPOSABLE_ONLY');
 assert.equal(cfg.host,'127.0.0.1');assert(Number.isInteger(cfg.primaryPort)&&Number.isInteger(cfg.externalPort)&&cfg.primaryPort!==cfg.externalPort);
 const pc=(cluster,user='nx_fixture_admin',database='postgres')=>({host:cfg.host,port:cluster==='external'?cfg.externalPort:cfg.primaryPort,user,database,connectionTimeoutMillis:2000,max:4});
 const x=await createV11PgFixture(clock,pc);let restoredPool;
 try{
   await x.reserve();const snapshot=path.join(root,'restore-before-'+x.p.requestId+'.dump');
   const pgArgs=['-h',cfg.host,'-p',String(cfg.primaryPort),'-U','nx_fixture_admin','-w'];
   if(cfg.scenario==='restore')execFileSync('pg_dump',[...pgArgs,'-Fc','-f',snapshot,'postgres'],{stdio:['ignore','ignore','inherit'],timeout:60000});
   const b=x.b,p=x.p,o=x.o,sessionBinding=randomBytes(32).toString('hex');
   const e={operationSha256:o.nativeOperationSha256,sessionBinding,bindingSha256:hash(canonical(b)),intentSha256:hash(canonical(p)),
     signerPublicKeyPem:cfg.ackPublicKeyPem,signerSpkiSha256:cfg.ackSpki};
   send({type:'enrolled',binding:b,intent:p,receipt:x.rec,enrollment:e,receiptSigner:x.receiptSigner,terminalSigner:x.terminalSigner});
   const first=await next();assert.equal(first.type,'request');
   const capture=JSON.parse(Buffer.from(first.raw,'base64'));assert.equal(capture.step,'CAPTURE');
   assert.equal(capture.producer.pid,cfg.producerPid);assert.equal(capture.producer.creation100ns,cfg.producerCreation100ns);assert.equal(capture.producer.session,cfg.producerSession);
   const nativeReceiptIdentitySha256=hash(canonical(capture.producer));
   let activePool=x.settlementPool,material,unknown=false,prepares=0,settlements=0,observations=0,dispatches=0;
   const observer=bindFreshPrimaryTerminalReadback({connect:()=>activePool.connect()},{
     async verifyTerminalForNativeOwner(...args){observations++;return x.provider.verifyTerminalForNativeOwner(...args);}
   },clock);
   const terminal=new OriginalTerminalContinuation({original:o,sessionBinding,bindingSha256:e.bindingSha256,intentSha256:e.intentSha256,
     producerSha256:nativeReceiptIdentitySha256,nativeReceiptIdentitySha256,terminalSignerPublicKeyPem:x.terminalSigner.publicKeyPem,terminalSignerSpkiSha256:x.terminalSigner.spkiSha256},{
       async prepareTerminal(...args){prepares++;return x.provider.prepareTerminal(...args);},
       async settlePrimary(...args){settlements++;return x.provider.settlePrimary(...args);},
       withFreshTerminalForNativeOwner:observer.withFreshTerminalForNativeOwner
     },{
       assertLive(){if(unknown)throw Error('LAB_UNKNOWN');},
       async prepared(){assert(material);return material;},
       retainUnknown(){unknown=true;}
     },clock);
   const issuer=createExactOriginalReceiptAckIssuer({...e,providerPublicKeyPem:cfg.providerPublicKeyPem,providerSpkiSha256:cfg.providerSpki,
     producerPid:cfg.producerPid,producerCreation100ns:cfg.producerCreation100ns,producerSession:cfg.producerSession},createPrivateKey(cfg.ackPrivateKeyPem),terminal,{
       assertLive(){if(unknown)throw Error('LAB_UNKNOWN');},
       assertOriginalHeld(raw,_phase){if(unknown)throw Error('LAB_UNKNOWN');assert.equal(hash(canonical(JSON.parse(raw).producer)),nativeReceiptIdentitySha256);},
       async evidence(raw,challenge,abort){abort.throwIfAborted();send({type:'evidence',raw:raw.toString('base64'),challenge});const v=await next();abort.throwIfAborted();return Buffer.from(v.raw,'base64');},
       async dispatchExact(raw,requestSha256,proof,proofSha,abort){
         dispatches++;abort.throwIfAborted();send({type:'dispatch',raw:raw.toString('base64'),requestSha256,proof:proof?.toString('hex')??null,proofSha});
         const v=await next();abort.throwIfAborted();assert.equal(v.status,'LOCAL_CUSTODY_STATUS_ONLY');assert.equal(v.requestSha256,requestSha256);return v;
       },
       deliveryLost(){unknown=true;}
     },clock);
   async function issue(v){assert.equal(v.type,'request');const reply=await issuer.issue(Buffer.from(v.raw,'base64'),signal());send({type:'ack',raw:reply.toString('base64')});}
   await issue(first);await issue(await next());
   assert.equal((await next()).type,'adopted');
   material=x.publicationMaterial(nativeReceiptIdentitySha256);
   const proofSha=hash(material.terminalProof);
   await issuer.settleCompletedWhileHeld(proofSha,signal());
   const rows=await x.rows(),uses=await x.f.uses();
   assert.equal(rows.job.state,'COMPLETE');assert.equal(rows.claim.state,'APPLIED');assert.equal(uses.length,1);assert.equal(uses[0].state,'TERMINAL');
   assert.equal(prepares,1);assert.equal(settlements,1);assert.equal(x.issuedPermits.length,1);
   const terminalInput={requestId:p.requestId,nativeOperationSha256:o.nativeOperationSha256,signedTerminalSha256:proofSha,nativeOwnerSha256:o.nativeOwnerSha256,
     installationId:o.installationId,stageIdentitySha256:o.target.stageIdentitySha256,nativeReceiptIdentitySha256,receiptBytesSha256:hash(material.receiptBytes)};
   const terminalSha=hash(canonical(material.terminal));
   // Valid-format 64-byte signature over the original proof instead of
   // confirmation: real AI03 independent signature verifier must deny.
   await assert.rejects(x.provider.verifyTerminalForNativeOwner(terminalInput,material.terminalProof,signal()));
   const freshMaterial={original:o,input:terminalInput,terminalSha256:terminalSha,receiptBytes:material.receiptBytes,
     terminalProof:material.terminalProof,confirmationProof:material.confirmationProof};
   if(cfg.scenario==='positive'){
     // Read-only repeated terminal observations, not settlement and not
     // native dispatch. Hold exact primary locks in each observation.
     for(let i=0;i<2;i++)await observer.withFreshTerminalForNativeOwner(freshMaterial,signal(),async()=>null);
   }
   if(cfg.scenario==='restore'){
     const db='nx_restore_'+x.p.requestId.replaceAll('-','');
     await x.admin.query('CREATE DATABASE '+db);
     execFileSync('pg_restore',[...pgArgs,'--exit-on-error','-d',db,snapshot],{stdio:['ignore','ignore','inherit'],timeout:60000});
     restoredPool=new pg.Pool(pc('primary','nx_fixture_transfer_settle',db));activePool=restoredPool;
     const old=(await restoredPool.query('SELECT * FROM transfer_authority.lock_v8_original($1,$2,$3)',[o.target.scope.authorityId,b.id,p.requestId])).rows[0];
     assert.equal(old.job.state,'ACTIVE');assert.equal(old.claim.state,'ACTIVE');assert.equal(old.job.pending_id,p.requestId);
     // Real pre-settlement primary snapshot is restored while external is
     // still TERMINAL. Old external-only API demonstrably cannot see it.
     assert.equal((await x.provider.verifyTerminalForNativeOwner(terminalInput,material.confirmationProof,signal())).status,'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY');
   }
   send({type:'settled',proofSha,terminalSha,prepares,settlements,permits:x.issuedPermits.length});
   const finish=await next();assert.equal(finish.type,'request');
   if(cfg.scenario==='restore'){
     await assert.rejects(issuer.issue(Buffer.from(finish.raw,'base64'),signal()),/NX10_ACK_UNKNOWN/);
     assert(unknown);assert.equal(dispatches,2);
     await assert.rejects(issuer.issue(Buffer.from(finish.raw,'base64'),signal()),/NX10_ACK_UNKNOWN/);
     send({type:'denied',dispatches,prepares,settlements,observations,unknown});
   }else{
     await issue(finish);
     if(cfg.scenario==='lost'){
       assert.equal((await next()).type,'delivery-lost');issuer.deliveryLost();issuer.deliveryLost();assert(unknown);
       await assert.rejects(issuer.issue(Buffer.from(finish.raw,'base64'),signal()),/NX10_ACK_UNKNOWN/);
     }
     assert.equal(dispatches,3);send({type:'worker-complete',dispatches,prepares,settlements,observations,unknown});
   }
   assert.equal(prepares,1);assert.equal(settlements,1);assert.equal(x.issuedPermits.length,1);
   assert.equal((await x.f.uses())[0].state,'TERMINAL');
 }finally{if(restoredPool)await restoredPool.end();await x.close();}
 process.exit(0);
}else throw Error('LAB_MODE');
