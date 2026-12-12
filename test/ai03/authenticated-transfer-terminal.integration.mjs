// Real disposable PG + existing signed HTTPS protocol; all keys/evidence LAB only.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,randomUUID,generateKeyPairSync,sign,verify,X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,realpathSync} from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import {finalTransferSigningBytes} from '../../src/agent/native-transfer-publisher.js';
import {transferNativeClaimDigest} from '../../src/security/protected-transfer-authority.js';
import {PostgresLifecycleWitness,createLifecycleWitnessServer} from '../../src/security/postgres-lifecycle-witness.js';
import {ProtectedRecoveryWitnessReadback,createRecoveryCommitReadback,witnessCanonicalJson as json} from '../../src/security/recovery-provider-readback.js';
import {stageConsume,stageTerminal} from '../../src/security/recovery-anchored-authority-review.js';
import {PostgresMonotonicWitness} from '../../src/agent/postgres-monotonic-witness.js';
const uid=randomUUID,sha=v=>createHash('sha256').update(v).digest('hex'),h=c=>c.repeat(64),pin=k=>sha(k.export({type:'spki',format:'der'}));
const digest=t=>sha(json(['nexowire.lifecycle.pending.v1',t])),genesis={sequence:'0',hash:h('0')};
const evidence=generateKeyPairSync('ed25519'),wkey=generateKeyPairSync('ed25519'),ack=generateKeyPairSync('ed25519');
const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
function transition(s,previous=genesis,leaseId=uid(),terminal,operator,originalConsume){
 const kind=terminal?'TERMINAL':'CONSUME',sequence=(BigInt(previous.sequence)+1n).toString();
 const body=terminal?[kind,s,leaseId,originalConsume,terminal,operator]:[kind,s,leaseId];
 return {kind,scope:s,leaseId,previous,next:{sequence,hash:sha(json(['nexowire.lifecycle.transition.v1',previous.sequence,previous.hash,sequence,body]))},...(terminal?{terminal,operator,originalConsume}:{})};
}
function certificates(dir){
 const run=(...a)=>execFileSync('openssl',a,{cwd:dir,stdio:'ignore',timeout:15000});
 run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-subj','/CN=NX03 test CA','-days','1');
 for(const n of ['server','client','wrong']){
  run('req','-newkey','rsa:2048','-nodes','-keyout',n+'.key','-out',n+'.csr','-subj','/CN='+n);
  writeFileSync(path.join(dir,n+'.ext'),n==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
  run('x509','-req','-in',n+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',n+'.pem','-days','1','-extfile',n+'.ext');
 }
 return n=>readFileSync(path.join(dir,n),'utf8');
}
test('real PG witness, existing CAS and restore divergence',async()=>{
 const root=realpathSync(process.env.NX03_DISPOSABLE_ROOT??'/nonexistent');
 assert.equal(readFileSync(path.join(root,'fixture.marker'),'utf8'),'NX03_DISPOSABLE_ONLY\n');
 const cfg=(cluster,user='nx_fixture_admin',database='postgres')=>({host:path.join(root,cluster,'sock'),port:cluster==='external'?55484:55483,user,database,connectionTimeoutMillis:2000,max:8});
 const ext=new pg.Pool(cfg('external')),admin=new pg.Pool(cfg('primary')),consume=new pg.Pool(cfg('primary','nx_fixture_consume')),reconcile=new pg.Pool(cfg('primary','nx_fixture_reconcile'));
 const ackPool=new pg.Pool(cfg('primary','nx_fixture_ack'));
 const pools=[ext,admin,consume,reconcile,ackPool],servers=[],tls=certificates(mkdtempSync(path.join(root,'tls-')));
 let passed=0;const ok=name=>{passed++;console.log('NX03_PASS '+name);};
 async function seed(primary=false){
  const authorityId=uid(),storeId=uid(),ownerAccountId=uid(),deviceId=uid(),deviceEpoch=uid(),sessionEpoch=uid(),directoryHead=h('a');
  const s={authorityId,storeId,ownerAccountId,ownerEpoch:'1',directoryHead,deviceId,installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch,generation:'1',purpose:'rollback',transactionSha256:sha(uid()),authorizationId:uid(),attemptId:uid(),requestId:uid(),challenge:h('b'),requestSha256:h('c'),bindingSha256:h('d'),envelopeSha256:h('e'),signerSpkiSha256:pin(evidence.publicKey),deadlineMs:Date.now()+25000};
  await ext.query("INSERT INTO witness_devices(device_id,owner_id,epoch,generation,state) VALUES($1,$2,$3,1,'active')",[deviceId,ownerAccountId,deviceEpoch]);
  await ext.query("INSERT INTO witness_delegations(device_id,owner_id,epoch,session_epoch,generation,max_seen_ms) VALUES($1,$2,$3,$4,1,0)",[deviceId,ownerAccountId,deviceEpoch,sessionEpoch]);
  await ext.query("INSERT INTO witness_lifecycle(authority_id,store_id,owner_account_id,owner_epoch,directory_head,sequence,head,state,transition_sha256) VALUES($1,$2,$3,1,$4,0,$5,'COMMITTED',$6)",[authorityId,storeId,ownerAccountId,directoryHead,genesis.hash,h('1')]);
  if(primary){
   await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
   try{await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms,lifecycle_store_id,lifecycle_sequence,lifecycle_head) VALUES($1,1,$2,0,$3)',[authorityId,storeId,genesis.hash]);}
   finally{await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');}
  }
  const proofs=new Map(),authorize=t=>{proofs.set(digest(t),sign(null,Buffer.from(json(t)),evidence.privateKey));return t;};
  const provenance=async()=>({verified:true,authorityId,validUntil:Date.now()+20000});
  const backend=new PostgresLifecycleWitness({pool:ext,authorityId,storeId,verifyProvenance:provenance,verifyFrozenHistoryLocked:async(_db,t,local,proof)=>{if(!verify(null,Buffer.from(json([t,local])),evidence.publicKey,proof))throw Error('HISTORY_PROOF_DENIED');},verifyTransitionLocked:async(_db,t,_peer,signal)=>{
   signal.throwIfAborted();const proof=proofs.get(digest(t));if(!proof||!verify(null,Buffer.from(json(t)),evidence.publicKey,proof))throw Error('FIXTURE_EVIDENCE_DENIED');
  }});
  const server=createLifecycleWitnessServer(backend,{tls:{ca:tls('ca.pem'),cert:tls('server.pem'),key:tls('server.key')},peerSpkiSha256:pin(new X509Certificate(tls('client.pem')).publicKey),signer:wkey.privateKey,signerSpkiSha256:pin(wkey.publicKey)});
  servers.push(server);let drop=false;
  server.prependListener('request',(req,res)=>{if(drop){drop=false;res.end=()=>{req.socket.destroy();return res;};}});
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const c={authorityId,storeId,endpoint:'https://127.0.0.1:'+server.address().port+'/v1/lifecycle/readback',caPem:tls('ca.pem'),clientCertificatePem:tls('client.pem'),clientKeyPem:tls('client.key'),serverSpkiSha256:pin(new X509Certificate(tls('server.pem')).publicKey),witnessPublicKeyPem:wkey.publicKey.export({type:'spki',format:'pem'}).toString(),witnessSpkiSha256:pin(wkey.publicKey),recoveryAckSpkiSha256:pin(ack.publicKey)};
  const w=new ProtectedRecoveryWitnessReadback(c),op={ownerAccountId,ownerEpoch:'1',directoryHead};
  const row=async()=>(await ext.query('SELECT * FROM witness_lifecycle WHERE authority_id=$1',[authorityId])).rows[0];
  const uses=async()=>(await ext.query('SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1',[authorityId])).rows;
  const boundary=pool=>({admit:async()=>s,verifyLocked:async(_db,scope,head)=>{assert.deepEqual(scope,s);const v=await w.current();assert.equal(v.state,'COMMITTED');assert.deepEqual(v.head,head);return {authorityId,storeId,deviceId,installationLineageId:s.installationLineageId,resourceId:s.resourceId,bootId:s.bootId,generation:s.generation,directoryHead,head,nativeFenceSha256:h('8'),expiresMs:Math.min(s.deadlineMs,Date.now()+5000),participants:writers.map(writer=>({writer,state:'DRAINED',evidenceSha256:h('9')}))};},
   preparePending:t=>w.preparePending(t),compareAndAppend:t=>w.compareAndAppend(t),freezeUnknown:(t,r)=>w.freezeUnknown(t,r),
   verifyTerminalLocked:async(_db,t,terminal,proof)=>{if(!verify(null,Buffer.from(json([t,terminal])),evidence.publicKey,proof))throw Error('FIXTURE_TERMINAL_SIGNATURE_DENIED');return op;},
   readback:t=>createRecoveryCommitReadback(pool,w).readback(t)});
  return {s,deviceEpoch,w,c,authorize,row,uses,op,boundary,provenance,backend,drop:()=>{drop=true;}};
 }
 try{
  const signal=()=>new AbortController().signal,tk=generateKeyPairSync('ed25519'),rk=generateKeyPairSync('ed25519');
  const signer=k=>({publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:pin(k.publicKey)});
  const f=await seed(true),s=f.s;
  const b={ownerId:s.ownerAccountId,projectId:'lab',sourceDeviceId:uid(),targetDeviceId:s.deviceId,id:uid(),sourcePath:'C:\\source\\file',targetPath:'C:\\ProgramData\\file',size:0,sha256:sha('')};
  b.stagePath=b.targetPath+'.nexowire-upload-'+b.id+'.part';
  const l={epoch:1,token:sha(uid())},p={kind:'publish',requestId:uid(),epoch:1,offset:0,length:0,sha256:b.sha256,dispatched:true};
  const c={claimId:uid(),jobId:b.id,requestId:p.requestId,epoch:1,intentSha256:transferNativeClaimDigest(b,l,p)};
  const scope={authorityId:s.authorityId,storeId:s.storeId,tenantId:uid(),deviceId:s.deviceId,registrationSha256:sha(uid()),principalSha256:sha(uid()),nativeIdentitySha256:sha(uid()),participantSignerSpkiSha256:pin(tk.publicKey),head:genesis};
  const target={scope,operationNonce:sha(uid()),operationIntentSha256:sha(uid()),binding:b,lease:l,intent:p,claim:c,sourceEvidenceSha256:sha(uid()),sourceVersionSha256:sha(uid()),targetReceiptSignerSpkiSha256:pin(rk.publicKey),namespaceIdentitySha256:sha(uid()),receiptNamespaceIdentitySha256:sha(uid()),stageIdentitySha256:sha(uid()),targetReadbackSha256:sha(uid())};
  const o={operation:{writer:'TRANSFER_TARGET',operationId:p.requestId,operationNonce:target.operationNonce,intentSha256:target.operationIntentSha256,head:genesis},target,installationId:uid(),installationLineageId:s.installationLineageId,owner:{...f.op,deviceEpoch:f.deviceEpoch,sessionEpoch:s.sessionEpoch,delegationGeneration:'1'},reservationSha256:sha(uid()),nativeOwnerSha256:scope.nativeIdentitySha256};
  const originalSig=sign(null,Buffer.from(json(o)),evidence.privateKey);
  let terminalProof,confirmProof;
  const provider=f.backend.bindTransferPublication({targetSigner:signer(tk),receiptSigner:signer(rk),
    verifyOriginalLocked:async(_db,original)=>{if(!verify(null,Buffer.from(json(original)),evidence.publicKey,originalSig))throw Error('LAB_ORIGINAL_DENIED');},
    verifyTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(terminal)),evidence.publicKey,proof))throw Error('LAB_TERMINAL_DENIED');},
    confirmTerminalLocked:async(_db,_original,terminal,proof)=>{if(!verify(null,Buffer.from(json(['CONFIRM',terminal])),evidence.publicKey,proof))throw Error('LAB_CONFIRM_DENIED');}
  });
  await assert.rejects(provider.reserve({...o,installationId:uid()},signal()),/LAB_ORIGINAL_DENIED/);
  const results=await Promise.allSettled([provider.reserve(o,signal()),provider.reserve(o,signal())]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);ok('transfer reservation original identity and concurrent single winner');
  await assert.rejects(f.w.current());const t=f.authorize(transition(s));await assert.rejects(f.w.preparePending(t));ok('transfer pending denies V3 over actual mTLS');
  const rec={jobId:b.id,requestId:p.requestId,epoch:p.epoch,targetDeviceId:b.targetDeviceId,targetPath:b.targetPath,size:b.size,sha256:b.sha256};
  rec.proof=sign(null,finalTransferSigningBytes(b,rec),rk.privateKey).toString('base64url');
  const raw=Buffer.from(JSON.stringify(rec)),sv=[scope.authorityId,scope.storeId,scope.tenantId,scope.deviceId,scope.registrationSha256,scope.principalSha256,scope.nativeIdentitySha256,scope.participantSignerSpkiSha256,scope.head.sequence,scope.head.hash];
  const tf=[sv,pin(tk.publicKey),target.operationNonce,target.operationIntentSha256,b.id,p.requestId,c.claimId,c.intentSha256,l.epoch,sha(l.token),b.stagePath,b.targetPath,p.kind,p.offset,p.length,p.sha256,target.sourceEvidenceSha256,target.sourceVersionSha256,target.targetReceiptSignerSpkiSha256,target.namespaceIdentitySha256,target.receiptNamespaceIdentitySha256,target.stageIdentitySha256,target.targetReadbackSha256];
  const receiptSemanticSha256=sha(JSON.stringify(['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'].map(k=>rec[k])));
  const now=Date.now(),payload=Buffer.from(JSON.stringify(['nexowire.transfer.target-publication.v1','TRANSFER_TARGET',tf,target.stageIdentitySha256,'STAGE_ABSENT','TARGET_SAME_FILE','TARGET_FLUSHED','ORIGINAL_RECEIPT_FLUSHED',pin(rk.publicKey),receiptSemanticSha256,now,now+2000]));
  const pub={payload:payload.toString('base64url'),signature:sign(null,payload,tk.privateKey).toString('base64url')};
  const terminal={outcome:'APPLIED',reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,receiptBytesSha256:sha(raw),receiptSemanticSha256,publicationEvidenceSha256:sha(payload),nativeOwnerSha256:o.nativeOwnerSha256,stageIdentitySha256:target.stageIdentitySha256};
  terminalProof=sign(null,Buffer.from(json(terminal)),evidence.privateKey);
  confirmProof=sign(null,Buffer.from(json(['CONFIRM',terminal])),evidence.privateKey);
  await assert.rejects(provider.prepareTerminal(o,pub,Buffer.from(JSON.stringify(rec,null,2)),terminalProof,signal()),/RECEIPT_BYTES/);
  await assert.rejects(provider.prepareTerminal(o,pub,raw,Buffer.alloc(64),signal()),/LAB_TERMINAL_DENIED/);ok('raw receipt bytes and native terminal signature denial');
  const result=await provider.prepareTerminal(o,pub,raw,terminalProof,signal());assert.equal(result.status,'PENDING_TERMINAL');assert.equal(result.effectAuthorized,false);assert.equal((await f.uses())[0].state,'CONSUMED');
  // Simulate caller loss of prepared response by refusing any second prepare.
  await assert.rejects(provider.prepareTerminal(o,pub,raw,terminalProof,signal()));
  await assert.rejects(f.w.current());await assert.rejects(provider.confirmTerminal(p.requestId,result.terminalSha256,Buffer.alloc(64),signal()),/LAB_CONFIRM_DENIED/);ok('terminal pending excludes other writer after discarded reply');
  await provider.confirmTerminal(p.requestId,result.terminalSha256,confirmProof,signal());
  await assert.rejects(provider.confirmTerminal(p.requestId,result.terminalSha256,confirmProof,signal()));assert.equal((await f.uses())[0].state,'TERMINAL');assert.equal((await f.w.current()).state,'COMMITTED');ok('explicit terminal settlement durable, replay denied');
  const a=await seed(true),at=a.authorize(transition(a.s));
  await stageConsume(consume,a.boundary(consume),a.s,at.leaseId);
  const signerConfig={primary:ackPool,signer:ack.privateKey,signerSpkiSha256:pin(ack.publicKey),witnessSpkiSha256:pin(wkey.publicKey),originalAuthorizationSpkiSha256:pin(evidence.publicKey),verifyNativeLocked:async(_db,expected)=>{assert.deepEqual(expected.scope,a.s);}};
  assert.throws(()=>a.backend.bindRecoveryAck({...signerConfig,signerSpkiSha256:pin(wkey.publicKey)}),/ENROLLMENT/);
  const issuer=a.backend.bindRecoveryAck(signerConfig),issuedMs=Date.now(),expected={domain:'nexowire.recovery.consume-ack.v1',scope:a.s,leaseId:at.leaseId,head:at.next,state:'CONSUMED',issuedMs,expiresMs:issuedMs+5000};
  const signed=await issuer.signCommitted(expected);await issuer.verifyForNativeEffect(signed,expected);
  const env=JSON.parse(Buffer.from(signed).toString());a.w.verifyAckSignature(Buffer.from(env.payload,'base64url'),Buffer.from(env.signature,'base64url'),ack.publicKey.export({type:'spki',format:'pem'}).toString(),expected);
  assert.equal((await a.uses())[0].ack_issuance_sha256,sha(json(expected)));ok('existing ACK codec and durable issuance with distinct LAB key');
  await assert.rejects(issuer.signCommitted(expected),/ALREADY_ISSUED/);await assert.rejects(issuer.verifyForNativeEffect(Buffer.from('{}'),expected));ok('discarded ACK cannot be reissued; altered envelope denied');
  await a.w.freezeUnknown(at,'ACK_UNKNOWN');await assert.rejects(issuer.verifyForNativeEffect(signed,expected),/WITNESS_DIVERGED/);ok('frozen witness invalidates native ACK verification');
  assert.equal(passed,8);console.log('NX03_TERMINAL_NEW 8 PASS; LAB_EVIDENCE_ONLY');
 }finally{for(const s of servers){s.closeAllConnections();await new Promise(r=>s.close(r));}for(const p of pools)await p.end();}
});
