// Real disposable PG + existing signed HTTPS protocol; all keys/evidence LAB only.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,randomUUID,generateKeyPairSync,sign,verify,X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,realpathSync} from 'node:fs';
import path from 'node:path';
import pg from 'pg';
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
 const pools=[ext,admin,consume,reconcile],servers=[],tls=certificates(mkdtempSync(path.join(root,'tls-')));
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
  const backend=new PostgresLifecycleWitness({pool:ext,authorityId,storeId,verifyProvenance:provenance,verifyTransitionLocked:async(_db,t,_peer,signal)=>{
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
  return {s,deviceEpoch,w,c,authorize,row,uses,op,boundary,provenance,drop:()=>{drop=true;}};
 }
 try{
  const f=await seed(true),lease=uid(),t=f.authorize(transition(f.s,genesis,lease));
  const backup=path.join(root,'before.dump'),args=['-h',path.join(root,'primary','sock'),'-p','55483','-U','nx_fixture_admin'];
  execFileSync('pg_dump',[...args,'-d','postgres','-Fc','-f',backup],{timeout:30000});
  assert.deepEqual(await stageConsume(consume,f.boundary(consume),f.s,lease),t);
  assert.equal((await f.uses())[0].state,'CONSUMED');assert.equal((await f.row()).head,t.next.hash);ok('primary CAS and external pending/append/readback');
  await assert.rejects(f.w.preparePending(t));await assert.rejects(f.w.compareAndAppend(t));ok('duplicate consumption denied');
  await admin.query('CREATE DATABASE restored');execFileSync('pg_restore',[...args,'-d','restored','--exit-on-error',backup],{timeout:30000});
  const restored=new pg.Pool(cfg('primary','nx_fixture_consume','restored'));pools.push(restored);
  await assert.rejects(createRecoveryCommitReadback(restored,f.w).readback(t),/DB_HEAD_DIVERGED/);
  await assert.rejects(stageConsume(restored,f.boundary(restored),f.s,uid()));assert.equal((await f.row()).head,t.next.hash);ok('real pg_dump/pg_restore divergence');
  const terminal={outcome:'NO_EFFECT',evidenceSha256:h('7')},end=f.authorize(transition(f.s,t.next,lease,terminal,f.op,t.next));
  await assert.rejects(stageTerminal(reconcile,f.boundary(reconcile),t,terminal,Buffer.alloc(64)),/FIXTURE_TERMINAL_SIGNATURE_DENIED/);
  const proof=sign(null,Buffer.from(json([t,terminal])),evidence.privateKey);
  await stageTerminal(reconcile,f.boundary(reconcile),t,terminal,proof);assert.equal((await f.uses())[0].state,'TERMINAL');assert.equal((await f.row()).head,end.next.hash);
  await assert.rejects(stageTerminal(reconcile,f.boundary(reconcile),t,terminal,proof));ok('signed fixture terminal and duplicate denial');
  const race=await seed(),a=race.authorize(transition(race.s)),b=race.authorize(transition({...race.s,requestId:uid(),attemptId:uid(),authorizationId:uid(),transactionSha256:sha(uid())}));
  assert.equal((await Promise.allSettled([race.w.preparePending(a),race.w.preparePending(b)])).filter(x=>x.status==='fulfilled').length,1);assert.equal((await race.uses()).length,1);ok('concurrent reservation one winner');
  const lost=await seed(),lt=lost.authorize(transition(lost.s));lost.drop();
  await assert.rejects(lost.w.preparePending(lt));assert.equal((await lost.row()).state,'PENDING');await assert.rejects(lost.w.preparePending(lt));
  await lost.w.freezeUnknown(lt,'TRANSACTION_OR_READBACK_UNKNOWN');await assert.rejects(lost.w.compareAndAppend(lt));assert.equal((await lost.row()).state,'FROZEN');ok('lost prepare reply retains pending/freeze');
  const la=await seed(),lat=la.authorize(transition(la.s));await la.w.preparePending(lat);la.drop();
  await assert.rejects(la.w.compareAndAppend(lat));assert.equal((await la.uses())[0].state,'CONSUMED');await assert.rejects(la.w.compareAndAppend(lat));
  await assert.rejects(la.w.preparePending(la.authorize(transition({...la.s,resourceId:uid(),requestId:uid(),attemptId:uid(),authorizationId:uid(),transactionSha256:sha(uid())},lat.next))));
  await la.w.freezeUnknown(lat,'ACK_UNKNOWN');ok('lost append ACK burns consume and blocks other resource');
  const stale=await seed();await assert.rejects(stale.w.preparePending(stale.authorize(transition({...stale.s,generation:'2'}))));
  await assert.rejects(stale.w.preparePending(stale.authorize(transition({...stale.s,ownerEpoch:'2'}))));assert.equal((await stale.uses()).length,0);ok('stale generation/owner epoch');
  const exp=await seed(),et=exp.authorize(transition({...exp.s,deadlineMs:Date.now()-1}));await assert.rejects(exp.w.preparePending(et),/EXPIRED/);
  const near=exp.authorize(transition({...exp.s,deadlineMs:Date.now()+1500}));await exp.w.preparePending(near);await new Promise(r=>setTimeout(r,1550));
  await assert.rejects(exp.w.compareAndAppend(near),/EXPIRED/);assert.equal((await exp.row()).state,'PENDING');ok('lease expiry retains pending');
  const rev=await seed(),rt=rev.authorize(transition(rev.s));await rev.w.preparePending(rt);
  const i={kind:'freeze',authorityId:rev.s.authorityId,deviceId:rev.s.deviceId,ownerId:rev.s.ownerAccountId,epoch:rev.deviceEpoch};
  const mono=new PostgresMonotonicWitness({pool:ext,authorityId:rev.s.authorityId,resolvePrincipal:async()=>undefined,verifyProvenance:rev.provenance,verifyOperatorApproval:async(x,p)=>verify(null,Buffer.from(json(x)),evidence.publicKey,Buffer.from(p,'base64url'))});
  await mono.freezeDevice(rev.s.deviceId,rev.deviceEpoch,rev.s.ownerAccountId,sign(null,Buffer.from(json(i)),evidence.privateKey).toString('base64url'));
  await assert.rejects(rev.w.compareAndAppend(rt));assert.equal((await rev.row()).state,'PENDING');ok('existing monotonic witness freeze ordering');
  const auth=await seed();await assert.rejects(auth.w.preparePending(transition({...auth.s,installationLineageId:uid()})));assert.equal((await auth.uses()).length,0);ok('unapproved installation evidence denied');
  await assert.rejects(new ProtectedRecoveryWitnessReadback({...auth.c,clientCertificatePem:tls('wrong.pem'),clientKeyPem:tls('wrong.key')}).current());ok('wrong mTLS peer denied');
  const dead=new ProtectedRecoveryWitnessReadback({...auth.c,endpoint:'https://127.0.0.1:1/v1/lifecycle/readback',timeoutMs:500});
  await assert.rejects(dead.preparePending(auth.authorize(transition(auth.s))));assert.equal((await auth.uses()).length,0);ok('network unavailable fail closed');
  assert.equal(passed,13);console.log('NX03_ISOLATED_CASES 13 PASS; PRODUCTION_PROVIDER_NOT_PROVISIONED; NATIVE_EFFECT_NOT_RUN');
 }finally{for(const s of servers){s.closeAllConnections();await new Promise(r=>s.close(r));}for(const p of pools)await p.end();}
});
