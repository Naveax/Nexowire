// Explicit fixture-only runner. Real PostgreSQL + real HTTPS/mTLS and Ed25519.
// No ambient DSN, production credentials, or effect issuer. The witness fixture
// is a separate state file, NOT proof of a separately operated restore domain.
const {test}=require('node:test'),assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {readFileSync,writeFileSync,mkdtempSync,rmSync,mkdirSync,openSync,fsyncSync,closeSync,renameSync}=require('node:fs');
const {tmpdir}=require('node:os'),path=require('node:path');
const {generateKeyPairSync,createHash,randomUUID,sign,X509Certificate}=require('node:crypto');
const {createServer}=require('node:https');
const ts=require('typescript'),Module=require('node:module');
const file=path.resolve(__dirname,'../../src/security/recovery-provider-readback.ts');
const compiled=ts.transpileModule(readFileSync(file,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});
assert.equal(compiled.diagnostics.length,0);const mod=new Module(file,module);mod.filename=file;mod._compile(compiled.outputText,file);
const {ProtectedRecoveryWitnessReadback,createFrozenRecoveryReadback}=mod.exports;
const json=v=>JSON.stringify(sort(v));function sort(v){return Array.isArray(v)?v.map(sort):v!==null&&typeof v==='object'?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,sort(x)])):v;}
const sha=v=>createHash('sha256').update(v).digest('hex'),hex=c=>c.repeat(64),pin=k=>sha(k.export({format:'der',type:'spki'}));
const uid=randomUUID,DOMAIN='nexowire.lifecycle.witness.readback.v1';
function tlsFixture(dir){
 const openssl=(...a)=>execFileSync('openssl',a,{cwd:dir,stdio:'ignore',timeout:10000});
 openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-subj','/CN=NX02 fixture CA','-days','1');
 for(const name of ['server','client','wrong']){
  openssl('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name);
  writeFileSync(path.join(dir,name+'.ext'),name==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
  openssl('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',name+'.pem','-days','1','-extfile',name+'.ext');
 }
 const read=n=>readFileSync(path.join(dir,n),'utf8');return {read,ca:read('ca.pem'),cert:read('server.pem'),key:read('server.key'),clientCert:read('client.pem'),clientKey:read('client.key')};
}
function transition(f,previous=f.genesis){const s={...f.identity,ownerAccountId:f.owner,ownerEpoch:'1',directoryHead:f.directoryHead,deviceId:uid(),installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'1',purpose:'rollback',transactionSha256:hex('b'),authorizationId:uid(),attemptId:uid(),requestId:uid(),challenge:hex('c'),requestSha256:hex('d'),bindingSha256:hex('e'),envelopeSha256:hex('f'),signerSpkiSha256:hex('1'),deadlineMs:Date.now()+25000};const leaseId=uid(),sequence=(BigInt(previous.sequence)+1n).toString(),next={sequence,hash:sha(json(['nexowire.lifecycle.transition.v1',previous.sequence,previous.hash,sequence,['CONSUME',s,leaseId]]))};return {kind:'CONSUME',scope:s,leaseId,previous,next};}

// Separate fixture ONLY. Atomic file replacement exercises commit-before-reply
// and restart-read semantics, not independently operated witness custody.
test('V3 authenticated mutation transport and ACK verifier',async()=>{
 const dir=mkdtempSync(path.join(tmpdir(),'nx02-witness-transition-'));let server;
 try{
 const tls=tlsFixture(dir),keys=generateKeyPairSync('ed25519'),ack=generateKeyPairSync('ed25519');
 const identity={authorityId:uid(),storeId:uid()},owner=uid(),directoryHead=hex('a'),genesis={sequence:'0',hash:hex('0')},f={identity,owner,directoryHead,genesis};
 const t=transition(f),digest=x=>sha(json(['nexowire.lifecycle.pending.v1',x]));
 const filename=path.join(dir,'state.json'),base={...identity,head:genesis,state:'COMMITTED',transitionSha256:hex('1'),ownerAccountId:owner,ownerEpoch:'1',directoryHead};
 const save=s=>{const temp=filename+'.tmp',fd=openSync(temp,'w',0o600);try{writeFileSync(fd,json(s));fsyncSync(fd);}finally{closeSync(fd);}renameSync(temp,filename);const d=openSync(dir,'r');try{fsyncSync(d);}finally{closeSync(d);}};
 const load=()=>JSON.parse(readFileSync(filename,'utf8'));save(base);
 let mode='normal',last,requests=0;
 server=createServer({key:tls.key,cert:tls.cert,ca:tls.ca,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},(req,res)=>{
  const cert=req.socket.getPeerCertificate();if(!req.socket.authorized||cert.fingerprint256!==new X509Certificate(tls.clientCert).fingerprint256||req.method!=='POST'){res.writeHead(403);res.end();return;}
  const chunks=[];let n=0;req.on('data',c=>{n+=c.length;if(n>32768)req.destroy();else chunks.push(c);});req.on('end',()=>{try{
    requests++;const raw=Buffer.concat(chunks),r=JSON.parse(raw);assert.equal(r.authorityId,identity.authorityId);assert.equal(r.storeId,identity.storeId);let s=load();
    if(r.action==='READBACK'){assert.equal(req.url,'/v1/lifecycle/readback');assert.equal(r.domain,DOMAIN);}
    else if(r.action==='READ_FROZEN'){assert.equal(req.url,'/v1/lifecycle/transition');assert.equal(r.domain,'nexowire.lifecycle.witness.transition.v1');assert.equal(s.state,'FROZEN');assert.equal(r.operatorEvidence,Buffer.alloc(32,7).toString('base64url'));}
    else{assert.equal(req.url,'/v1/lifecycle/transition');assert.equal(r.domain,'nexowire.lifecycle.witness.transition.v1');assert.equal(r.transitionSha256,digest(r.transition));const tr=r.transition;
      if(r.action==='PREPARE_PENDING'){assert.equal(s.state,'COMMITTED');assert.deepEqual(s.head,tr.previous);s={...s,state:'PENDING',transitionSha256:r.transitionSha256};}
      else if(r.action==='COMPARE_APPEND'){assert.equal(s.state,'PENDING');assert.equal(s.transitionSha256,r.transitionSha256);assert.deepEqual(s.head,tr.previous);s={...s,state:'COMMITTED',head:tr.next};}
      else if(r.action==='FREEZE_UNKNOWN'){assert.ok([json(tr.previous),json(tr.next)].includes(json(s.head)));s={...s,state:'FROZEN',transitionSha256:r.transitionSha256};}
      else throw Error('unknown action');
      save(s);
    }
    if(mode==='disconnect'){req.socket.destroy();return;}
    const now=Date.now(),snapshot={...s,issuedMs:now,expiresMs:now+3000};if(mode==='owner')snapshot.ownerEpoch='2';if(mode==='digest')snapshot.transitionSha256=hex('e');if(mode==='head')snapshot.head={sequence:'999',hash:hex('b')};
    const p={domain:r.domain,nonce:r.nonce,requestSha256:sha(raw),snapshot,...(r.action==='READ_FROZEN'?{transition:t}:{})};const bytes=Buffer.from(json(p));const sig=sign(null,bytes,mode==='signer'?ack.privateKey:keys.privateKey);
    const body=mode==='replay'&&last?last:Buffer.from(JSON.stringify({payload:bytes.toString('base64url'),signature:sig.toString('base64url')}));last=body;
    res.writeHead(200,{'content-type':'application/json','content-length':body.length,'connection':'close'});res.end(body);
  }catch{res.writeHead(403);res.end();}});
 });await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 const config={...identity,endpoint:`https://127.0.0.1:${server.address().port}/v1/lifecycle/readback`,caPem:tls.ca,clientCertificatePem:tls.clientCert,clientKeyPem:tls.clientKey,serverSpkiSha256:pin(new X509Certificate(tls.cert).publicKey),witnessPublicKeyPem:keys.publicKey.export({format:'pem',type:'spki'}).toString(),witnessSpkiSha256:pin(keys.publicKey),recoveryAckSpkiSha256:pin(ack.publicKey)};
 const w=new ProtectedRecoveryWitnessReadback(config),check=name=>console.log('PASS '+name);
 assert.deepEqual(await w.preparePending(t),{state:'PENDING',transitionSha256:digest(t)});assert.equal(load().state,'PENDING');check('signed prepare binds exact durable fixture transition');
 assert.deepEqual(await w.compareAndAppend(t),{head:t.next,transitionKind:t.kind,leaseId:t.leaseId,directoryHead});assert.deepEqual(load().head,t.next);check('signed append binds exact next head');
 await w.freezeUnknown(t,'ACK_UNKNOWN');assert.equal(load().state,'FROZEN');assert.equal((await w.current()).state,'FROZEN');check('confirmed freeze survives new readback');
 save(base);mode='disconnect';const before=requests;await assert.rejects(w.preparePending(t),/UNKNOWN/);assert.equal(requests,before+1);assert.equal(load().state,'PENDING');mode='normal';await w.freezeUnknown(t,'TRANSACTION_OR_READBACK_UNKNOWN');check('lost prepare response retains pending, no retry, explicit freeze');
 save(base);await w.preparePending(t);mode='disconnect';await assert.rejects(w.compareAndAppend(t),/UNKNOWN/);assert.deepEqual(load().head,t.next);mode='normal';await w.freezeUnknown(t,'TRANSACTION_OR_READBACK_UNKNOWN');check('lost append response retains next head, explicit freeze');
 for(const [fault,expected] of [['owner',/OWNER_DIVERGED/],['digest',/RECEIPT_MISMATCH/],['head',/RECEIPT_MISMATCH/],['replay',/BINDING_DENIED/],['signer',/SIGNATURE_DENIED/]]){save(base);mode=fault;await assert.rejects(w.preparePending(t),expected);}mode='normal';check('owner/digest/head/signer/replay mismatch denies');
 save({...base,ownerEpoch:'2'});await w.freezeUnknown(t,'ACK_UNKNOWN');assert.equal(load().state,'FROZEN');check('safety freeze does not require stale owner epoch');
 const now=Date.now(),expected={domain:'nexowire.recovery.consume-ack.v1',scope:t.scope,leaseId:t.leaseId,head:t.next,state:'CONSUMED',issuedMs:now,expiresMs:Math.min(now+1000,t.scope.deadlineMs)},bytes=Buffer.from(json(expected)),sig=sign(null,bytes,ack.privateKey),pub=ack.publicKey.export({format:'pem',type:'spki'}).toString();
 assert.equal(w.verifyAckSignature(bytes,sig,pub,expected,now),undefined);assert.throws(()=>w.verifyAckSignature(bytes,sig,pub,expected,expected.expiresMs),/ACK_DENIED/);assert.throws(()=>w.verifyAckSignature(bytes,sig,config.witnessPublicKeyPem,expected,now),/ACK_DENIED/);assert.throws(()=>w.verifyAckSignature(bytes,sig,pub,{...expected,leaseId:uid()},now),/ACK_DENIED/);check('ACK exact signature/expiry/lease/pin; no effect output');
 const op={ownerAccountId:owner,ownerEpoch:'2',directoryHead:hex('b')},terminal={outcome:'NO_EFFECT',evidenceSha256:hex('c')},seq=(BigInt(t.next.sequence)+1n).toString(),end={kind:'TERMINAL',scope:t.scope,leaseId:t.leaseId,previous:t.next,originalConsume:t.next,operator:op,terminal,next:{sequence:seq,hash:sha(json(['nexowire.lifecycle.transition.v1',t.next.sequence,t.next.hash,seq,['TERMINAL',t.scope,t.leaseId,t.next,terminal,op]]))}};
 save({...base,head:t.next,ownerEpoch:'2',directoryHead:op.directoryHead});await w.preparePending(end);await w.compareAndAppend(end);assert.deepEqual(load().head,end.next);check('terminal uses current operator, immutable original scope');
 const bad={...t,next:{...t.next,hash:hex('9')}};const count=requests;await assert.rejects(w.preparePending(bad),/TRANSITION_DENIED/);assert.equal(requests,count);check('invalid transition rejected before transport');
 save({...base,head:t.next,state:'FROZEN',transitionSha256:digest(t),ownerEpoch:'2'});
 const fakeDb={query:async()=>({rows:[{lifecycle_store_id:identity.storeId,lifecycle_sequence:genesis.sequence,lifecycle_head:genesis.hash}]})};
 const history=await w.readFrozenLocked(fakeDb,identity.authorityId,identity.storeId,genesis,Buffer.alloc(32,7));assert.deepEqual(history.transition,t);assert.equal(history.state,'FROZEN');
 await assert.rejects(w.readFrozenLocked(fakeDb,identity.authorityId,identity.storeId,genesis,Buffer.alloc(32,8)),/HTTP_DENIED/);await assert.rejects(w.readFrozenLocked(fakeDb,identity.authorityId,identity.storeId,t.next,Buffer.alloc(32,7)),/LOCAL_HEAD_DENIED/);check('signed frozen history binds original transition and operator evidence');
 const dbRead={async connect(){return {async query(sql){if(sql.includes('lock_recovery_anchor'))return {rows:[{lifecycle_store_id:identity.storeId,lifecycle_sequence:t.next.sequence,lifecycle_head:t.next.hash}]};if(sql.includes('helper_selection.leases'))return {rows:[{lifecycle_scope:t.scope,consume_sequence:t.next.sequence,consume_head:t.next.hash,state:'ACTIVE'}]};return {rows:[]};},release(){}};}};
 assert.equal(await createFrozenRecoveryReadback(dbRead,w).readbackFrozen(t),undefined);await assert.rejects(mod.exports.createRecoveryCommitReadback(dbRead,w).readback(t),/WITNESS_DIVERGED/);check('frozen historical readback is status only even after owner rotation');
 console.log('OFFLINE_MUTATION_TRANSPORT 12 PASS; actual remote durable provider NOT_RUN; native effect NOT_RUN');
 }finally{if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}rmSync(dir,{recursive:true,force:true});}
});
