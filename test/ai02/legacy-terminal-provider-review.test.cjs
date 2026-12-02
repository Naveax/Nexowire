'use strict';
// Real loopback TLS 1.3 + Ed25519 signatures. Remote state and SQL are
// deliberately synthetic, never durable-provider/native/production evidence.
const test=require('node:test');
const assert=require('node:assert/strict');
const {createHash,generateKeyPairSync,randomUUID,sign,X509Certificate}=require('node:crypto');
const {createServer}=require('node:https');
const {execFileSync}=require('node:child_process');
const {mkdtempSync,readFileSync,writeFileSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join}=require('node:path');
const {canonical,successor,transitionDigest}=require('./legacy-terminal-cas-orchestration-review.cjs');
const {runTerminalCasWithProviders,reconstructTerminalWithProviders,createV3BoundaryProofReader,makeClient,originalText}=require('./legacy-terminal-provider-review.cjs');
const sha=x=>createHash('sha256').update(x).digest('hex'),digest=x=>sha(canonical(x)),hex=n=>String(n).repeat(64);
const clone=x=>structuredClone(x),same=(a,b)=>canonical(a)===canonical(b);
const names=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
const terminalNames=['HELPER_RUNTIME','HELPER_DEPLOYMENT','CORE_WRITER','TRANSFER_SOURCE','TRANSFER_TARGET'];
const consent=Buffer.alloc(64,7);
let tls;
test.before(()=>{
 const root=mkdtempSync(join(tmpdir(),'nx-ai02-mtls-'));try{
 const run=(...args)=>execFileSync('openssl',args,{cwd:root,stdio:'ignore'});
 run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=NX synthetic CA');
 for(const side of ['server','client']){
  run('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side);
  writeFileSync(join(root,side+'.ext'),side==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
  run('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext');
 }
 const read=p=>readFileSync(join(root,p),'utf8'),cert=read('server.pem');tls={ca:read('ca.pem'),cert,key:read('server.key'),clientCertificatePem:read('client.pem'),clientKeyPem:read('client.key'),serverSpkiSha256:sha(new X509Certificate(cert).publicKey.export({type:'spki',format:'der'}))};
 }finally{rmSync(root,{recursive:true,force:true});}
});
function poolFor(record,options={}){
 let persisted=clone(record),stages=0,commits=0;const releases=[],queries=[];
 const pool={async connect(){let local=clone(persisted);return {async query(sql,args){queries.push(sql);
  if(sql==='BEGIN'||sql.startsWith('SET '))return {rows:[]};
  if(sql.includes('read_legacy_terminal_record'))return {rows:[{record:clone(local)}]};
  if(sql.includes('stage_legacy_terminal')){stages++;const t=JSON.parse(args[0]);assert.equal(args[1],local.original);assert.equal(args[2],local.originalJob);assert.equal(t.originalSha256,sha(local.original));assert.equal(t.previousHash,local.head.hash);assert.equal(t.previousSequence,local.head.sequence);const state=t.kind==='TRANSFER_CLAIM'?t.outcome:'RELEASED';local={...local,head:{sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash},state,terminal:t,original:local.original.replace('"state":'+JSON.stringify(t.originalState),'"state":'+JSON.stringify(state)).replace(/"legacy_terminal":null}$/, '"legacy_terminal":'+JSON.stringify(t)+'}')};return {rows:[{head:t.nextHash}]};}
  if(sql.includes("$1::jsonb-ARRAY")){return {rows:[{same:originalText(args[0],record.state)===args[1]}]};}
  if(sql==='COMMIT'){commits++;if(options.commit==='lost-before')throw Error('FIXTURE_COMMIT_UNKNOWN');persisted=clone(local);if(options.commit==='lost-after')throw Error('FIXTURE_COMMIT_UNKNOWN');return {rows:[]};}
  if(sql==='ROLLBACK')return {rows:[]};throw Error('unexpected SQL');
 },release(destroy){releases.push(destroy);}};}};
 return {pool,stages:()=>stages,commits:()=>commits,releases,queries,record:()=>clone(persisted)};
}
async function fixture(t,kind='CORE_CLAIM',mode={}){
 const authorityId=randomUUID(),storeId=randomUUID(),ownerAccountId=randomUUID(),rowId=randomUUID(),directoryId=randomUUID(),restoreEpoch=randomUUID(),devices=[randomUUID(),...(kind==='TRANSFER_CLAIM'?[randomUUID()]:[])];
 const originalState=kind==='CORE_CLAIM'?'COMMITTED':kind==='TRANSFER_CLAIM'?'UNKNOWN':'ACTIVE';
 const record={authorityId,storeId,head:{sequence:'9',hash:hex(1)},kind,rowId,original:'{"id":"'+rowId+'","state":"'+originalState+'","sequence":9223372036854775806,"nested":{"state":"preserve","legacy_terminal":null},"legacy_terminal":null}',originalJob:kind==='TRANSFER_CLAIM'?'{"pending_id":"'+rowId+'","offset":9223372036854775806}':null,state:originalState,devices,terminal:null};
 const keyNames=['witness','directory',...names.filter(x=>x!=='OWNER_DIRECTORY')],keys=Object.fromEntries(keyNames.map(n=>[n,generateKeyPairSync('ed25519')]));keys.OWNER_DIRECTORY=keys.directory;
 const actions=[],responses=[],socketsClosed=[];let pending,appended,freeze=false,head=record.head,owner=ownerAccountId,directoryHead=hex(2),epoch='4';
 const config={authorityId,storeId,directoryId,directoryGeneration:'7',restoreEpoch,registrationSha256:hex(3),installationId:randomUUID(),enrollmentId:randomUUID(),originalSignerSpkiSha256:hex(4),recoveryAckSpkiSha256:hex(5)};
 function snapshot(){return {authorityId,storeId,head,state:'FROZEN',ownerAccountId:owner,ownerEpoch:epoch,directoryHead,frozenWitnessSha256:appended?transitionDigest(appended):hex(6),expiresMs:Date.now()+4000};}
 function receipt(t,state){return {state,transitionSha256:transitionDigest(t),head:state==='FROZEN_PENDING'?{sequence:t.previousSequence,hash:t.previousHash}:state==='FROZEN_UNKNOWN'?head:{sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash}};}
 function history(){assert.ok(appended);return {snapshot:snapshot(),transition:appended,receipt:receipt(appended,'FROZEN_APPENDED')};}
 const server=createServer({key:tls.key,cert:tls.cert,ca:tls.ca,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{
  try{
   assert.equal(req.socket.authorized,true);assert.equal(req.socket.getProtocol(),'TLSv1.3');
   const chunks=[];for await(const c of req)chunks.push(c);const raw=Buffer.concat(chunks),q=JSON.parse(raw);assert.equal(raw.toString(),canonical(q));assert.equal(q.authorityId,authorityId);assert.equal(q.storeId,storeId);actions.push(q.action);const {action,payload:p}=q;
   let value,key='witness';
   if(action==='READ_FROZEN_TERMINAL_STATE')value=snapshot();
   else if(action==='VERIFY_TERMINAL_MUTATION'||action==='VERIFY_TERMINAL_RECONSTRUCTION'){
    key='directory';assert.equal(p.operatorEvidence,consent.toString('base64url'));const c=p.challenge;
    value={decision:action.endsWith('RECONSTRUCTION')?'TERMINAL_RECONSTRUCTION_ONLY':'TERMINAL_MUTATION_ONLY',challengeSha256:digest(c),directoryId,directoryGeneration:'7',restoreEpoch,registrationSha256:hex(3),ownerAccountId:owner,ownerEpoch:epoch,directoryHead,devices:c.devices,expiresMs:Date.now()+3000};
    if(mode.directoryDecision)value.decision=mode.directoryDecision;if(mode.directoryWrongOwner)value.ownerEpoch='99';if(mode.directoryRegistration)value.registrationSha256=hex(9);
   }else if(action==='READ_ORIGINAL_FENCE'){
    key=p.writer;value={challengeSha256:digest(p.challenge),writer:p.writer,deviceId:p.deviceId,permanentlyFenced:true,outcome:'NO_EFFECT',evidenceSha256:hex(7),expiresMs:Date.now()+3000};
    if(mode.writerDenied===p.writer)value.permanentlyFenced=false;if(mode.writerMismatch===p.writer)value.deviceId=randomUUID();if(mode.writerDisagrees===p.writer)value.outcome='APPLIED';
   }else if(action==='PREPARE_FROZEN_TERMINAL'){
    assert.ok(p.proofs.directory.signature);assert.equal(p.proofs.observations.length,kind==='CORE_CLAIM'?1:2);assert.equal(p.operatorEvidence,consent.toString('base64url'));pending=clone(p.transition);value=receipt(pending,'FROZEN_PENDING');if(mode.lostPrepare){req.socket.destroy();return;}
   }else if(action==='APPEND_FROZEN_TERMINAL'){
    assert.ok(same(p.transition,pending));appended=clone(pending);head=receipt(appended,'FROZEN_APPENDED').head;value=receipt(appended,'FROZEN_APPENDED');if(mode.lostAppend){req.socket.destroy();return;}
   }else if(action==='FREEZE_TERMINAL_UNKNOWN'){freeze=true;value=receipt(p.transition,'FROZEN_UNKNOWN');if(mode.lostFreeze){req.socket.destroy();return;}}
   else if(action==='READ_FROZEN_TERMINAL_COMMIT')value=receipt(appended,'FROZEN_APPENDED');
   else if(action==='READ_FROZEN_TERMINAL_HISTORY'){assert.equal(p.operatorEvidence,consent.toString('base64url'));value=history();if(mode.badHistory)value.transition={...value.transition,originalSha256:hex(8)};}
   else if(action==='READ_V3_DIRECTORY_PROOF'||action==='READ_V3_WRITER_PROOF'){
    key=action==='READ_V3_DIRECTORY_PROOF'?'directory':p.writer;const s=p.scope,c=p.challenge,common={nonce:c.nonce,requestSha256:digest(c),authorityId,storeId,scopeSha256:c.scopeSha256,issuedMs:Date.now(),expiresMs:Date.now()+3000};
    const inner=key==='directory'&&action==='READ_V3_DIRECTORY_PROOF'?{...common,domain:'nexowire.lifecycle.owner-directory.v1',directoryId,directoryGeneration:mode.v3WrongGeneration?'8':'7',restoreEpoch,registrationSha256:hex(3),ownerAccountId:s.ownerAccountId,ownerEpoch:s.ownerEpoch,directoryHead:s.directoryHead,deviceId:s.deviceId,installationId:config.installationId,installationLineageId:s.installationLineageId,enrollmentId:config.enrollmentId,resourceId:s.resourceId,bootId:s.bootId,sessionEpoch:s.sessionEpoch,generation:s.generation,originalSignerSpkiSha256:s.signerSpkiSha256,state:'ACTIVE'}:{...common,domain:'nexowire.lifecycle.writer-fence.v1',writer:p.writer,state:'FENCED',head:c.head,directoryHead:s.directoryHead,nativeFenceSha256:hex(7),evidenceSha256:hex(8)};
    const bytes=Buffer.from(canonical(inner));value={payload:bytes.toString('base64url'),signature:sign(null,bytes,keys[mode.v3WrongInnerSigner&&key==='MANUAL'?'directory':key].privateKey).toString('base64url')};
   }
   else throw Error('unknown action');
   const body={domain:q.domain,action,authorityId,storeId,nonce:mode.wrongNonce?hex(0):q.nonce,requestSha256:sha(raw),issuedMs:Date.now(),expiresMs:Date.now()+4500,result:value};
   if(mode.expired){body.issuedMs=Date.now()-6000;body.expiresMs=Date.now()-1000;}
   const bytes=Buffer.from(canonical(body)),envelope=Buffer.from(JSON.stringify({payload:bytes.toString('base64url'),signature:sign(null,bytes,keys[mode.wrongSigner?'directory':key].privateKey).toString('base64url')}));
   const send=()=>{responses.push(action);if(!res.destroyed){res.writeHead(200,{'content-type':'application/json','content-length':envelope.length});res.end(envelope);}};
   if(mode.delayAction===action){res.once('close',()=>socketsClosed.push(action));setTimeout(send,mode.delayMs??350);}else send();
  }catch(e){res.destroy(e);}
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>{server.closeAllConnections();server.close(resolve);}));
 const origin='https://127.0.0.1:'+server.address().port;
 const endpoint=(n,path)=>({endpoint:origin+path,caPem:tls.ca,clientCertificatePem:tls.clientCertificatePem,clientKeyPem:tls.clientKeyPem,serverSpkiSha256:tls.serverSpkiSha256,publicKeyPem:keys[n].publicKey.export({type:'spki',format:'pem'}).toString(),signerSpkiSha256:sha(keys[n].publicKey.export({type:'spki',format:'der'})),timeoutMs:mode.timeoutMs??2200});
 config.witness=endpoint('witness','/v1/lifecycle/transition');config.directory=endpoint('directory','/v1/lifecycle/owner-directory');config.participants=Object.fromEntries(terminalNames.map(n=>[n,endpoint(n,'/v1/lifecycle/writer-evidence')]));
 const run=(p)=>runTerminalCasWithProviders(p.pool,config,kind,rowId,consent);
 const reconstruct=(p,signal)=>reconstructTerminalWithProviders(p.pool,config,kind,rowId,consent,signal);
 const seedAhead=()=>{const q={authorityId,storeId,kind,rowId,originalSha256:sha(record.original),jobSha256:record.originalJob===null?'0'.repeat(64):sha(record.originalJob),originalState,previousSequence:record.head.sequence,previousHash:record.head.hash,outcome:'NO_EFFECT',evidenceSha256:hex(7),ownerAccountId,ownerEpoch:epoch,directoryHead,frozenWitnessSha256:hex(6)};appended={...q,nextHash:successor(q)};pending=appended;head=receipt(appended,'FROZEN_APPENDED').head;return appended;};
 return {config,record,actions,responses,socketsClosed,run,reconstruct,seedAhead,endpoint,keys,freeze:()=>freeze,pending:()=>pending,appended:()=>appended,rotate(){owner=randomUUID();epoch='5';directoryHead=hex(8);}};
}
const absent=(a,...names)=>names.every(n=>!a.includes(n));
const reject=async(p,re)=>assert.rejects(p,re);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
test('actual mTLS terminal integration reuses frozen orchestration, one append, no effect ACK',async t=>{
 const f=await fixture(t),p=poolFor(f.record);const r=await f.run(p);assert.equal(r.status,'TERMINAL_RECORDED_FROZEN');assert.deepEqual(Object.keys(r).sort(),['head','status']);assert.equal(p.stages(),1);assert.equal(p.commits(),1);assert.equal(f.actions.filter(x=>x==='APPEND_FROZEN_TERMINAL').length,1);assert.equal(p.record().state,'RELEASED');
});
test('wrong directory decision, owner and registered directory generation cannot stage',async t=>{
 for(const mode of [{directoryDecision:'TERMINAL_STATUS_ONLY'},{directoryWrongOwner:true},{directoryRegistration:true}]){const f=await fixture(t,'CORE_CLAIM',mode),p=poolFor(f.record);await reject(f.run(p),/DIRECTORY_DENIED/);assert.equal(p.stages(),0);assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL'));}
});
test('transfer both endpoints signed permanent fence, disagreement or wrong device denies',async t=>{
 for(const mode of [{writerDenied:'TRANSFER_TARGET'},{writerMismatch:'TRANSFER_SOURCE'},{writerDisagrees:'TRANSFER_TARGET'}]){const f=await fixture(t,'TRANSFER_CLAIM',mode),p=poolFor(f.record);await reject(f.run(p),/FENCE_DENIED/);assert.equal(p.stages(),0);assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL'));}
});
test('transfer terminal CAS retains exact pending job and original huge bigint',async t=>{const f=await fixture(t,'TRANSFER_CLAIM'),p=poolFor(f.record);await f.run(p);assert.equal(p.record().originalJob,f.record.originalJob);assert.equal(p.record().state,'NO_EFFECT');assert.equal(originalText(p.record().original,f.record.state),f.record.original);});
test('helper requires both distinct registered observers, no missing participant fallback',async t=>{const f=await fixture(t,'HELPER_LEASE',{writerDenied:'HELPER_DEPLOYMENT'}),p=poolFor(f.record);await reject(f.run(p),/FENCE_DENIED/);assert.equal(p.stages(),0);const cfg={...f.config,participants:{...f.config.participants}};delete cfg.participants.HELPER_RUNTIME;await reject(runTerminalCasWithProviders(p.pool,cfg,'HELPER_LEASE',f.record.rowId,consent),/WRITER_INVENTORY/);});
test('wrong nonce, signer and expired signed response denied over real TLS',async t=>{
 for(const mode of [{wrongNonce:true},{wrongSigner:true},{expired:true}]){const f=await fixture(t,'CORE_CLAIM',mode),p=poolFor(f.record);await reject(f.run(p),/BINDING_DENIED|SIGNATURE_DENIED/);assert.equal(p.stages(),0);}
});
test('TLS server SPKI and signing-domain reuse denied before stage',async t=>{const f=await fixture(t),p=poolFor(f.record);await reject(runTerminalCasWithProviders(p.pool,{...f.config,witness:{...f.config.witness,serverSpkiSha256:hex(9)}},'CORE_CLAIM',f.record.rowId,consent),/PROVIDER_UNKNOWN/);await reject(runTerminalCasWithProviders(p.pool,{...f.config,recoveryAckSpkiSha256:f.config.witness.signerSpkiSha256},'CORE_CLAIM',f.record.rowId,consent),/SIGNER_SEPARATION/);assert.equal(p.stages(),0);});
test('external cancellation destroys in-flight HTTPS; late signed result cannot resolve',async t=>{const f=await fixture(t,'CORE_CLAIM',{delayAction:'READ_FROZEN_TERMINAL_STATE',delayMs:350});const ac=new AbortController(),call=makeClient(f.config.witness,'/v1/lifecycle/transition',f.config.authorityId,f.config.storeId);const p=call('READ_FROZEN_TERMINAL_STATE',{},ac.signal);const rejected=assert.rejects(p,/CANCELLED/);for(let i=0;i<80&&!f.actions.length;i++)await sleep(5);assert.equal(f.actions.length,1);ac.abort();await rejected;await sleep(450);assert.ok(f.socketsClosed.includes('READ_FROZEN_TERMINAL_STATE'));assert.ok(f.responses.includes('READ_FROZEN_TERMINAL_STATE'));await reject(call('READ_FROZEN_TERMINAL_STATE',{},ac.signal),/CANCELLED/);assert.equal(f.actions.length,1);});
test('actual HTTPS timeout closes socket; late reply rejected',async t=>{const f=await fixture(t,'CORE_CLAIM',{delayAction:'READ_FROZEN_TERMINAL_STATE',delayMs:350,timeoutMs:100});const call=makeClient(f.config.witness,'/v1/lifecycle/transition',f.config.authorityId,f.config.storeId);await reject(call('READ_FROZEN_TERMINAL_STATE',{}),/TIMEOUT/);await sleep(450);assert.ok(f.socketsClosed.includes('READ_FROZEN_TERMINAL_STATE'));});
test('lost prepare ACK freezes original, no stage/append/retry even when freeze ACK lost',async t=>{const f=await fixture(t,'CORE_CLAIM',{lostPrepare:true,lostFreeze:true}),p=poolFor(f.record);await reject(f.run(p),/UNKNOWN/);assert.ok(f.pending());assert.equal(f.freeze(),true);assert.equal(p.stages(),0);assert.ok(absent(f.actions,'APPEND_FROZEN_TERMINAL'));assert.equal(f.actions.filter(x=>x==='PREPARE_FROZEN_TERMINAL').length,1);});
test('lost append ACK freezes external ahead and rolls back local, explicit reconstruction only',async t=>{const f=await fixture(t,'CORE_CLAIM',{lostAppend:true}),p=poolFor(f.record);await reject(f.run(p),/UNKNOWN/);assert.ok(f.appended());assert.equal(f.freeze(),true);assert.equal(p.commits(),0);assert.equal(p.record().state,'COMMITTED');const r=await f.reconstruct(p);assert.equal(r.reconstructed,true);assert.equal(p.record().state,'RELEASED');assert.equal(f.actions.filter(x=>x==='APPEND_FROZEN_TERMINAL').length,1);assert.equal(f.actions.filter(x=>x==='PREPARE_FROZEN_TERMINAL').length,1);});
test('witness-ahead historical terminal reconstruction after owner rotation is exact and stays frozen',async t=>{const f=await fixture(t,'TRANSFER_CLAIM'),p=poolFor(f.record),original=f.seedAhead();f.rotate();const r=await f.reconstruct(p);assert.equal(r.reconstructed,true);assert.deepEqual(p.record().terminal,original);assert.equal(p.record().originalJob,f.record.originalJob);assert.equal(p.stages(),1);assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL'));const again=await f.reconstruct(p);assert.equal(again.reconstructed,false);assert.equal(p.stages(),1);assert.equal(p.commits(),1);});
test('witness-ahead tampered signed history or historical original or job bytes denied',async t=>{for(const mode of ['badHistory','row','job']){const f=await fixture(t,'TRANSFER_CLAIM',mode==='badHistory'?{badHistory:true}:{});f.seedAhead();const r=clone(f.record);if(mode==='row')r.original=r.original.replace('9223372036854775806','9223372036854775805');if(mode==='job')r.originalJob+=' ';const p=poolFor(r);await reject(f.reconstruct(p),/TRANSITION_DENIED|ROW_DENIED/);assert.equal(p.stages(),0);}});
test('reconstruction lost COMMIT before persistence destroys session and never re-appends',async t=>{const f=await fixture(t),p=poolFor(f.record,{commit:'lost-before'});f.seedAhead();await reject(f.reconstruct(p),/COMMIT_UNKNOWN/);assert.ok(p.releases.includes(true));assert.equal(p.record().state,'COMMITTED');assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL'));});
test('reconstruction lost COMMIT after persistence only checks existing terminal on explicit followup',async t=>{const f=await fixture(t),p=poolFor(f.record,{commit:'lost-after'});f.seedAhead();await reject(f.reconstruct(p),/COMMIT_UNKNOWN/);assert.ok(p.releases.includes(true));assert.equal(p.record().state,'RELEASED');const r=await f.reconstruct(p);assert.equal(r.reconstructed,false);assert.equal(p.stages(),1);assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL'));});
test('initial orchestration lost COMMIT after persistence preserves freeze and exact tombstone',async t=>{const f=await fixture(t),p=poolFor(f.record,{commit:'lost-after'});await reject(f.run(p),/COMMIT_UNKNOWN/);assert.ok(p.releases.includes(true));assert.equal(f.freeze(),true);assert.equal(p.record().state,'RELEASED');assert.equal((await f.reconstruct(p)).reconstructed,false);assert.equal(p.stages(),1);});
test('already reconstructed row with altered immutable field is denied',async t=>{const f=await fixture(t),p=poolFor(f.record);f.seedAhead();await f.reconstruct(p);const altered=p.record();altered.original=altered.original.replace('9223372036854775806','9223372036854775805');const q=poolFor(altered);await reject(f.reconstruct(q),/ROW_DENIED/);assert.equal(q.stages(),0);});
test('lossless text recovery changes only top-level state/terminal; duplicate keys rejected',()=>{const raw='{"nested":{"state":"a\\\"b","legacy_terminal":{"x":3}},"big":9223372036854775806,"state":"RELEASED","legacy_terminal":{"a":["}",{"state":"NO_EFFECT"}]}}';assert.equal(originalText(raw,'ACTIVE'),'{"nested":{"state":"a\\\"b","legacy_terminal":{"x":3}},"big":9223372036854775806,"state":"ACTIVE","legacy_terminal":null}');assert.throws(()=>originalText('{"state":"A","state":"B","legacy_terminal":null}','ACTIVE'),/ROW_DENIED/);});
function v3Config(f){return {...f.config,restoreWitnessSpkiSha256:f.config.witness.signerSpkiSha256,participants:Object.fromEntries(names.map(n=>[n,f.endpoint(n,'/v1/lifecycle/writer-evidence')]))};}
function v3Scope(c){return {authorityId:c.authorityId,storeId:c.storeId,ownerAccountId:randomUUID(),ownerEpoch:'4',directoryHead:hex(2),deviceId:randomUUID(),installationLineageId:randomUUID(),resourceId:randomUUID(),bootId:randomUUID(),sessionEpoch:randomUUID(),generation:'1',purpose:'rollback',transactionSha256:hex(1),authorizationId:randomUUID(),attemptId:randomUUID(),requestId:randomUUID(),challenge:hex(3),requestSha256:hex(4),bindingSha256:hex(5),envelopeSha256:hex(6),signerSpkiSha256:c.originalSignerSpkiSha256,deadlineMs:Date.now()+30000};}
function v3Challenge(c,scope,head){return {domain:'nexowire.lifecycle.boundary-evidence.v1',authorityId:c.authorityId,storeId:c.storeId,scopeSha256:digest(scope),head,nonce:hex(9)};}
test('V3 proof callback performs all 13 mTLS requests plus directory; verifies signed inner proof binding',async t=>{const f=await fixture(t);const c=v3Config(f),scope=v3Scope(c),cb=createV3BoundaryProofReader(c,scope,consent),challenge=v3Challenge(c,scope,f.record.head);await reject(cb({...challenge,scopeSha256:hex(0)}),/SCOPE_DENIED/);assert.equal(f.actions.length,0);const r=await cb(challenge);assert.equal(r.participants.length,13);assert.equal(f.actions.length,14);assert.equal(JSON.parse(Buffer.from(r.directory.payload,'base64url')).directoryGeneration,'7');});
test('V3 directory generation drift and wrong inner writer signer rejected despite signed outer replies',async t=>{for(const mode of [{v3WrongGeneration:true},{v3WrongInnerSigner:true}]){const f=await fixture(t,'CORE_CLAIM',mode),c=v3Config(f),scope=v3Scope(c);await reject(createV3BoundaryProofReader(c,scope,consent)(v3Challenge(c,scope,f.record.head)),/DIRECTORY_REGISTRATION_DENIED|SIGNATURE_DENIED/);}});
test('pending-only lost prepare cannot reconstruct and never clears or appends',async t=>{const f=await fixture(t,'CORE_CLAIM',{lostPrepare:true}),p=poolFor(f.record);await reject(f.run(p),/UNKNOWN/);await reject(f.reconstruct(p),/UNKNOWN/);assert.equal(p.stages(),0);assert.ok(absent(f.actions,'APPEND_FROZEN_TERMINAL'));});
test('caller cancellation during remote append never licenses retry; freeze uses independent bounded scope',async t=>{const f=await fixture(t,'CORE_CLAIM',{delayAction:'APPEND_FROZEN_TERMINAL',delayMs:350}),p=poolFor(f.record),ac=new AbortController();const task=runTerminalCasWithProviders(p.pool,f.config,'CORE_CLAIM',f.record.rowId,consent,ac.signal);const rejected=assert.rejects(task,/CANCELLED/);for(let i=0;i<160&&!f.actions.includes('APPEND_FROZEN_TERMINAL');i++)await sleep(5);assert.ok(f.appended());ac.abort();await rejected;assert.equal(f.freeze(),true);assert.equal(p.commits(),0);await sleep(400);assert.ok(f.socketsClosed.includes('APPEND_FROZEN_TERMINAL'));assert.equal(f.actions.filter(x=>x==='APPEND_FROZEN_TERMINAL').length,1);assert.equal((await f.reconstruct(p)).reconstructed,true);});
test('ACTIVE transfer NO_EFFECT cannot bypass existing claim transition guard',async t=>{const f=await fixture(t,'TRANSFER_CLAIM'),record=clone(f.record);record.state='ACTIVE';record.original=record.original.replace('"state":"UNKNOWN"','"state":"ACTIVE"');const p=poolFor(record);await reject(f.run(p),/STATE_TRANSITION_DENIED/);assert.equal(p.stages(),0);assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL'));});

const isolated=process.env.NEXOWIRE_AI02_PROVIDER_PG==='1';
test('accepted V3 verifier consumes the authenticated transport proofs under the original locked contract',{skip:!isolated?'exact repository dependencies required':false},async t=>{
 const ts=require('typescript'),Module=require('node:module'),path=require('node:path');
 function compile(name,imports={}){const file=path.resolve(__dirname,'../../src/security/'+name),out=ts.transpileModule(readFileSync(file,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});assert.equal(out.diagnostics.length,0);const m=new Module(file,module);m.filename=file;const req=m.require.bind(m);m.require=id=>Object.hasOwn(imports,id)?imports[id]:req(id);m._compile(out.outputText,file);return m.exports;}
 const readback=compile('recovery-provider-readback.ts'),admission=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':readback});
 const {ProtectedRecoveryBoundaryEvidence}=compile('recovery-boundary-evidence.ts',{'./recovery-provider-readback.js':readback,'./recovery-legacy-admission.js':admission});
 const f=await fixture(t),c=v3Config(f),scope=v3Scope(c),head=f.record.head,pin=x=>({publicKeyPem:x.publicKeyPem,spkiSha256:x.signerSpkiSha256});
 const w=new readback.ProtectedRecoveryWitnessReadback({authorityId:c.authorityId,storeId:c.storeId,endpoint:c.witness.endpoint.replace('/transition','/readback'),caPem:c.witness.caPem,clientCertificatePem:c.witness.clientCertificatePem,clientKeyPem:c.witness.clientKeyPem,serverSpkiSha256:c.witness.serverSpkiSha256,witnessPublicKeyPem:c.witness.publicKeyPem,witnessSpkiSha256:c.witness.signerSpkiSha256,recoveryAckSpkiSha256:c.recoveryAckSpkiSha256});
 let reads=0;w.current=async()=>{reads++;return {authorityId:c.authorityId,storeId:c.storeId,head,state:'COMMITTED',ownerAccountId:scope.ownerAccountId,ownerEpoch:scope.ownerEpoch,directoryHead:scope.directoryHead,transitionSha256:hex(1),expiresMs:Date.now()+4500};};
 const verifier=new ProtectedRecoveryBoundaryEvidence({authorityId:c.authorityId,storeId:c.storeId,directory:pin(c.directory),directoryId:c.directoryId,installationId:c.installationId,enrollmentId:c.enrollmentId,witness:w,participants:Object.fromEntries(names.map(n=>[n,pin(c.participants[n])])),originalAuthorizationSignerSpkiSha256:c.originalSignerSpkiSha256,restoreWitnessSpkiSha256:c.restoreWitnessSpkiSha256,recoveryAckSpkiSha256:c.recoveryAckSpkiSha256});
 const db={async query(sql,args){assert.match(sql,/lock_recovery_anchor/);assert.deepEqual(args,[c.authorityId]);return {rows:[{lifecycle_store_id:c.storeId,lifecycle_sequence:head.sequence,lifecycle_head:head.hash}]};},release(){assert.fail('caller owns lock');}};
 const fence=await verifier.verifyLocked(db,scope,head,createV3BoundaryProofReader(c,scope,consent));assert.deepEqual(fence.participants.map(p=>p.writer),names);assert.equal(reads,2);assert.equal(fence.effect,undefined);assert.equal(f.actions.length,14);
});
test('real disposable PostgreSQL reconstruction for all three kinds + TLS, exact historical bytes and lost COMMIT ACK',{skip:!isolated?'private non-root PostgreSQL fixture not requested':false,timeout:120000},async t=>{
 assert.notEqual(process.getuid(),0,'disposable PG must run as non-root');const {Pool}=require('pg');
 const root=mkdtempSync(join(tmpdir(),'nx-ai02-provider-pg-')),sock=join(root,'sock'),data=join(root,'data'),port=55494;
 require('node:fs').mkdirSync(sock,{mode:0o700});const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';
 const pg=(cmd,...args)=>execFileSync(cmd,args,{env,stdio:'pipe',timeout:30000});
 let admin,recon,started=false;
 try{
  pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');pg('pg_ctl','-D',data,'-l',join(root,'postgres.log'),'-o',`-c listen_addresses='' -c unix_socket_directories='${sock}' -p ${port}`,'-w','start');started=true;
  const conn={host:sock,port,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:2};admin=new Pool({...conn,user:'nx_fixture_admin'});recon=new Pool({...conn,user:'nx_fixture_reconcile'});
  const repo=join(__dirname,'../..');
  const files={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','sql/helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866','sql/legacy-terminal-cas-review.sql':'fb6746cb1a81ff4894033df6bb8d36be36c1bf5d'};
  const apply=async name=>{const b=readFileSync(join(repo,name));assert.equal(createHash('sha1').update(`blob ${b.length}\0`).update(b).digest('hex'),files[name]);await admin.query(b.toString('utf8'));};
  for(const name of Object.keys(files).slice(0,5))await apply(name);
  await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_reconcile LOGIN; GRANT nx_lifecycle_reconcile TO nx_fixture_reconcile');
  const cases=[];
  for(const kind of ['HELPER_LEASE','CORE_CLAIM','TRANSFER_CLAIM']){
   const f=await fixture(t,kind),r=f.record,a=r.authorityId,dev=r.devices[0],owner=randomUUID(),epoch=randomUUID(),session=randomUUID(),broker=randomUUID(),revision=randomUUID();cases.push(f);
   await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,1)',[a]);
   for(const device of r.devices)await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,1,1,$6,'ACTIVE')",[a,device,owner,epoch,session,broker]);
   if(kind==='HELPER_LEASE'){
    await admin.query('INSERT INTO helper_selection.selections(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,revision) VALUES($1,$2,$3,$4,$5,1,1,$6,$7)',[a,dev,owner,epoch,session,broker,revision]);
    await admin.query("INSERT INTO helper_selection.leases(id,request_id,authority_id,device_id,kind,request_hash,expected_revision,state) VALUES($1,$2,$3,$4,'RUNTIME',$5,$6,'ACTIVE')",[r.rowId,randomUUID(),a,dev,hex(1),revision]);
   }else if(kind==='CORE_CLAIM'){
    await admin.query("INSERT INTO core_dispatch.claims(request_id,authority_id,device_id,dispatch_id,broker_id,request,sequence,reserved_at_ms,reserve_expires_ms,begin_nonce,commit_nonce,commit_expires_ms,state) VALUES($1,$2,$3,$4,$5,$6::jsonb,9223372036854775806,1,2,$7,$8,3,'COMMITTED')",[r.rowId,a,dev,randomUUID(),broker,'{"state":"nested","legacy_terminal":null,"big":9223372036854775806}',hex(1),hex(2)]);
   }else{
    const target=r.devices[1],job=randomUUID();
    await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,'fixture',$3,$4,$5,$6,1,1,$5,$6,1,1,'source','target','fixture-public-key','ACTIVE',1)",[a,owner,dev,target,epoch,session]);
    await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,pending_id,state) VALUES($1,$2,$3,'fixture',$4,$5,'target','{}'::jsonb,9223372036854775806,$6,9223372036854775805,$7,'CANCELLED')",[job,a,owner,dev,target,hex(1),r.rowId]);
    await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,9223372036854775806,$4,$5,'{}'::jsonb,'UNKNOWN')",[r.rowId,job,randomUUID(),hex(1),hex(2)]);
   }
  }
  await apply('sql/helper-selection-lifecycle-review.sql');await apply('sql/legacy-terminal-cas-review.sql');
  // Synthetic genesis only, inside this disposable private socket cluster.
  await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
  for(const f of cases)await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$1,lifecycle_sequence=$2,lifecycle_head=$3 WHERE authority_id=$4',[f.record.storeId,f.record.head.sequence,f.record.head.hash,f.record.authorityId]);
  await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');
  await admin.query('GRANT EXECUTE ON FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text),helper_selection.read_legacy_terminal_record(uuid,text,uuid) TO nx_lifecycle_reconcile');
  for(const f of cases){const r=f.record,args=[r.authorityId,r.kind,r.rowId],sql='SELECT helper_selection.read_legacy_terminal_record($1,$2,$3) AS record';Object.assign(r,(await recon.query(sql,args)).rows[0].record);const old=r.original,job=r.originalJob;
   if(r.kind==='HELPER_LEASE'){
    // Actual initial terminal SQL + signed network; then historical readback.
    assert.equal((await f.run({pool:recon})).status,'TERMINAL_RECORDED_FROZEN');assert.equal((await f.reconstruct({pool:recon})).reconstructed,false);
   }else if(r.kind==='CORE_CLAIM'){
    f.seedAhead();let destroyed=false;const wrapped={async connect(){const db=await recon.connect();return {async query(s,v){const result=await db.query(s,v);if(s==='COMMIT')throw Error('FIXTURE_REAL_PG_LOST_COMMIT');return result;},release(d){destroyed||=d;db.release(d);}};}};
    await assert.rejects(f.reconstruct({pool:wrapped}),/FIXTURE_REAL_PG_LOST_COMMIT/);assert.equal(destroyed,true);assert.equal((await f.reconstruct({pool:recon})).reconstructed,false);assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL'));
   }else{f.seedAhead();f.rotate();assert.equal((await f.reconstruct({pool:recon})).reconstructed,true);assert.equal((await f.reconstruct({pool:recon})).reconstructed,false);assert.ok(absent(f.actions,'PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL'));}
   const actual=(await recon.query(sql,args)).rows[0].record;assert.equal(originalText(actual.original,r.state),old);assert.equal(actual.originalJob,job);assert.equal(actual.head.hash,f.appended().nextHash);assert.deepEqual(actual.terminal,f.appended());t.diagnostic('REAL_PG_PROVIDER_REVIEW '+r.kind+' PASS; synthetic external witness; original bytes retained');
  }
 }finally{await recon?.end();await admin?.end();if(started)pg('pg_ctl','-D',data,'-m','immediate','-w','stop');rmSync(root,{recursive:true,force:true});}
});
