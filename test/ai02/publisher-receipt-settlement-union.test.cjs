'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),sync=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process'),{createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto'),{Pool}=require('pg'),{DatabaseSync}=require('node:sqlite');
const sha=x=>createHash('sha256').update(x).digest('hex');
let Worker,Publisher,Store,Backend,admission,guardRuntime,Drain,signingBytes,verifyReceipt,root,admin,pool,started=false;
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';
const pg=(cmd,...args)=>execFileSync(cmd,args,{env,timeout:30000,stdio:'pipe'});
test.before(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');assert.notEqual(process.getuid(),0);
 ({DurableLargeTransfer:Worker}=await import('../../src/mcp/durable-large-transfer.ts'));
 ({NativeTransferPublisher:Publisher,finalTransferSigningBytes:signingBytes,verifyNativeTransferReceipt:verifyReceipt}=await import('../../src/agent/native-transfer-publisher.ts'));
 ({ProtectedTransferReceiptStore:Store}=await import('../../src/agent/protected-transfer-receipt-store.ts'));
 ({guardProtectedTransferRuntime:guardRuntime}=await import('../../src/agent/protected-transfer-startup.ts'));
 ({ProtectedRuntimeDrain:Drain}=await import('../../src/agent/protected-runtime-drain.ts'));
 ({PostgresProtectedTransferAuthority:Backend}=await import('../../src/security/postgres-protected-transfer-authority.ts'));
 ({createProtectedNativeTransferAdmission:admission}=await import('../../src/security/protected-transfer-authority.ts'));
 root=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-ambiguous-'));const socket=path.join(root,'sock'),data=path.join(root,'data');await fs.mkdir(socket,{mode:0o700});
 pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');
 pg('pg_ctl','-D',data,'-l',path.join(root,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+socket+"' -p 55498",'-w','start');started=true;
 const cfg={host:socket,port:55498,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:4};
 admin=new Pool({...cfg,user:'nx_fixture_admin'});
 for(const [name,pin] of [['core-broker-dispatch-authority.sql','a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b'],['large-transfer-authority.sql','ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d']]){
  const b=sync.readFileSync(path.join(__dirname,'../../sql',name));assert.equal(createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex'),pin);await admin.query(b.toString('utf8'));
 }
 // Disposable pre-V3 compatibility lane only. No production role or grant.
 await admin.query('CREATE ROLE nx_fixture_transfer LOGIN; GRANT USAGE ON SCHEMA core_dispatch,transfer_authority TO nx_fixture_transfer; GRANT SELECT ON core_dispatch.authorities,core_dispatch.grants,transfer_authority.grants,transfer_authority.jobs,transfer_authority.claims TO nx_fixture_transfer; GRANT UPDATE(max_seen_ms) ON core_dispatch.authorities TO nx_fixture_transfer; GRANT INSERT ON transfer_authority.jobs,transfer_authority.claims TO nx_fixture_transfer; GRANT UPDATE(epoch,lease_hash,confirmed_offset,stage_created,pending_id,state,final_receipt,final_commit) ON transfer_authority.jobs TO nx_fixture_transfer; GRANT UPDATE(state) ON transfer_authority.claims TO nx_fixture_transfer');
 pool=new Pool({...cfg,user:'nx_fixture_transfer'});
});
test.after(async()=>{try{await pool?.end();await admin?.end();}finally{if(started)pg('pg_ctl','-D',path.join(root,'data'),'-m','immediate','-w','stop');if(root)await fs.rm(root,{recursive:true,force:true});}});
async function fixture(bytes,fn){
 const dir=await fs.mkdtemp(path.join(root,'case-')),journal=path.join(dir,'journal.sqlite'),source=path.join(dir,'source'),stage=path.join(dir,'stage'),target=path.join(dir,'target');await fs.writeFile(source,bytes);
 const authorityId=randomUUID(),s={ownerId:randomUUID(),projectId:'ambiguous-lab',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID()};
 const srcRoot='C:\\ProgramData\\Nexowire\\source',dstRoot='C:\\ProgramData\\Nexowire\\target',sourcePath=srcRoot+'\\file.bin',targetPath=dstRoot+'\\file.bin';
 const epochs=[randomUUID(),randomUUID(),randomUUID(),randomUUID()],signer=generateKeyPairSync('ed25519');
 await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,$2)',[authorityId,Date.now()-100]);
 for(const [device,idx] of [[s.sourceDeviceId,0],[s.targetDeviceId,2]])await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,1,1,$6,'ACTIVE')",[authorityId,device,s.ownerId,epochs[idx],epochs[idx+1],randomUUID()]);
 await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,$8,$9,1,1,$10,$11,$12,'ACTIVE',$13)",[authorityId,s.ownerId,s.projectId,s.sourceDeviceId,s.targetDeviceId,...epochs,srcRoot,dstRoot,signer.publicKey.export({type:'spki',format:'pem'}),Date.now()+120000]);
 const f={observation:'unknown',failure:'none',observed:0,dispatches:0,effects:0,receipts:0,claims:[],stage,source,drain:new Drain(),signer};
 const auth=new Backend({pool,authorityId,verifyProvenance:async()=>{f.onProvenance?.();return {verified:true,authorityId,validUntil:Date.now()+5000};},observeNativeIntent:async(b,p,c)=>{f.onObserve?.();f.observed++;return {jobId:b.id,requestId:p.requestId,epoch:p.epoch,intentSha256:c.intentSha256,sealed:true,state:f.observation,offset:p.offset,length:p.length,sha256:p.sha256};},readNativeReceipt:async()=>f.observerReceipt});
 f.auth=auth;
 let localStage;
 const resolve=(device,p)=>{if(device===s.sourceDeviceId&&p===sourcePath)return source;if(device===s.targetDeviceId&&localStage&&p===targetPath+'.nexowire-upload-'+f.id+'.part')return localStage;throw Error('fixture path denied');};
 const remote={limits:async()=>({maxHashBytes:1024*1024,maxOffsetBytes:1024*1024}),stat:async(device,p)=>{if(device===s.targetDeviceId&&!localStage)return undefined;try{return {type:'file',size:(await fs.stat(resolve(device,p))).size};}catch(e){if(e.code==='ENOENT')return undefined;throw e;}},
 hash:async(device,p)=>sha(await fs.readFile(resolve(device,p))),read:async(device,p,offset,length)=>{const b=await fs.readFile(resolve(device,p));return {sourceBytes:b.length,offsetBytes:offset,bytesRead:length,contentBase64:b.subarray(offset,offset+length).toString('base64')};},
 writeFenced:async(b,l,p,payload,first)=>{
  f.dispatches++;f.claims.push(p.requestId);
  // LAB mapping only: Windows logical PG binding maps to a private Linux
  // file for publisher effects. No signed native peer or actual HANDLE.
  const local={...b,sourcePath:source,targetPath:target,stagePath:target+'.nexowire-upload-'+b.id+'.part'};localStage=local.stagePath;f.stage=localStage;
  let held=false;
  const transport={claimNativeEffect:(...args)=>auth.claimNativeEffect(...args),settleNativeEffect:async(...args)=>{
   const outcome=args[4];if(outcome==='completed'){assert.equal(held,true);f.completed=(f.completed??0)+1;if(f.failure==='rpc-before')throw Error('settlement refused');if(f.failure==='detached'){f.rpcEntered();await f.rpcRelease;}}
   await auth.settleNativeEffect(...args);
   if(outcome==='completed'&&f.failure==='rpc-after')throw Error('settlement response lost');
  }};
  const gate=admission(transport,guardRuntime(f.drain,async(_b,_l,_p,_c,effect,actual,settle)=>{
   assert.equal(actual,payload);held=true;
   try{
    if(f.failure==='before')throw Error('before effect');
    if(f.failure==='early'){await assert.rejects(settle(),/PROTECTED_RUNTIME_CALLBACK_INVALID/);return;}
    await effect();f.effects++;
    if(f.failure==='loss'){held=false;throw Error('custody lost after effect');}
    if(f.failure==='missing')return;
    if(f.failure==='late'){f.late=settle;return;}
    if(f.failure==='detached'){f.detached=settle().catch(e=>e);await f.rpcStarted;return;}
    await settle();
    if(f.failure==='duplicate'){await assert.rejects(settle(),/PROTECTED_RUNTIME_CALLBACK_INVALID/);return;}
    if(f.failure==='finish')throw Error('native finish failed after settlement');
   }finally{held=false;}
  }));
  const publisher=new Publisher(b.targetDeviceId,{admit:(_b,_l,_p,effect,actual)=>f.drain.run(()=>gate.admit(b,l,p,effect,actual)),resolveProtectedPaths:async()=>({stage:local.stagePath,target}),flushDirectory:async d=>{const fd=await fs.open(d,'r');try{await fd.sync();}finally{await fd.close();}},signFinal:async()=>{throw Error('unexpected sign');},persistFinalReceipt:async()=>{throw Error('unexpected receipt');}});
  const receipt=await publisher.writeFenced(local,l,p,payload,first);f.receipts++;return receipt;
 },publishFenced:async(b,l,p)=>{
  f.dispatches++;f.claims.push(p.requestId);
  // Deliberately distinct local publisher binding and logical PG binding.
  // Local signatures are never returned to PG as proof of Windows identity.
  const local=Object.freeze({...b,sourcePath:source,targetPath:target,stagePath:localStage});
  const receiptRoot=path.join(dir,'receipts');await fs.mkdir(receiptRoot,{recursive:true});
  const receiptFile=path.join(receiptRoot,p.requestId+'.json');
  const flush=async d=>{const fd=await fs.open(d,'r');try{await fd.sync();}finally{await fd.close();}};
  const store=new Store(receiptRoot,signer.publicKey,async d=>{
    if(f.failure==='receipt-flush')throw Error('LAB receipt flush lost');
    if(f.failure==='receipt-drift'){
      const bytes=await fs.readFile(receiptFile);await fs.rename(receiptFile,receiptFile+'.original');await fs.writeFile(receiptFile,bytes);
    }
    await flush(d);
  });
  f.localPublication={binding:local,intent:Object.freeze({...p}),file:receiptFile,target,store:new Store(receiptRoot,signer.publicKey,flush)};
  let held=false;
  const transport={claimNativeEffect:(...args)=>auth.claimNativeEffect(...args),settleNativeEffect:async(...args)=>{
    if(args[4]==='completed'){assert.equal(held,true);f.publishCompleted=(f.publishCompleted??0)+1;
      const receipt=await f.localPublication.store.lookup(local,p);assert.ok(verifyReceipt(local,receipt,signer.publicKey));assert.ok(Object.isFrozen(receipt));}
    await auth.settleNativeEffect(...args);
  }};
  const gate=admission(transport,guardRuntime(f.drain,async(_b,_l,_p,_c,effect,payload,settle)=>{
    assert.equal(payload,undefined);held=true;try{await effect();await settle();
      // Never let the LAB local receipt be represented as a Windows/PG
      // publication proof. Deliberately fail before returning it.
      throw Error('LAB original native finish unavailable');
    }finally{held=false;}
  },async()=>{f.scopeChecks=(f.scopeChecks??0)+1;}));
  const publisher=new Publisher(b.targetDeviceId,{admit:(_b,_l,_p,effect,actual)=>f.drain.run(()=>gate.admit(b,l,p,effect,actual)),
    resolveProtectedPaths:async()=>({stage:local.stagePath,target}),flushDirectory:flush,
    signFinal:async d=>sign(null,d,signer.privateKey).toString('base64url'),
    persistFinalReceipt:(b,p,r)=>store.persist(b,p,r)});
  const receipt=await publisher.publishFenced(local,l,p);f.receipts++;return receipt;
 }};
 let w=new Worker(journal,remote,auth);
 try{
  const j=await w.create(s,sourcePath,targetPath);f.id=j.id;
  f.step=()=>w.step(j.id,s);f.recover=()=>w.recover(j.id,s);f.reopen=()=>{w.close();w=new Worker(journal,remote,auth);};
  f.local=()=>{const db=new DatabaseSync(journal,{readOnly:true});try{return JSON.parse(db.prepare('SELECT body FROM durable_large_transfer WHERE id=?').get(j.id).body);}finally{db.close();}};
  f.pg=async()=>({job:(await admin.query('SELECT confirmed_offset,stage_created,pending_id,epoch FROM transfer_authority.jobs WHERE id=$1',[j.id])).rows[0],claims:(await admin.query('SELECT request_id,state,epoch,intent,claim_id,intent_hash FROM transfer_authority.claims WHERE job_id=$1 ORDER BY epoch,request_id',[j.id])).rows});
  await fn(f);
 }finally{w.close();}
}
function pending(f,p,state){assert.equal(f.local().state,'UNKNOWN');assert.equal(f.local().intent.requestId,p.job.pending_id);assert.equal(p.claims.length,1);assert.equal(p.claims[0].state,state);assert.equal(p.job.confirmed_offset,'0');}


test('new receipt barrier failure or same-byte replacement never reaches guarded completed settlement',async()=>{
 for(const failure of ['receipt-flush','receipt-drift'])await fixture(Buffer.from('publication custody delta'),async f=>{
  f.observation='applied';assert.equal((await f.step()).state,'VERIFIED');
  f.failure=failure;await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);
  const row=await f.pg(),p=f.local().intent,local=f.localPublication;
  assert.equal(f.local().state,'UNKNOWN');assert.equal(p.kind,'publish');assert.equal(row.job.pending_id,p.requestId);
  assert.equal(row.claims.find(c=>c.request_id===p.requestId).state,'UNKNOWN');
  assert.equal(f.publishCompleted??0,0);assert.equal(f.dispatches,2);assert.equal(f.receipts,1);
  const r=await local.store.lookup(local.binding,local.intent);
  assert.ok(verifyReceipt(local.binding,r,f.signer.publicKey));assert.ok(Object.isFrozen(r));
  // Recovery of signed local bytes is not a PG settlement or a pending clear.
  await assert.rejects(f.step(),/TRANSFER_RECONCILIATION_REQUIRED/);assert.deepEqual(await f.pg(),row);
  await assert.rejects(f.drain.wait(1000),/PROTECTED_RUNTIME_DRAIN_UNKNOWN/);
 });
 console.log('NX02_RECEIPT_BARRIER_OR_REPLACEMENT_SETTLEMENT_HOLD PASS');
});
test('verified receipt barrier before guarded settlement still requires original authenticated finish',()=>fixture(Buffer.from('publication custody delta'),async f=>{
 f.observation='applied';assert.equal((await f.step()).state,'VERIFIED');
 await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);
 const row=await f.pg(),p=f.local().intent,local=f.localPublication;
 assert.equal(f.local().state,'UNKNOWN');assert.equal(p.kind,'publish');assert.equal(row.job.pending_id,p.requestId);
 assert.equal(row.claims.find(c=>c.request_id===p.requestId).state,'SETTLED');
 assert.equal(f.publishCompleted,1);assert.equal(f.receipts,1);assert.equal(f.dispatches,2);
 assert.equal(f.scopeChecks,3); // before guard, pre-settlement, post-settlement; no successful finish
 const r=await local.store.lookup(local.binding,local.intent);
 assert.ok(verifyReceipt(local.binding,r,f.signer.publicKey));assert.ok(Object.isFrozen(r));
 await assert.rejects(f.step(),/TRANSFER_RECONCILIATION_REQUIRED/);assert.deepEqual(await f.pg(),row);
 await assert.rejects(f.drain.wait(1000),/PROTECTED_RUNTIME_DRAIN_UNKNOWN/);
 console.log('NX02_RECEIPT_BARRIER_SETTLED_FINISH_UNKNOWN PASS');
}));
