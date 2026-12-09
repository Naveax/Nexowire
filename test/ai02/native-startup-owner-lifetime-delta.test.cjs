'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),sync=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process'),{createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto'),{Pool}=require('pg'),{DatabaseSync}=require('node:sqlite');
const sha=x=>createHash('sha256').update(x).digest('hex');
let Worker,Publisher,Backend,admission,guardRuntime,Drain,signingBytes,composeDrain,assertStartup,root,admin,pool,started=false;
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';
const pg=(cmd,...args)=>execFileSync(cmd,args,{env,timeout:30000,stdio:'pipe'});
test.before(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');assert.notEqual(process.getuid(),0);
 ({DurableLargeTransfer:Worker}=await import('../../src/mcp/durable-large-transfer.ts'));
 ({NativeTransferPublisher:Publisher,finalTransferSigningBytes:signingBytes}=await import('../../src/agent/native-transfer-publisher.ts'));
 ({guardProtectedTransferRuntime:guardRuntime}=await import('../../src/agent/protected-transfer-startup.ts'));
 ({ProtectedRuntimeDrain:Drain}=await import('../../src/agent/protected-runtime-drain.ts'));
 ({PostgresProtectedTransferAuthority:Backend,composeTransferDrainObserver:composeDrain}=await import('../../src/security/postgres-protected-transfer-authority.ts'));
 ({assertHelperSelectionStartup:assertStartup}=await import('../../src/security/protected-helper-services-startup.ts'));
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
 await admin.query(sync.readFileSync(path.join(__dirname,'../../sql/helper-selection-authority.sql'),'utf8'));
 await admin.query('GRANT USAGE ON SCHEMA helper_selection TO nx_fixture_transfer; GRANT SELECT ON helper_selection.selections,helper_selection.leases TO nx_fixture_transfer');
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
 f.auth=auth;f.authorityId=authorityId;f.scope=s;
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
  },async()=>{f.leaseChecks=(f.leaseChecks??0)+1;if(f.leaseFailureAt===f.leaseChecks)throw Error('LAB helper lease lost');}));
  const publisher=new Publisher(b.targetDeviceId,{admit:(_b,_l,_p,effect,actual)=>f.drain.run(()=>gate.admit(b,l,p,effect,actual)),resolveProtectedPaths:async()=>({stage:local.stagePath,target}),flushDirectory:async d=>{const fd=await fs.open(d,'r');try{await fd.sync();}finally{await fd.close();}},signFinal:async()=>{throw Error('unexpected sign');},persistFinalReceipt:async()=>{throw Error('unexpected receipt');}});
  const receipt=await publisher.writeFenced(local,l,p,payload,first);f.receipts++;return receipt;
 },publishFenced:async()=>{throw Error('unexpected publish');}};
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


test('actual startup guard keeps current Helper scope through guarded settlement and finish',async()=>{
 for(const failAt of [2,3,4])await fixture(Buffer.from('abc'),async f=>{
  f.leaseFailureAt=failAt;await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);
  const p=await f.pg();pending(f,p,failAt===2?'UNKNOWN':'SETTLED');assert.equal(f.completed??0,failAt===2?0:1);
  assert.equal(f.receipts,0);assert.equal(f.dispatches,1);assert.equal(f.leaseChecks,failAt);
  await assert.rejects(f.drain.wait(1000),/PROTECTED_RUNTIME_DRAIN_UNKNOWN/);
  await assert.rejects(f.step(),/TRANSFER_RECONCILIATION_REQUIRED/);assert.deepEqual(await f.pg(),p);
 });
 console.log('NX02_STARTUP_HELPER_SCOPE_SETTLEMENT_FINISH_HOLD PASS');
});
function faultPool(fault,ctrl,events){
 return {async connect(){
  const db=await pool.connect();
  return {async query(q,v){
   if(q==='ROLLBACK'){
    events.rollbacks++;
    if(fault==='rollback-failure')throw Error('LAB rollback failure');
    const result=await db.query(q,v);if(fault==='rollback-abort')ctrl.abort();return result;
   }
   const result=await db.query(q,v);
   if(q.includes('SELECT COUNT(*)::bigint AS n')){
    events.reads++;if(fault==='readback-drift'&&events.reads===2)return {...result,rows:[{n:'1'}]};
   }
   return result;
  },release(destroy){
   events.released.push(destroy);db.release(destroy);
   if(fault==='release-failure')throw Error('LAB release failure');
   if(fault==='release-abort')ctrl.abort();
  }};
 }};
}
test('actual Helper startup preflight refuses ambiguous cleanup and late cancellation',()=>fixture(Buffer.from('abc'),async f=>{
 const g=(await admin.query('SELECT * FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2',[f.authorityId,f.scope.targetDeviceId])).rows[0];
 const s={authorityId:f.authorityId,deviceId:g.device_id,ownerId:g.owner_id,deviceEpoch:g.device_epoch,sessionEpoch:g.session_epoch,ownerEpoch:Number(g.owner_epoch),generation:Number(g.generation),brokerId:g.broker_id};
 await admin.query('INSERT INTO helper_selection.selections(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[s.authorityId,s.deviceId,s.ownerId,s.deviceEpoch,s.sessionEpoch,s.ownerEpoch,s.generation,s.brokerId,randomUUID()]);
 for(const mode of ['none','rollback-failure','rollback-abort','release-failure','release-abort']){
  const ctrl=new AbortController(),events={rollbacks:0,released:[],reads:0};const work=assertStartup(faultPool(mode,ctrl,events),s,ctrl.signal);
  if(mode==='none')await work;else await assert.rejects(work);
  assert.equal(events.rollbacks,1);assert.deepEqual(events.released,[mode==='rollback-failure']);assert.equal(ctrl.signal.aborted,mode.endsWith('-abort'));
 }
 console.log('NX02_ACTUAL_HELPER_STARTUP_CLEANUP_GATE PASS');
}));
test('existing Transfer revoke drain rechecks original pending count and denies cleanup faults',()=>fixture(Buffer.from('abc'),async f=>{
 const req={ownerId:f.scope.ownerId,deviceId:f.scope.targetDeviceId};
 for(const mode of ['none','rollback-failure','rollback-abort','release-failure','release-abort','readback-drift']){
  const ctrl=new AbortController(),events={rollbacks:0,released:[],reads:0};let calls=0;
  const drain=composeDrain({pool:faultPool(mode,ctrl,events),authorityId:f.authorityId,verifyNativeDrain:async(r,signal)=>{calls++;assert.deepEqual(r,req);assert.equal(Object.isFrozen(r),true);assert.equal(signal,ctrl.signal);return true;}});
  // Actual external CORE transaction holds the original authority lock.
  const lock=await admin.connect();
  try{
   await lock.query('BEGIN');await lock.query('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[f.authorityId]);
   assert.equal(await drain(req,ctrl.signal),mode==='none',mode);assert.equal(calls,1);assert.equal(events.reads,2);assert.equal(events.rollbacks,1);assert.deepEqual(events.released,[mode==='rollback-failure']);
  }finally{await lock.query('ROLLBACK');lock.release();}
 }
 const {binding:b,lease:l}=f.local(),p={kind:'write',requestId:randomUUID(),epoch:l.epoch,offset:0,length:b.size,sha256:b.sha256,dispatched:true};
 const c=await f.auth.claimNativeEffect(b,l,p),before=await f.pg();let calls=0;
 const drain=composeDrain({pool,authorityId:f.authorityId,verifyNativeDrain:async()=>{calls++;return true;}});
 assert.equal(await drain(req),false);assert.equal(calls,0);assert.deepEqual(await f.pg(),before);assert.equal(before.job.pending_id,c.requestId);
 console.log('NX02_ACTUAL_TRANSFER_REVOKE_DRAIN_CLEANUP_GATE PASS');
}));
