'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),sync=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process'),{createHash,randomUUID,generateKeyPairSync}=require('node:crypto'),{Pool}=require('pg'),{DatabaseSync}=require('node:sqlite');
const sha=x=>createHash('sha256').update(x).digest('hex');
let Worker,Publisher,Backend,admission,root,admin,pool,started=false;
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';
const pg=(cmd,...args)=>execFileSync(cmd,args,{env,timeout:30000,stdio:'pipe'});
test.before(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');assert.notEqual(process.getuid(),0);
 ({DurableLargeTransfer:Worker}=await import('../../src/mcp/durable-large-transfer.ts'));
 ({NativeTransferPublisher:Publisher}=await import('../../src/agent/native-transfer-publisher.ts'));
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
 const epochs=[randomUUID(),randomUUID(),randomUUID(),randomUUID()];
 await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,$2)',[authorityId,Date.now()-100]);
 for(const [device,idx] of [[s.sourceDeviceId,0],[s.targetDeviceId,2]])await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,1,1,$6,'ACTIVE')",[authorityId,device,s.ownerId,epochs[idx],epochs[idx+1],randomUUID()]);
 await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,$8,$9,1,1,$10,$11,$12,'ACTIVE',$13)",[authorityId,s.ownerId,s.projectId,s.sourceDeviceId,s.targetDeviceId,...epochs,srcRoot,dstRoot,generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'}),Date.now()+120000]);
 const f={observation:'unknown',failure:'none',observed:0,dispatches:0,effects:0,receipts:0,claims:[],stage,source};
 const auth=new Backend({pool,authorityId,verifyProvenance:async()=>({verified:true,authorityId,validUntil:Date.now()+5000}),observeNativeIntent:async(b,p,c)=>{f.observed++;return {jobId:b.id,requestId:p.requestId,epoch:p.epoch,intentSha256:c.intentSha256,sealed:true,state:f.observation,offset:p.offset,length:p.length,sha256:p.sha256};},readNativeReceipt:async()=>undefined});
 let localStage;
 const resolve=(device,p)=>{if(device===s.sourceDeviceId&&p===sourcePath)return source;if(device===s.targetDeviceId&&localStage&&p===targetPath+'.nexowire-upload-'+f.id+'.part')return localStage;throw Error('fixture path denied');};
 const remote={limits:async()=>({maxHashBytes:1024*1024,maxOffsetBytes:1024*1024}),stat:async(device,p)=>{if(device===s.targetDeviceId&&!localStage)return undefined;try{return {type:'file',size:(await fs.stat(resolve(device,p))).size};}catch(e){if(e.code==='ENOENT')return undefined;throw e;}},
 hash:async(device,p)=>sha(await fs.readFile(resolve(device,p))),read:async(device,p,offset,length)=>{const b=await fs.readFile(resolve(device,p));return {sourceBytes:b.length,offsetBytes:offset,bytesRead:length,contentBase64:b.subarray(offset,offset+length).toString('base64')};},
 writeFenced:async(b,l,p,payload,first)=>{
  f.dispatches++;f.claims.push(p.requestId);
  // LAB mapping only: Windows logical PG binding maps to a private Linux
  // file for publisher effects. No signed native peer or actual HANDLE.
  const local={...b,sourcePath:source,targetPath:target,stagePath:target+'.nexowire-upload-'+b.id+'.part'};localStage=local.stagePath;f.stage=localStage;
  const gate=admission(auth,async(_b,_l,_p,_c,effect)=>{if(f.failure==='before')throw Error('before effect');await effect();f.effects++;if(f.failure==='after')throw Error('lost receipt after readback');});
  const publisher=new Publisher(b.targetDeviceId,{admit:(_b,_l,_p,effect)=>gate.admit(b,l,p,effect),resolveProtectedPaths:async()=>({stage:local.stagePath,target}),flushDirectory:async d=>{const fd=await fs.open(d,'r');try{await fd.sync();}finally{await fd.close();}},signFinal:async()=>{throw Error('unexpected sign');},persistFinalReceipt:async()=>{throw Error('unexpected receipt');}});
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
test('lost receipt after actual same-descriptor readback: no retry or pending clear until explicit APPLIED',()=>fixture(Buffer.from('abc'),async f=>{
 f.failure='after';await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);let p=await f.pg();pending(f,p,'UNKNOWN');const original=f.local().intent;assert.equal(original.dispatched,true);assert.deepEqual(await fs.readFile(f.stage),Buffer.from('abc'));assert.equal(f.effects,1);assert.equal(f.receipts,0);
 f.reopen();const calls=f.observed;await assert.rejects(f.step(),/TRANSFER_RECONCILIATION_REQUIRED/);assert.equal(f.observed,calls);assert.deepEqual(await f.pg(),p);assert.deepEqual(f.local().intent,original);
 await assert.rejects(f.recover(),/TRANSFER_PG_NATIVE_WRITE_UNVERIFIED/);p=await f.pg();pending(f,p,'SEALED');assert.deepEqual(f.local().intent,original);assert.equal(p.claims[0].request_id,original.requestId);assert.equal(f.dispatches,1);
 f.observation='applied';const v=await f.recover();assert.equal(v.state,'VERIFIED');assert.equal(v.bytesConfirmed,3);p=await f.pg();assert.equal(p.job.pending_id,null);assert.equal(p.claims[0].state,'APPLIED');assert.equal(p.job.confirmed_offset,'3');assert.equal(p.claims[0].request_id,original.requestId);assert.equal(f.local().intent,undefined);assert.equal(f.dispatches,1);
 console.log('NX07_REAL_PG_LOST_RECEIPT PASS');
}));
test('empty UNKNOWN step must not settle equal-offset pending even with observer APPLIED',()=>fixture(Buffer.alloc(0),async f=>{
 f.failure='after';await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);const p=await f.pg();pending(f,p,'UNKNOWN');assert.equal((await fs.stat(f.stage)).size,0);
 f.observation='applied';const count=f.observed;await assert.rejects(f.step(),/TRANSFER_RECONCILIATION_REQUIRED/);assert.equal(f.observed,count);assert.deepEqual(await f.pg(),p);
 const v=await f.recover();assert.equal(v.state,'VERIFIED');assert.equal(v.bytesConfirmed,0);const end=await f.pg();assert.equal(end.job.pending_id,null);assert.equal(end.job.stage_created,true);assert.equal(end.claims[0].state,'APPLIED');assert.equal(f.dispatches,1);assert.equal(f.receipts,0);
 console.log('NX07_REAL_PG_EMPTY_UNKNOWN PASS');
}));
test('successful receipt alone cannot advance; new offset requires original independent APPLIED',()=>fixture(Buffer.from('abc'),async f=>{
 await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);let p=await f.pg();pending(f,p,'SETTLED');assert.equal(f.receipts,1);assert.equal(f.effects,1);assert.equal(f.dispatches,1);
 f.observation='applied';assert.equal((await f.recover()).state,'VERIFIED');p=await f.pg();assert.equal(p.claims[0].state,'APPLIED');assert.equal(p.job.pending_id,null);assert.equal(f.dispatches,1);
 console.log('NX07_REAL_PG_RECEIPT_NOT_APPLIED PASS');
}));
test('normal two chunks synchronize actual PG offset before clearing local pending',()=>fixture(Buffer.alloc(65539,7),async f=>{
 f.observation='applied';let v=await f.step();assert.equal(v.state,'READY');assert.equal(v.bytesConfirmed,65536);let p=await f.pg();assert.equal(p.job.confirmed_offset,'65536');assert.equal(p.job.pending_id,null);assert.equal(p.claims[0].state,'APPLIED');assert.equal(f.local().intent,undefined);
 v=await f.step();assert.equal(v.state,'VERIFIED');assert.equal(v.bytesConfirmed,65539);p=await f.pg();assert.equal(p.job.confirmed_offset,'65539');assert.equal(p.job.pending_id,null);assert.equal(p.claims.length,2);assert.ok(p.claims.every(c=>c.state==='APPLIED'));assert.equal(new Set(f.claims).size,2);assert.equal(f.dispatches,2);assert.deepEqual(await fs.readFile(f.stage),Buffer.alloc(65539,7));
 console.log('NX07_REAL_PG_TWO_CHUNKS PASS');
}));
test('no-effect recovery only after original independently sealed denial, never implicit retry',()=>fixture(Buffer.from('abc'),async f=>{
 f.failure='before';await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);let p=await f.pg();pending(f,p,'UNKNOWN');const original=p.job.pending_id;await assert.rejects(fs.stat(f.stage),{code:'ENOENT'});
 await assert.rejects(f.recover(),/TRANSFER_STAGE_UNRESOLVED/);p=await f.pg();pending(f,p,'SEALED');assert.equal(p.job.pending_id,original);assert.equal(f.dispatches,1);
 f.observation='no-effect';const v=await f.recover();assert.equal(v.state,'READY');assert.equal(v.bytesConfirmed,0);p=await f.pg();assert.equal(p.job.pending_id,null);assert.equal(p.claims[0].state,'NO_EFFECT');assert.equal(f.dispatches,1);
 f.failure='none';f.observation='applied';assert.equal((await f.step()).state,'VERIFIED');p=await f.pg();assert.equal(p.claims.length,2);assert.equal(p.claims.find(c=>c.request_id===original).state,'NO_EFFECT');assert.equal(f.dispatches,2);assert.equal(f.effects,1);assert.notEqual(f.claims[0],f.claims[1]);
 console.log('NX07_REAL_PG_EXPLICIT_NO_EFFECT PASS');
}));
