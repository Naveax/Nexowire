'use strict';
// Acceptance only. Real PostgreSQL and exact R4 service. R4 has no mutation
// endpoints; the existing authenticated client's full operation MUST deny.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawn,execFileSync}=require('node:child_process'),readline=require('node:readline');
const {randomUUID,randomBytes,createHash}=require('node:crypto');
const {Pool}=require('pg');
const {reconcilePendingJob,reconstructPendingJob}=require('./transfer-pending-job-provider-review.cjs');
const {makeClient}=require('../ai02/legacy-terminal-provider-review.cjs');
const sha=x=>createHash('sha256').update(x).digest('hex');
const repo=path.resolve(__dirname,'../..'),domain='nexowire.lifecycle.transfer-pending.provider.v1';
const cleanEnv=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));
cleanEnv.LC_ALL='C';cleanEnv.PYTHONDONTWRITEBYTECODE='1';
function transport(c){return {...c,caPem:fs.readFileSync(c.caFile,'utf8'),clientCertificatePem:fs.readFileSync(c.certificateFile,'utf8'),clientKeyPem:fs.readFileSync(c.keyFile,'utf8')};}
function config(c){return {...c,witness:transport(c.witness),directory:transport(c.directory),participants:Object.fromEntries(Object.entries(c.participants).map(([k,v])=>[k,transport(v)]))};}
async function launch(){
 const p=spawn('python3',[path.join(__dirname,'r4-pending-runtime-fixture.py')],{env:cleanEnv,stdio:['pipe','pipe','inherit']});
 const exit=new Promise((resolve,reject)=>{p.once('error',reject);p.once('exit',(code,signal)=>code===0?resolve():reject(Error('R4 fixture exit '+code+' '+signal)));});
 // Attach a handler immediately so a failed subprocess is not unhandled.
 exit.catch(()=>{});
 const it=readline.createInterface({input:p.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const read=async()=>{const n=await it.next();if(n.done){await exit;throw Error('R4 fixture output closed');}return JSON.parse(n.value);};
 return {p,exit,read,send:v=>p.stdin.write(JSON.stringify(v)+'\n'),async close(){p.stdin.end();await exit;}};
}
async function main(){
 assert.notEqual(process.getuid(),0);assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
 const {transferNativeClaimDigest}=await import('../../src/security/protected-transfer-authority.ts');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'nx07-r4-real-pg-')),sock=path.join(root,'sock'),data=path.join(root,'data'),port=55499;
 fs.mkdirSync(sock,{mode:0o700});const pg=(cmd,...args)=>execFileSync(cmd,args,{env:cleanEnv,stdio:'pipe',timeout:30000});
 let admin,recon,started=false;
 try{
  pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');
  pg('pg_ctl','-D',data,'-l',path.join(root,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+sock+"' -p "+port,'-w','start');started=true;
  const c={host:sock,port,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:3};
  admin=new Pool({...c,user:'nx_fixture_admin'});recon=new Pool({...c,user:'nx_fixture_reconcile'});
  const sources={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','sql/helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866','sql/legacy-terminal-cas-review.sql':'fb6746cb1a81ff4894033df6bb8d36be36c1bf5d','sql/transfer-pending-job-reconciliation-review.sql':'1918c2d98f5b55d00140451fd946ae281580ed42'};
  const apply=async file=>{const b=fs.readFileSync(path.join(repo,file));assert.equal(createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex'),sources[file]);await admin.query(b.toString('utf8'));};
  for(const f of Object.keys(sources).slice(0,5))await apply(f);
  await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_reconcile LOGIN; GRANT nx_lifecycle_reconcile TO nx_fixture_reconcile');
  for(const f of Object.keys(sources).slice(5))await apply(f);
  await admin.query('GRANT EXECUTE ON FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text),helper_selection.read_pending_transfer_job(uuid,uuid,uuid),helper_selection.stage_pending_transfer_job(jsonb,text,text,text) TO nx_lifecycle_reconcile');
  async function run(outcome,badLease=false){
   const lab=await launch();let finished=false;
   try{
    const r=await lab.read(),aid=r.authorityId,owner=r.owner.ownerAccountId,dev=r.devices[0],target=r.devices[1],epoch=randomUUID(),session=randomUUID(),broker=randomUUID(),job=randomUUID(),rid=randomUUID(),cid=randomUUID();
    const b={id:job,ownerId:owner,projectId:'fixture',sourceDeviceId:dev,targetDeviceId:target,sourcePath:'C:\\ProgramData\\Nexowire\\source\\file.bin',targetPath:'C:\\ProgramData\\Nexowire\\target\\file.bin',stagePath:'C:\\ProgramData\\Nexowire\\target\\file.bin.nexowire-upload-'+job+'.part',size:3,sha256:sha('abc')};
    const p={kind:'write',requestId:rid,epoch:1,offset:0,length:3,sha256:b.sha256,dispatched:true};
    const lease={epoch:1,token:randomBytes(32).toString('hex')},lh=sha(lease.token),ih=transferNativeClaimDigest(b,lease,p);
    await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,1)',[aid]);
    for(const id of r.devices)await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,1,1,$6,'ACTIVE')",[aid,id,owner,epoch,session,broker]);
    await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,'fixture',$3,$4,$5,$6,1,1,$5,$6,1,1,$7,$8,'fixture-native-key','ACTIVE',1)",[aid,owner,dev,target,epoch,session,'C:\\ProgramData\\Nexowire\\source','C:\\ProgramData\\Nexowire\\target']);
    await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,pending_id,state) VALUES($1,$2,$3,'fixture',$4,$5,$6,$7::jsonb,1,$8,$9,'ACTIVE')",[job,aid,owner,dev,target,b.targetPath.toLowerCase(),JSON.stringify(b),badLease?sha('wrong lease'):lh,rid]);
    await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,1,$4,$5,$6::jsonb,'UNKNOWN')",[rid,job,cid,lh,ih,JSON.stringify(p)]);
    // Disposable fixture anchor only, matching real R4 frozen predecessor.
    await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
    await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$1,lifecycle_sequence=$2,lifecycle_head=$3 WHERE authority_id=$4',[r.storeId,r.head.sequence,r.head.hash,aid]);
    await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');
    const jobRaw=(await admin.query('SELECT row_to_json(j)::text AS raw FROM transfer_authority.jobs j WHERE id=$1',[job])).rows[0].raw;
    const claimRaw=(await admin.query('SELECT row_to_json(c)::text AS raw FROM transfer_authority.claims c WHERE request_id=$1',[rid])).rows[0].raw;
    lab.send({job:jobRaw,claim:claimRaw,outcome});
    const seed=await lab.read(),t=seed.transition,cfg=config(seed.config),consent=Buffer.alloc(64,7);
    assert.equal(t.jobSha256,sha(jobRaw));assert.equal(t.originalSha256,sha(claimRaw));
    const stage=await recon.query('SELECT helper_selection.stage_legacy_terminal($1::jsonb,$2,$3) AS head',[JSON.stringify(t),claimRaw,jobRaw]);assert.equal(stage.rows[0].head,t.nextHash);
    const get=async()=> (await recon.query('SELECT helper_selection.read_pending_transfer_job($1,$2,$3) AS record',[aid,job,rid])).rows[0].record;
    const before=await get();assert.equal(JSON.parse(before.claim).state,outcome);assert.equal(JSON.parse(before.job).pending_id,rid);
    let stages=0,commits=0,locks=0;
    const pool={async connect(){const db=await recon.connect();return {async query(s,v){if(s.includes('stage_pending_transfer_job'))stages++;if(s==='COMMIT')commits++;const result=await db.query(s,v);if(s.includes('read_pending_transfer_job')){
     // Actual independent PG connection verifies anchor lock custody.
     const other=await admin.connect();try{await other.query('BEGIN');await other.query("SET LOCAL lock_timeout='100ms'");await assert.rejects(other.query('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[aid]),/lock timeout/);await other.query('ROLLBACK');locks++;}finally{other.release();}
    }return result;},release(d){db.release(d);}};}};
    await assert.rejects(reconcilePendingJob(pool,cfg,job,rid,consent),badLease?/PENDING_JOB_ORIGINAL_DENIED/:/TERMINAL_PROVIDER_HTTP_DENIED/);
    assert.equal(stages,0);assert.equal(commits,0);assert.ok(locks>=1);assert.deepEqual(await get(),before);
    if(!badLease){
     await assert.rejects(reconstructPendingJob(pool,cfg,job,rid,consent),/TERMINAL_PROVIDER_HTTP_DENIED/);
     assert.equal(stages,0);assert.equal(commits,0);assert.deepEqual(await get(),before);
    }
    for(const device of r.devices){const db=await admin.connect();try{await db.query('BEGIN');await db.query('SET LOCAL ROLE nx_lifecycle_sql_owner');await assert.rejects(db.query('SELECT helper_selection.assert_recovery_writer_drained($1,$2)',[aid,device]),/LIFECYCLE_WRITER_DRAIN_REQUIRED/);await db.query('ROLLBACK');}finally{db.release();}}
    lab.send({finish:true});const end=await lab.read();finished=true;assert.equal(end.checkpointUnchanged,true);
    if(badLease){assert.deepEqual(end.traces,[]);console.log('PASS real PG stale same-epoch lease denied before any R4 network call');}
    else{
     assert.ok(end.traces.some(x=>x.action==='READ_FROZEN_PENDING_JOB_STATE'&&x.ok));
     assert.ok(end.traces.some(x=>x.action==='READ_PENDING_TERMINAL_CLAIM'&&x.ok));
     assert.ok(end.traces.some(x=>x.action==='VERIFY_PENDING_JOB_MUTATION'&&!x.ok));
     assert.ok(end.traces.some(x=>x.action==='READ_FROZEN_PENDING_JOB_HISTORY'&&!x.ok));
     assert.ok(!end.traces.some(x=>x.action==='PREPARE_FROZEN_PENDING_JOB'||x.action==='APPEND_FROZEN_PENDING_JOB'));
     console.log('PASS real PG '+outcome+' R4 readbacks + missing mutation/history denied; exact pointer/anchor and external checkpoint retained');
    }
    await lab.close();
   }finally{if(!finished){lab.p.kill('SIGTERM');await lab.exit.catch(()=>{});}}
  }
  await run('APPLIED');await run('NO_EFFECT');await run('NO_EFFECT',true);
  console.log('R4_REAL_PG_CLIENT_NEGATIVE 3 PASS; actual R4 readback only; R5 mutation/lost-COMMIT/witness-ahead NOT_RUN');
 }finally{await recon?.end();await admin?.end();if(started)pg('pg_ctl','-D',data,'-m','immediate','-w','stop');fs.rmSync(root,{recursive:true,force:true});}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
