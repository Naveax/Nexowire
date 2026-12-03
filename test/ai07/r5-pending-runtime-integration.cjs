'use strict';
// Disposable integration only. Exact R5 currently omits mandatory provider
// live_guard. Positive wire/SQL cases below demonstrate compatibility in
// LAB custody, NOT mutation security acceptance or native effect.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawn,execFileSync}=require('node:child_process'),readline=require('node:readline');
const {randomUUID,randomBytes,createHash}=require('node:crypto'),{Pool}=require('pg');
const {reconcilePendingJob,reconstructPendingJob}=require('./transfer-pending-job-provider-review.cjs');
const {makeClient}=require('../ai02/legacy-terminal-provider-review.cjs');
const {bindPendingPool,committed,markerPairs,observe}=require('./pending-job-live-custody-review.cjs');
const sha=x=>createHash('sha256').update(x).digest('hex');
const repo=path.resolve(__dirname,'../..'),domain='nexowire.lifecycle.transfer-pending.provider.v1';
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';env.PYTHONDONTWRITEBYTECODE='1';
function transport(c){return {...c,caPem:fs.readFileSync(c.caFile,'utf8'),clientCertificatePem:fs.readFileSync(c.certificateFile,'utf8'),clientKeyPem:fs.readFileSync(c.keyFile,'utf8')};}
function config(c){return {...c,witness:transport(c.witness),directory:transport(c.directory),participants:Object.fromEntries(Object.entries(c.participants).map(([k,v])=>[k,transport(v)]))};}
async function launch(){
 const p=spawn('python3',[path.join(__dirname,'r5-multi-pending-fixture.py')],{env,stdio:['pipe','pipe','inherit']});
 const exit=new Promise((resolve,reject)=>{p.once('error',reject);p.once('exit',(code,signal)=>code===0?resolve():reject(Error('R5 fixture exit '+code+' '+signal)));});exit.catch(()=>{});
 const it=readline.createInterface({input:p.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 return {p,exit,async read(){const n=await it.next();if(n.done){await exit;throw Error('R5 fixture output closed');}return JSON.parse(n.value);},send:v=>p.stdin.write(JSON.stringify(v)+'\n'),async close(){p.stdin.end();await exit;}};
}
async function main(){
 assert.notEqual(process.getuid(),0);assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
 const {transferNativeClaimDigest}=await import('../../src/security/protected-transfer-authority.ts');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'nx07-r5-real-pg-')),sock=path.join(root,'sock'),data=path.join(root,'data'),port=55499;
 fs.mkdirSync(sock,{mode:0o700});const pg=(cmd,...args)=>execFileSync(cmd,args,{env,stdio:'pipe',timeout:30000});
 let admin,recon,reader,started=false;
 try{
  pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');
  pg('pg_ctl','-D',data,'-l',path.join(root,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+sock+"' -p "+port,'-w','start');started=true;
  const c={host:sock,port,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:3};
  admin=new Pool({...c,user:'nx_fixture_admin'});recon=new Pool({...c,user:'nx_fixture_reconcile'});reader=new Pool({...c,user:'nx_fixture_pending_reader'});
  const sources={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','sql/helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866','sql/legacy-terminal-cas-review.sql':'fb6746cb1a81ff4894033df6bb8d36be36c1bf5d','sql/transfer-pending-job-reconciliation-review.sql':'1918c2d98f5b55d00140451fd946ae281580ed42'};
  const apply=async f=>{const b=fs.readFileSync(path.join(repo,f));assert.equal(createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex'),sources[f]);await admin.query(b.toString('utf8'));};
  for(const f of Object.keys(sources).slice(0,5))await apply(f);
  await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_reconcile LOGIN; GRANT nx_lifecycle_reconcile TO nx_fixture_reconcile');
  for(const f of Object.keys(sources).slice(5))await apply(f);
  await admin.query('CREATE ROLE nx_lifecycle_pending_live_reader NOLOGIN; CREATE ROLE nx_fixture_pending_reader LOGIN; GRANT nx_lifecycle_pending_live_reader TO nx_fixture_pending_reader; CREATE SCHEMA nx_pending_review; CREATE EXTENSION pgrowlocks WITH SCHEMA nx_pending_review; REVOKE ALL ON SCHEMA nx_pending_review FROM PUBLIC; REVOKE ALL ON FUNCTION nx_pending_review.pgrowlocks(text) FROM PUBLIC; GRANT USAGE ON SCHEMA nx_pending_review TO nx_lifecycle_sql_owner; GRANT EXECUTE ON FUNCTION nx_pending_review.pgrowlocks(text) TO nx_lifecycle_sql_owner');
  await admin.query(fs.readFileSync(path.join(repo,'sql/transfer-pending-live-observation-review.sql'),'utf8'));
  await admin.query('GRANT EXECUTE ON FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text),helper_selection.read_pending_transfer_job(uuid,uuid,uuid),helper_selection.stage_pending_transfer_job(jsonb,text,text,text) TO nx_lifecycle_reconcile; GRANT USAGE ON SCHEMA helper_selection TO nx_lifecycle_pending_live_reader; GRANT EXECUTE ON FUNCTION helper_selection.observe_pending_transfer_lock_review(uuid,uuid,uuid,uuid,bigint,text,text,text) TO nx_lifecycle_pending_live_reader');
  const acl=(await admin.query("SELECT has_table_privilege('nx_fixture_pending_reader','core_dispatch.authorities','SELECT') AS anchor,has_table_privilege('nx_fixture_pending_reader','transfer_authority.jobs','SELECT') AS job,has_table_privilege('nx_fixture_pending_reader','transfer_authority.claims','SELECT') AS claim,has_function_privilege('nx_fixture_pending_reader','helper_selection.stage_pending_transfer_job(jsonb,text,text,text)','EXECUTE') AS stage,has_function_privilege('nx_fixture_reconcile','helper_selection.observe_pending_transfer_lock_review(uuid,uuid,uuid,uuid,bigint,text,text,text)','EXECUTE') AS observe,has_function_privilege('nx_fixture_pending_reader','nx_pending_review.pgrowlocks(text)','EXECUTE') AS locks")).rows[0];assert.ok(Object.values(acl).every(x=>x===false));console.log('R5_PENDING_OBSERVER_ACL PASS');
  async function run(outcome,mode='normal',kind='write'){
   const lab=await launch();let finished=false;
   try{
    const r=await lab.read(),aid=r.authorityId,[dev,target]=r.devices,[sourceReg,targetReg]=r.registrations,owner=sourceReg.grantOwnerId,job=randomUUID(),rid=randomUUID(),cid=randomUUID();
    assert.equal(sourceReg.deviceId,dev);assert.equal(targetReg.deviceId,target);assert.equal(targetReg.grantOwnerId,owner);assert.notEqual(sourceReg.deviceEpoch,targetReg.deviceEpoch);assert.notEqual(sourceReg.sessionEpoch,targetReg.sessionEpoch);
    const b={id:job,ownerId:owner,projectId:'fixture',sourceDeviceId:dev,targetDeviceId:target,sourcePath:'C:\\ProgramData\\Nexowire\\source\\file.bin',targetPath:'C:\\ProgramData\\Nexowire\\target\\file.bin',stagePath:'C:\\ProgramData\\Nexowire\\target\\file.bin.nexowire-upload-'+job+'.part',size:3,sha256:sha('abc')};
    const p={kind,requestId:rid,epoch:1,offset:kind==='publish'?3:0,length:kind==='publish'?0:3,sha256:b.sha256,dispatched:true};
    const lease={epoch:1,token:randomBytes(32).toString('hex')},lh=sha(lease.token),ih=transferNativeClaimDigest(b,lease,p);
    await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,1)',[aid]);
    for(const x of r.registrations)await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'ACTIVE')",[aid,x.deviceId,owner,x.deviceEpoch,x.sessionEpoch,x.ownerEpoch,x.generation,x.resourceId]);
    await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,'fixture',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'fixture-native-key','ACTIVE',1)",[aid,owner,dev,target,sourceReg.deviceEpoch,sourceReg.sessionEpoch,sourceReg.ownerEpoch,sourceReg.generation,targetReg.deviceEpoch,targetReg.sessionEpoch,targetReg.ownerEpoch,targetReg.generation,'C:\\ProgramData\\Nexowire\\source','C:\\ProgramData\\Nexowire\\target']);
    await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,'fixture',$4,$5,$6,$7::jsonb,1,$8,$9,$10,$11,'ACTIVE')",[job,aid,owner,dev,target,b.targetPath.toLowerCase(),JSON.stringify(b),mode==='stale'?sha('wrong lease'):lh,p.offset,kind==='publish',rid]);
    await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,1,$4,$5,$6::jsonb,'UNKNOWN')",[rid,job,cid,lh,ih,JSON.stringify(p)]);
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
    const before=await get(),scope={authorityId:aid,storeId:r.storeId,jobId:job,requestId:rid},facts=committed(before,scope);
    assert.equal(JSON.parse(before.claim).state,outcome);assert.equal(JSON.parse(before.job).pending_id,rid);
    async function blocked(){
     assert.deepEqual(await get(),before);
     for(const device of r.devices){const db=await admin.connect();try{await db.query('BEGIN');await db.query('SET LOCAL ROLE nx_lifecycle_sql_owner');await assert.rejects(db.query('SELECT helper_selection.assert_recovery_writer_drained($1,$2)',[aid,device]),/LIFECYCLE_WRITER_DRAIN_REQUIRED/);await db.query('ROLLBACK');}finally{db.release();}}
    }
    const seen=[];let staged=false,stageOwner,kill=false;
    const hooks={observed(stage,o){seen.push({stage,o});if(stage==='AFTER_UNCOMMITTED_STAGE'){assert.deepEqual(o.committed,facts);staged=true;stageOwner=o;}},
     async afterStage(identity){if(mode==='loss-stage'){assert.equal((await admin.query('SELECT pg_terminate_backend($1,1000) AS killed',[Number(identity.pid)])).rows[0].killed,true);kill=true;}},
     beforeCommit(){if(mode==='lost-before')throw Error('FIXTURE_LOST_BEFORE_COMMIT');},
     afterCommit(){if(mode==='lost-after')throw Error('FIXTURE_LOST_AFTER_COMMIT');}};
    const pool=bindPendingPool(recon,reader,scope,hooks);
    if(mode==='normal'){
     const result=await reconcilePendingJob(pool,cfg,job,rid,consent);assert.equal(result.status,'PENDING_JOB_RECORDED_FROZEN');assert.ok(staged);
     const after=await get();assert.equal(after.claim,before.claim);assert.equal(after.head.hash,result.head.hash);const j=JSON.parse(after.job);assert.equal(j.pending_id,null);assert.equal(j.confirmed_offset,outcome==='APPLIED'?p.offset+p.length:p.offset);
     await assert.rejects(observe(reader,stageOwner.committed)); // no retained row-lock after COMMIT
    }else if(mode==='lost-before'||mode==='lost-after'){
     await assert.rejects(reconcilePendingJob(pool,cfg,job,rid,consent),/FIXTURE_LOST_/);assert.ok(staged);
     if(mode==='lost-before')await blocked();else assert.equal(JSON.parse((await get()).job).pending_id,null);
     const witness=makeClient(cfg.witness,'/v1/lifecycle/transition',aid,r.storeId,domain);await assert.rejects(witness('READ_FROZEN_PENDING_JOB_STATE',{}),/TERMINAL_PROVIDER_HTTP_DENIED/);
     const fresh=bindPendingPool(recon,reader,scope),result=await reconstructPendingJob(fresh,cfg,job,rid,consent);
     assert.equal(result.reconstructed,mode==='lost-before');const after=await get();assert.equal(after.claim,before.claim);assert.equal(JSON.parse(after.job).pending_id,null);
     await assert.rejects(witness('READ_FROZEN_PENDING_JOB_STATE',{}),/TERMINAL_PROVIDER_HTTP_DENIED/);
    }else if(mode==='loss-stage'){
     await assert.rejects(reconcilePendingJob(pool,cfg,job,rid,consent));assert.ok(kill);await blocked();
     await assert.rejects(reconstructPendingJob(bindPendingPool(recon,reader,scope),cfg,job,rid,consent),/TERMINAL_PROVIDER_HTTP_DENIED/);
    }else if(mode==='foreign'){
     const target=cfg.participants.TRANSFER_TARGET,source=cfg.participants.TRANSFER_SOURCE;
     const bad={...cfg,participants:{...cfg.participants,TRANSFER_TARGET:{...target,clientCertificatePem:source.clientCertificatePem,clientKeyPem:source.clientKeyPem}}};
     await assert.rejects(reconcilePendingJob(pool,bad,job,rid,consent),/TERMINAL_PROVIDER_HTTP_DENIED/);await blocked();
    }else if(mode==='stale'){
     await assert.rejects(reconcilePendingJob(recon,cfg,job,rid,consent),/PENDING_JOB_ORIGINAL_DENIED/);
     await assert.rejects(reconcilePendingJob(pool,cfg,job,rid,consent),/PENDING_LIVE_COMMITTED_ROW_DENIED/);await blocked();
    }else throw Error('unknown mode');
    lab.send({finish:true});const end=await lab.read();finished=true;
    assert.equal(end.deviceSetCount,2);assert.equal(end.checkpointExact,true);assert.equal(end.holdRetained,false);
    assert.deepEqual(end.boundaryCalls,[]); // Exact supplied R5 gap: no guard called.
    const actions=end.traces.filter(x=>x.action!=='REGISTER_DEVICE_SET');
    const appends=actions.filter(x=>x.action==='APPEND_FROZEN_PENDING_JOB'&&x.ok);
    if(['normal','lost-before','lost-after'].includes(mode)){
     assert.equal(appends.length,1);assert.equal(actions.filter(x=>x.action==='PREPARE_FROZEN_PENDING_JOB'&&x.ok).length,1);
     const fences=actions.filter(x=>x.action==='READ_PENDING_JOB_FENCE'&&x.ok);assert.equal(fences.length,2);assert.notEqual(fences[0].principal,fences[1].principal);
     if(mode==='normal')assert.equal(end.pendingJob.status,'APPENDED');else assert.equal(end.pendingJob.status,'UNKNOWN_APPENDED');
    }else if(mode==='loss-stage'){assert.equal(appends.length,0);assert.equal(end.pendingJob.status,'UNKNOWN_PENDING');}
    else{assert.equal(appends.length,0);assert.equal(end.pendingJob,null);if(mode==='stale')assert.equal(actions.length,0);}
    await lab.close();
    console.log('R5_PENDING_LAB_'+outcome+'_'+mode.toUpperCase().replaceAll('-','_')+' PASS');
   }finally{if(!finished){lab.p.kill('SIGTERM');await lab.exit.catch(()=>{});}}
  }
  await run('APPLIED');await run('NO_EFFECT','normal','publish');
  await run('APPLIED','lost-before','publish');await run('APPLIED','lost-after');
  await run('NO_EFFECT','loss-stage');await run('NO_EFFECT','foreign');await run('NO_EFFECT','stale');
  console.log('R5_PENDING_LAB 7/7 PASS; provider live_guard absent; mutation security acceptance HOLD');
 }finally{await reader?.end();await recon?.end();await admin?.end();if(started)pg('pg_ctl','-D',data,'-m','immediate','-w','stop');fs.rmSync(root,{recursive:true,force:true});}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
