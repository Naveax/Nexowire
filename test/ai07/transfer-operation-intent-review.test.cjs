'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomUUID,randomBytes,createHash,generateKeyPairSync}=require('node:crypto');
const sha=x=>createHash('sha256').update(x).digest('hex'),uid=()=>randomUUID(),h=x=>sha(x);
let codec,authority;
test.before(async()=>{codec=await import('../../src/security/transfer-operation-intent.ts');authority=await import('../../src/security/protected-transfer-authority.ts');});
function fixture(kind='TARGET_WRITE'){
 const authorityId=uid(),storeId=uid(),tenantId=uid(),ownerId=uid(),ownerAccountId=uid(),sourceDeviceId=uid(),targetDeviceId=uid(),id=uid(),directoryId=uid(),restoreEpoch=uid();
 const head={sequence:'12',hash:h('head')},checkedAtMs=Date.now(),directoryHead=h('directory');
 const binding={ownerId,projectId:'transfer-review',sourceDeviceId,targetDeviceId,id,sourcePath:'C:\\ProgramData\\Nexowire\\source\\file.bin',targetPath:'C:\\ProgramData\\Nexowire\\target\\file.bin',stagePath:'C:\\ProgramData\\Nexowire\\target\\file.bin.nexowire-upload-'+id+'.part',size:3,sha256:h('abc')};
 const lease={epoch:2,token:randomBytes(32).toString('hex')};
 function endpoint(deviceId,side){
  const registration={authorityId,storeId,ownerAccountId,ownerEpoch:'4',directoryHead,deviceId,installationLineageId:uid(),resourceId:uid(),bootId:uid(),sessionEpoch:uid(),generation:'7',directoryId,directoryGeneration:'3',restoreEpoch,registrationSha256:h(side+' registration'),installationId:uid(),enrollmentId:uid(),grantOwnerId:ownerId,deviceEpoch:uid()};
  return {registration,brokerId:uid(),tenantId,principalSha256:h(side+' certificate'),participantSignerSpkiSha256:h(side+' participant'),nativeIdentitySha256:h(side+' actual enrolled identity')};
 }
 const source=endpoint(sourceDeviceId,'source'),target=endpoint(targetDeviceId,'target');
 const grant=e=>({authority_id:authorityId,device_id:e.registration.deviceId,owner_id:ownerId,device_epoch:e.registration.deviceEpoch,session_epoch:e.registration.sessionEpoch,owner_epoch:4,generation:7,broker_id:e.brokerId,state:'ACTIVE'});
 const transferGrant={authority_id:authorityId,owner_id:ownerId,project_id:binding.projectId,source_device_id:sourceDeviceId,target_device_id:targetDeviceId,source_root:'C:\\ProgramData\\Nexowire\\source',target_root:'C:\\ProgramData\\Nexowire\\target',state:'ACTIVE',expires_ms:checkedAtMs+120000,target_public_key_pem:generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'})};
 for(const [side,e] of [['source',source],['target',target]])Object.assign(transferGrant,{[side+'_device_epoch']:e.registration.deviceEpoch,[side+'_session_epoch']:e.registration.sessionEpoch,[side+'_owner_epoch']:4,[side+'_generation']:7});
 const publishing=kind==='TARGET_PUBLISH'||kind==='SOURCE_VERIFY',sourceOnly=kind.startsWith('SOURCE_'),offset=publishing?binding.size:0,requestId=uid(),operationNonce=h(uid());
 const intent={kind:publishing?'publish':'write',requestId,epoch:lease.epoch,offset,length:publishing?0:binding.size,sha256:binding.sha256,dispatched:true};
 const claim={claimId:uid(),jobId:id,requestId,epoch:lease.epoch,intentSha256:authority.transferNativeClaimDigest(binding,lease,intent)};
 const originalClaim=JSON.stringify({request_id:requestId,job_id:id,claim_id:claim.claimId,epoch:lease.epoch,lease_hash:sha(lease.token),intent_hash:claim.intentSha256,intent,state:'ACTIVE'});
 const originalJob=JSON.stringify({id,authority_id:authorityId,owner_id:ownerId,project_id:binding.projectId,source_device_id:sourceDeviceId,target_device_id:targetDeviceId,target_path_key:binding.targetPath.toLowerCase(),binding,epoch:lease.epoch,lease_hash:sha(lease.token),confirmed_offset:offset,stage_created:publishing,pending_id:sourceOnly?null:requestId,state:'ACTIVE',final_receipt:null,final_commit:null});
 const operation=sourceOnly?{kind,operationId:uid(),operationNonce,...(kind==='SOURCE_RANGE'?{offset:0,length:3}:{})}:{kind,operationId:requestId,operationNonce,intent,claim,originalClaim,sourceEvidenceSha256:h('source evidence'),targetReadbackSha256:publishing?h('stage evidence'):null};
 const actor=sourceOnly?source:target;
 return {authorityId,storeId,tenantId,head,checkedAtMs,targetReceiptSignerSpkiSha256:sha(require('node:crypto').createPublicKey(transferGrant.target_public_key_pem).export({type:'spki',format:'der'})),authority:{authority_id:authorityId,lifecycle_store_id:storeId,lifecycle_sequence:head.sequence,lifecycle_head:head.hash,max_seen_ms:checkedAtMs-100},transferGrant,sourceGrant:grant(source),targetGrant:grant(target),originalJob,binding,lease,source,target,actorDeviceId:actor.registration.deviceId,actorPrincipalSha256:actor.principalSha256,actorNativeIdentitySha256:actor.nativeIdentitySha256,operation};
}
function row(x,key,patch){x[key]=JSON.stringify({...JSON.parse(x[key]),...patch});}
function claimRow(x,patch){row(x.operation,'originalClaim',patch);}
const review=x=>codec.reviewTransferOperation(x);
function denied(x,mutate){const z=structuredClone(x);mutate(z);assert.throws(()=>review(z));}
test('source range and final source verify have separate read-only correspondence',()=>{
 for(const kind of ['SOURCE_RANGE','SOURCE_VERIFY']){
  const x=fixture(kind),v=review(x);
  assert.equal(v.operationCandidate.writer,'TRANSFER_SOURCE');assert.equal(v.operationCandidate.operationId,x.operation.operationId);
  assert.equal(v.effectAuthorized,false);assert.equal(v.runtimeAuthorized,false);assert.equal(v.settlementAuthorized,false);
  assert.equal(v.operationCandidate.intentSha256.length,64);assert.deepEqual(review(x),v);
  assert.equal(JSON.stringify(v).includes(x.lease.token),false);
 }
});
test('target write and publication bind exact ACTIVE original claim and cannot produce effect authority',()=>{
 for(const kind of ['TARGET_WRITE','TARGET_PUBLISH']){
  const x=fixture(kind),v=review(x);assert.equal(v.operationCandidate.writer,'TRANSFER_TARGET');assert.equal(v.operationCandidate.operationId,x.operation.claim.requestId);
  assert.equal(v.effectAuthorized,false);assert.equal(v.runtimeAuthorized,false);assert.equal(v.settlementAuthorized,false);assert.equal(JSON.stringify(v).includes(x.lease.token),false);
  const y=structuredClone(x);y.operation.sourceEvidenceSha256=h('different source proof');assert.notEqual(review(y).operationCandidate.intentSha256,v.operationCandidate.intentSha256);
  y.operation.operationNonce=h('different nonce');assert.notEqual(review(y).operationCandidate.intentSha256,v.operationCandidate.intentSha256);
 }
});
test('role, actor, registration, tenant, broker and native identity substitution deny',()=>{
 const x=fixture();
 for(const m of [
  z=>{z.actorDeviceId=z.source.registration.deviceId;},z=>{z.actorPrincipalSha256=z.source.principalSha256;},z=>{z.actorNativeIdentitySha256=z.source.nativeIdentitySha256;},
  z=>{z.source.registration.deviceId=z.target.registration.deviceId;},z=>{z.source.registration.registrationSha256=z.target.registration.registrationSha256;},
  z=>{z.source.principalSha256=z.target.principalSha256;},z=>{z.source.participantSignerSpkiSha256=z.target.participantSignerSpkiSha256;},z=>{z.targetReceiptSignerSpkiSha256=h('wrong signer');},z=>{z.transferGrant.target_public_key_pem=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});},z=>{z.source.tenantId=uid();},z=>{z.target.brokerId=z.target.registration.resourceId;},
  z=>{z.target.registration.ownerAccountId=uid();},z=>{z.source.registration.directoryHead=h('wrong');},
  z=>{z.target.registration.deviceEpoch=uid();},z=>{z.source.registration.sessionEpoch=uid();},
  z=>{z.sourceGrant.generation=8;},z=>{z.targetGrant.state='REVOKED';},z=>{z.transferGrant.target_owner_epoch=5;}
 ])denied(x,m);
 const y=fixture('SOURCE_RANGE');denied(y,z=>{z.actorDeviceId=z.target.registration.deviceId;});denied(y,z=>{z.actorPrincipalSha256=z.target.principalSha256;});
});
test('no anchored head, stale grant, rewind and missing original job deny',()=>{
 const x=fixture();
 for(const m of [z=>{z.authority.lifecycle_store_id=null;},z=>{z.authority.lifecycle_sequence=null;},z=>{z.head.hash=h('old head');},z=>{z.authority.max_seen_ms=z.checkedAtMs+1;},z=>{z.transferGrant.expires_ms=z.checkedAtMs;},z=>{z.originalJob='null';},z=>{z.authority.authority_id=uid();},z=>{z.storeId=uid();},z=>{z.lease.token='z'.repeat(64);},z=>{z.lease.epoch++;}])denied(x,m);
});
test('pending pointer, immutable original claim and all non-ACTIVE claim states deny',()=>{
 const x=fixture();
 for(const state of ['UNKNOWN','SETTLED','SEALED','APPLIED','NO_EFFECT'])denied(x,z=>claimRow(z,{state}));
 for(const state of ['CANCELLED','COMPLETE'])denied(x,z=>row(z,'originalJob',{state}));
 for(const m of [z=>row(z,'originalJob',{pending_id:null}),z=>row(z,'originalJob',{pending_id:uid()}),z=>claimRow(z,{job_id:uid()}),z=>claimRow(z,{claim_id:uid()}),z=>claimRow(z,{lease_hash:h('stale')}),z=>claimRow(z,{intent_hash:h('forged')}),z=>{z.operation.claim.intentSha256=h('forged');},z=>{z.operation.intent.sha256=h('forged');},z=>{z.operation.operationId=uid();}])denied(x,m);
});
test('source cannot proceed across pending work or outside original range and target cannot use status-only evidence',()=>{
 const x=fixture('SOURCE_RANGE');
 for(const m of [z=>row(z,'originalJob',{pending_id:uid()}),z=>{z.operation.offset=1;},z=>{z.operation.length=2;},z=>{z.operation.length=0;},z=>{z.operation.kind='MANUAL';},z=>{z.operation.effectAuthorized=true;}])denied(x,m);
 const y=fixture('TARGET_PUBLISH');for(const m of [z=>{z.operation.sourceEvidenceSha256=null;},z=>{z.operation.targetReadbackSha256=null;},z=>{z.operation.permit={effectAuthorized:true};},z=>row(z,'originalJob',{stage_created:false}),z=>{z.operation.intent.kind='write';}])denied(y,m);
});
test('no wrong binding, canonical path, offset or publication digest accepted',()=>{
 const x=fixture();
 for(const m of [z=>{z.binding.sourcePath='C:\\ProgramData\\Nexowire\\elsewhere\\x';},z=>{z.binding.stagePath=z.binding.targetPath;},z=>row(z,'originalJob',{target_path_key:'wrong'}),z=>row(z,'originalJob',{binding:{...z.binding,sourcePath:'C:\\wrong'}}),z=>row(z,'originalJob',{confirmed_offset:1}),z=>{z.operation.intent.length=2;},z=>{z.operation.targetReadbackSha256=h('irrelevant');}])denied(x,m);
});
test('locked-reader adapter cannot substitute connection or claim current autocommit identity',async()=>{
 const x=fixture(),j=JSON.parse(x.originalJob);
 const {authority:_,transferGrant:__,sourceGrant:___,targetGrant:____,originalJob:_____,checkedAtMs:______,...input}=x;
 delete input.operation.originalClaim;
 let queries=[],seen=0;
 const make=mode=>({async query(q,p){queries.push(q);if(q.includes('pg_backend_pid'))return {rows:[{pid:'7',xid:mode==='auto'?null:mode==='changed'&&++seen>1?'9':'8'}]};
  if(q.includes('core_dispatch.authorities'))return {rows:[{row:x.authority,now:String(x.checkedAtMs)}]};
  if(q.includes('transfer_authority.grants'))return {rows:[{row:x.transferGrant}]};
  if(q.includes('core_dispatch.grants'))return {rows:[{row:p[1]===x.source.registration.deviceId?x.sourceGrant:x.targetGrant}]};
  if(q.includes('transfer_authority.jobs'))return {rows:[{raw:JSON.stringify(j)}]};
  if(q.includes('transfer_authority.claims'))return {rows:[{raw:fixtureClaim}]};throw Error('unexpected query');},release(){throw Error('unexpected release');}});
 const fixtureClaim=JSON.stringify({request_id:x.operation.claim.requestId,job_id:x.binding.id,claim_id:x.operation.claim.claimId,epoch:x.lease.epoch,lease_hash:sha(x.lease.token),intent_hash:x.operation.claim.intentSha256,intent:x.operation.intent,state:'ACTIVE'});
 assert.equal((await codec.reviewTransferOperationLocked(make('normal'),input)).effectAuthorized,false);
 assert.ok(queries.every(q=>q.startsWith('SELECT ')));assert.ok(queries.every(q=>!q.includes('FOR UPDATE')));
 await assert.rejects(codec.reviewTransferOperationLocked(make('auto'),input));await assert.rejects(codec.reviewTransferOperationLocked(make('changed'),input));
});
module.exports={fixture};

test('real PG existing anchor/job/claim transaction, both device mappings and anchored mutation denial',async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
 assert.notEqual(process.getuid(),0);
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{execFileSync}=require('node:child_process'),{Pool}=require('pg');
 const {PostgresProtectedTransferAuthority}=await import('../../src/security/postgres-protected-transfer-authority.ts');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'nx07-operation-intent-')),socket=path.join(dir,'sock'),data=path.join(dir,'data');
 fs.mkdirSync(socket,{mode:0o700});const port=55499;
 const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';
 const pg=(cmd,...args)=>execFileSync(cmd,args,{env,timeout:30000,stdio:'pipe'});
 const root=path.resolve(__dirname,'../..');let started=false,admin,service;
 const pins={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','sql/helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866'};
 const blob=b=>createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex');
 async function seed(x){
  const j=JSON.parse(x.originalJob),t=x.transferGrant;
  await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,$2)',[x.authorityId,x.authority.max_seen_ms]);
  for(const g of [x.sourceGrant,x.targetGrant])await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'ACTIVE')",[g.authority_id,g.device_id,g.owner_id,g.device_epoch,g.session_epoch,g.owner_epoch,g.generation,g.broker_id]);
  await admin.query("INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'ACTIVE',$17)",[t.authority_id,t.owner_id,t.project_id,t.source_device_id,t.target_device_id,t.source_device_epoch,t.source_session_epoch,t.source_owner_epoch,t.source_generation,t.target_device_epoch,t.target_session_epoch,t.target_owner_epoch,t.target_generation,t.source_root,t.target_root,t.target_public_key_pem,t.expires_ms]);
  await admin.query("INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,'ACTIVE')",[j.id,j.authority_id,j.owner_id,j.project_id,j.source_device_id,j.target_device_id,j.target_path_key,JSON.stringify(j.binding),j.epoch,j.lease_hash,j.confirmed_offset,j.stage_created,j.pending_id]);
  if(x.operation.originalClaim){const c=JSON.parse(x.operation.originalClaim);await admin.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,'ACTIVE')",[c.request_id,c.job_id,c.claim_id,c.epoch,c.lease_hash,c.intent_hash,JSON.stringify(c.intent)]);}
 }
 const snapshot=async x=>(await admin.query("SELECT row_to_json(a)::text AS anchor,row_to_json(j)::text AS job,(SELECT row_to_json(c)::text FROM transfer_authority.claims c WHERE c.request_id=j.pending_id) AS claim FROM core_dispatch.authorities a JOIN transfer_authority.jobs j ON j.authority_id=a.authority_id WHERE a.authority_id=$1 AND j.id=$2",[x.authorityId,x.binding.id])).rows[0];
 try{
  pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');
  pg('pg_ctl','-D',data,'-l',path.join(dir,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+socket+"' -p "+port,'-w','start');started=true;
  const cfg={host:socket,port,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:4};
  admin=new Pool({...cfg,user:'nx_fixture_admin'});service=new Pool({...cfg,user:'nx_fixture_transfer'});
  for(const [file,pin] of Object.entries(pins).slice(0,5)){const b=fs.readFileSync(path.join(root,file));assert.equal(blob(b),pin);await admin.query(b.toString('utf8'));}
  // Original rows are seeded BEFORE the isolated V3 migration. The artificial
  // anchor below is contaminated fixture state, NOT an authorized genesis.
  const cases=['SOURCE_RANGE','SOURCE_VERIFY','TARGET_WRITE','TARGET_PUBLISH'].map(fixture);
  for(const x of cases)await seed(x);
  await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_transfer LOGIN');
  const ddl=fs.readFileSync(path.join(root,'sql/helper-selection-lifecycle-review.sql'));assert.equal(blob(ddl),pins['sql/helper-selection-lifecycle-review.sql']);await admin.query(ddl.toString('utf8'));
  await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
  for(const x of cases)await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$1,lifecycle_sequence=$2,lifecycle_head=$3 WHERE authority_id=$4',[x.storeId,x.head.sequence,x.head.hash,x.authorityId]);
  await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');
  // Disposable role only; no real service migration or production grant.
  await admin.query('GRANT USAGE ON SCHEMA core_dispatch,transfer_authority TO nx_fixture_transfer; GRANT SELECT ON core_dispatch.authorities,core_dispatch.grants,transfer_authority.grants,transfer_authority.jobs,transfer_authority.claims TO nx_fixture_transfer; GRANT UPDATE(max_seen_ms) ON core_dispatch.authorities TO nx_fixture_transfer');
  for(const x of cases){
   const before=await snapshot(x),db=await admin.connect(),other=await admin.connect();let opened=false;
   try{
    await db.query('BEGIN');opened=true;
    await db.query('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[x.authorityId]);
    await db.query('SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE',[x.binding.id]);
    const target=x.operation.kind.startsWith('TARGET_');
    if(target)await db.query('SELECT request_id FROM transfer_authority.claims WHERE request_id=$1 FOR UPDATE',[x.operation.claim.requestId]);
    const input=structuredClone(x);for(const k of ['authority','transferGrant','sourceGrant','targetGrant','originalJob','checkedAtMs'])delete input[k];delete input.operation.originalClaim;
    const v=await codec.reviewTransferOperationLocked(db,input);
    assert.equal(v.operationCandidate.writer,target?'TRANSFER_TARGET':'TRANSFER_SOURCE');assert.equal(v.effectAuthorized,false);
    assert.equal(v.settlementAuthorized,false);assert.equal(v.runtimeAuthorized,false);
    // Independent connection demonstrates that all existing owner row locks
    // are still held; reader did not open a separate transaction or pool.
    for(const [q,params] of [['SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE NOWAIT',[x.authorityId]],['SELECT id FROM transfer_authority.jobs WHERE id=$1 FOR UPDATE NOWAIT',[x.binding.id]],...(target?[['SELECT request_id FROM transfer_authority.claims WHERE request_id=$1 FOR UPDATE NOWAIT',[x.operation.claim.requestId]]]:[])]){
     await assert.rejects(other.query(q,params),e=>e.code==='55P03');
    }
    const stale=structuredClone(input);stale.lease.token='z'.repeat(64);await assert.rejects(codec.reviewTransferOperationLocked(db,stale),/TRANSFER_OPERATION_CORRESPONDENCE_DENIED/);
    await db.query('ROLLBACK');opened=false;
    assert.deepEqual(await snapshot(x),before);
    await assert.rejects(codec.reviewTransferOperationLocked(db,input),/TRANSFER_OPERATION_CORRESPONDENCE_DENIED/);
   }finally{if(opened)await db.query('ROLLBACK');db.release();other.release();}
   console.log('NX07_REAL_PG_'+x.operation.kind+' PASS');
  }
  let provenance=0,observer=0,receipt=0;
  const x=cases[2],scope=x.binding,backend=new PostgresProtectedTransferAuthority({pool:service,authorityId:x.authorityId,verifyProvenance:async()=>{provenance++;return {verified:true,authorityId:x.authorityId,validUntil:Date.now()+5000};},observeNativeIntent:async()=>{observer++;throw Error('must never reach native observer');},readNativeReceipt:async()=>{receipt++;throw Error('must never reach receipt reader');}});
  const before=await snapshot(x);
  for(const f of [()=>backend.assertGrant(scope),()=>backend.claimNativeEffect(x.binding,x.lease,x.operation.intent),()=>backend.settleNativeEffect(x.binding,x.lease,x.operation.intent,x.operation.claim,'unknown'),()=>backend.commitPublished(x.binding,x.lease,{jobId:x.binding.id,requestId:x.operation.intent.requestId,epoch:x.lease.epoch,targetDeviceId:x.binding.targetDeviceId,targetPath:x.binding.targetPath,size:x.binding.size,sha256:x.binding.sha256,proof:'A'.repeat(86)})]){
   await assert.rejects(f(),/LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED/);
  }
  assert.equal(provenance,4);assert.equal(observer,0);assert.equal(receipt,0);assert.deepEqual(await snapshot(x),before);
  console.log('NX07_REAL_PG_ANCHORED_LEGACY_DENIAL PASS');
 }finally{await service?.end();await admin?.end();if(started)pg('pg_ctl','-D',data,'-m','immediate','-w','stop');fs.rmSync(dir,{recursive:true,force:true});}
});
