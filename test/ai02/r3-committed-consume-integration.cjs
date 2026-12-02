'use strict';
// Disposable PostgreSQL + exact R3 external checkpoint + real mTLS.
// Test-only policy/signer; no actual independent consent or effect issuance.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),Module=require('node:module'),ts=require('typescript');
const {createHash}=require('node:crypto'),{execFileSync}=require('node:child_process'),{tmpdir}=require('node:os'),{Pool}=require('pg');
const repo=path.resolve(__dirname,'../..');
function compile(p,imports={}){const f=path.join(repo,'src/security',p);const out=ts.transpileModule(fs.readFileSync(f,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});assert.equal(out.diagnostics.length,0);const m=new Module(f,module);m.filename=f;const req=m.require.bind(m);m.require=id=>Object.hasOwn(imports,id)?imports[id]:req(id);m._compile(out.outputText,f);return m.exports;}
const wm=compile('recovery-provider-readback.ts'),lm=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':wm}),bm=compile('recovery-boundary-evidence.ts',{'./recovery-provider-readback.js':wm,'./recovery-legacy-admission.js':lm});
const {ProtectedRecoveryRuntimeAdmission}=compile('recovery-provider-runtime-admission.ts',{'./recovery-provider-readback.js':wm,'./recovery-boundary-evidence.js':bm,'./recovery-legacy-admission.js':lm});
(async()=>{
 const {config,registration:r,transition:t,auth,issuer,directory,ack,participants}=JSON.parse(fs.readFileSync(0,'utf8'));
 assert.equal(new URL(config.endpoint).hostname,'127.0.0.1');
 const w=new wm.ProtectedRecoveryWitnessReadback(config);
 if(process.argv[2]==='stale'){await assert.rejects(w.current());console.log('R3_STALE_SQLITE_RESTORE_DENIED_BY_EXTERNAL_CHECKPOINT PASS');return;}
 const origin=new URL(config.endpoint).origin,ep=(k,p)=>({...k,endpoint:origin+p,caPem:config.caPem,clientCertificatePem:config.clientCertificatePem,clientKeyPem:config.clientKeyPem,serverSpkiSha256:config.serverSpkiSha256,timeoutMs:2200});
 const c=new ProtectedRecoveryRuntimeAdmission({registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness:w,participants,originalAuthorizationSignerSpkiSha256:issuer.spkiSha256,restoreWitnessSpkiSha256:config.witnessSpkiSha256,recoveryAckSpkiSha256:ack.spkiSha256},originalSigner:issuer,directory:ep(directory,'/v1/lifecycle/owner-directory'),participants:Object.fromEntries(Object.entries(participants).map(([k,v])=>[k,ep(v,'/v1/lifecycle/writer-evidence')])),ack:ep(ack,'/v1/lifecycle/ack'),ackRegistration:{serviceIdentity:'isolated-unavailable-ack',registrationReceiptSha256:'a'.repeat(64),custodyReceiptSha256:'b'.repeat(64)}});
 const raw=Buffer.from(auth,'base64url'),s=t.scope;
 assert.notEqual(process.getuid(),0);
 const root=fs.mkdtempSync(path.join(tmpdir(),'nx-r3-pg-')),sock=path.join(root,'sock'),data=path.join(root,'data'),port=55581;fs.mkdirSync(sock,{mode:0o700});
 const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));env.LC_ALL='C';const pg=(cmd,...args)=>execFileSync(cmd,args,{env,stdio:'pipe',timeout:20000});
 let admin,pool,started=false,db;
 try{
  pg('initdb','-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale');pg('pg_ctl','-D',data,'-l',path.join(root,'postgres.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+sock+"' -p "+port,'-w','start');started=true;
  const conn={host:sock,port,database:'postgres',ssl:false,connectionTimeoutMillis:3000,max:3};admin=new Pool({...conn,user:'nx_fixture_admin'});pool=new Pool({...conn,user:'nx_fixture_consume'});
  const files={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','sql/helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866'};
  for(const [name,pin] of Object.entries(files)){if(name.includes('lifecycle-review'))await admin.query('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_consume LOGIN; GRANT nx_lifecycle_consume TO nx_fixture_consume');const b=fs.readFileSync(path.join(repo,name));assert.equal(createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex'),pin);await admin.query(b.toString());}
  await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,1)',[s.authorityId]);
  // Only disposable fixture genesis; no production migration.
  await admin.query('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard');
  await admin.query('UPDATE core_dispatch.authorities SET lifecycle_store_id=$1,lifecycle_sequence=$2,lifecycle_head=$3 WHERE authority_id=$4',[s.storeId,t.previous.sequence,t.previous.hash,s.authorityId]);
  await admin.query('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard');
  const observe=(input=t,signal)=>c.inspectCommittedConsume(pool,raw,input,signal);
  await assert.rejects(observe({...t,scope:{...s,resourceId:'foreign'}}),/ISSUANCE_CONSUME_SCOPE_DENIED/);
  const ac=new AbortController();ac.abort();await assert.rejects(observe(t,ac.signal),/abort/i);
  console.log('R3_PG_WRONG_SCOPE_AND_CANCEL_DENIED PASS');
  assert.equal((await w.preparePending(t)).state,'PENDING');await assert.rejects(observe(),/RECOVERY_READBACK_DB_HEAD_DIVERGED/);
  // A true external append ahead of PG is not a committed PG observation.
  assert.deepEqual((await w.compareAndAppend(t)).head,t.next);await assert.rejects(observe(),/RECOVERY_READBACK_DB_HEAD_DIVERGED/);
  console.log('R3_WITNESS_AHEAD_PG_DENIED PASS');
  db=await pool.connect();await db.query('BEGIN');await db.query("SET LOCAL synchronous_commit='on'");
  const staged=await db.query('SELECT helper_selection.stage_recovery_consume($1::jsonb,$2,$3,$4,$5) AS id',[JSON.stringify(s),t.leaseId,t.previous.sequence,t.previous.hash,t.next.hash]);assert.equal(staged.rows[0].id,t.leaseId);
  // Independent observer cannot see/authorize the uncommitted row; same anchor locked.
  await assert.rejects(observe(),/lock timeout/i);console.log('R3_PG_UNCOMMITTED_LOCK_DENIED PASS');
  try{await db.query('COMMIT');throw Error('FIXTURE_REAL_POST_COMMIT_ACK_LOST');}catch(e){assert.match(String(e),/FIXTURE_REAL_POST_COMMIT_ACK_LOST/);db.release(true);db=undefined;}
  const status=await observe();assert.equal(status.status,'COMMITTED_CONSUME_MATCHED_NO_ISSUANCE');assert.equal(status.effectAuthorized,false);assert.equal(status.issuanceReserved,false);assert.deepEqual(status.head,t.next);
  assert.equal(c.signCommitted,undefined);assert.equal(c.verifyForNativeEffect,undefined);
  console.log('R3_REAL_PG_LOST_COMMIT_STATUS_ONLY PASS');
  await assert.rejects(observe({...t,leaseId:'11111111-1111-4111-8111-111111111111'}),/RECOVERY_READBACK_TRANSITION_DENIED/);
  await assert.rejects(c.admit(raw),/RECOVERY_RUNTIME_HTTP_DENIED/);
  await w.freezeUnknown(t,'ACK_UNKNOWN');await assert.rejects(observe(),/RECOVERY_READBACK_WITNESS_DIVERGED/);
  console.log('R3_FROZEN_CONSUME_NO_ISSUANCE PASS');
 }finally{if(db)db.release(true);await pool?.end();await admin?.end();if(started)pg('pg_ctl','-D',data,'-m','immediate','-w','stop');fs.rmSync(root,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1});
