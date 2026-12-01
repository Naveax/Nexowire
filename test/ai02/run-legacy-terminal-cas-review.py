#!/usr/bin/env python3
"""New targeted disposable SQL CAS fixture only. No DSN/TCP/live credentials.
Synthetic proof digests exercise SQL mechanics; external provider NOT_RUN.
"""
import hashlib, json, os, pathlib, shutil, subprocess, tempfile, time, uuid, sys
ROOT=pathlib.Path(__file__).resolve().parents[2]
BASE={'sql/core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','sql/helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','sql/core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','sql/core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','sql/large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d'}
def blob(p):
 b=p.read_bytes();return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def uid():return str(uuid.uuid4())
def q(s):return "'"+str(s).replace("'","''")+"'"
def main():
 if os.geteuid()==0:raise SystemExit('NOT_RUN: initdb requires non-root isolated account')
 for b in ('initdb','pg_ctl','psql'):
  if not shutil.which(b):raise SystemExit('NOT_RUN: missing '+b)
 BASE['sql/helper-selection-lifecycle-review.sql']='09a18ac5f64d282b5964740edddd6ad5d65cd866'
 for p,h in BASE.items():
  if blob(ROOT/p)!=h:raise SystemExit('BASE_BLOB_MISMATCH: '+p)
 # Ignore caller PG* settings, user home and connection services.
 env={k:v for k,v in os.environ.items() if not k.startswith('PG')};env['LC_ALL']='C';env['PGCONNECT_TIMEOUT']='5'
 with tempfile.TemporaryDirectory(prefix='nx02-terminal-cas-') as d:
  p=pathlib.Path(d);sock=p/'sock';sock.mkdir(mode=0o700);data=p/'data';port='55493';started=False;passed=0
  def run(argv,**kw):return subprocess.run(argv,env=env,text=True,capture_output=True,timeout=30,**kw)
  def must(argv):
   x=run(argv);assert x.returncode==0,x.stdout+x.stderr;return x.stdout
  def args(role):return ['psql','-X','-w','-h',str(sock),'-p',port,'-U',role,'-d','postgres','-v','ON_ERROR_STOP=1','-At']
  def sql(role,statement,deny=None):
   x=run(args(role)+['-c',statement]);
   if deny is None:assert x.returncode==0,x.stdout+x.stderr
   else:assert x.returncode!=0 and deny in x.stderr,x.stdout+x.stderr
   return x.stdout.strip()
  def ok(label):
   nonlocal passed;passed+=1;print(f'PASS {label}',flush=True)
  try:
   must(['initdb','-D',str(data),'-U','nx_fixture_admin','--auth=trust','--no-locale']);must(['pg_ctl','-D',str(data),'-l',str(p/'postgres.log'),'-o',f"-c listen_addresses='' -c unix_socket_directories='{sock}' -p {port}",'-w','start']);started=True
   admin='nx_fixture_admin';legacy='nx_fixture_legacy';consume='nx_fixture_consume';recon='nx_fixture_reconcile'
   for base in list(BASE)[:-1]:must(args(admin)+['-f',str(ROOT/base)])
   sql(admin,"CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_legacy LOGIN; CREATE ROLE nx_fixture_consume LOGIN; CREATE ROLE nx_fixture_reconcile LOGIN; GRANT nx_lifecycle_consume TO nx_fixture_consume; GRANT nx_lifecycle_reconcile TO nx_fixture_reconcile; GRANT USAGE ON SCHEMA core_dispatch,helper_selection TO nx_fixture_legacy; GRANT SELECT ON core_dispatch.authorities,core_dispatch.grants,helper_selection.selections,helper_selection.leases TO nx_fixture_legacy; GRANT UPDATE(max_seen_ms) ON core_dispatch.authorities TO nx_fixture_legacy; GRANT INSERT,UPDATE ON helper_selection.leases TO nx_fixture_legacy; GRANT UPDATE(revision,sha256,signer_sha256) ON helper_selection.selections TO nx_fixture_legacy;")
   a,dev,owner,dep,sess,broker,rev,store,target,lease,core,job,claim=[uid() for _ in range(13)]
   other=uid(); genesis='0'*64
   sql(admin,f"INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES({q(a)},1),({q(other)},1);")
   for d in (dev,target):
    sql(admin,f"INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES({q(a)},{q(d)},{q(owner)},{q(dep)},{q(sess)},1,1,{q(broker)},'ACTIVE');")
   sql(admin,f"INSERT INTO helper_selection.selections(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,revision) VALUES({q(a)},{q(dev)},{q(owner)},{q(dep)},{q(sess)},1,1,{q(broker)},{q(rev)}); INSERT INTO helper_selection.leases(id,request_id,authority_id,device_id,kind,request_hash,expected_revision,state) VALUES({q(lease)},{q(uid())},{q(a)},{q(dev)},'RUNTIME',{q('a'*64)},{q(rev)},'ACTIVE');")
   sql(admin,f"INSERT INTO core_dispatch.claims(request_id,authority_id,device_id,dispatch_id,broker_id,request,sequence,reserved_at_ms,reserve_expires_ms,begin_nonce,state) VALUES({q(core)},{q(a)},{q(dev)},{q(uid())},{q(broker)},'{{}}'::jsonb,1,1,2,{q('a'*64)},'RESERVED');")
   sql(admin,f"INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES({q(a)},{q(owner)},'fixture',{q(dev)},{q(target)},{q(dep)},{q(sess)},1,1,{q(dep)},{q(sess)},1,1,'fixture-source','fixture-target','fixture-public-key','ACTIVE',1);")
   sql(admin,f"INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,pending_id,state) VALUES({q(job)},{q(a)},{q(owner)},'fixture',{q(dev)},{q(target)},'fixture-target','{{}}'::jsonb,1,{q('a'*64)},{q(claim)},'CANCELLED'); INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES({q(claim)},{q(job)},{q(uid())},1,{q('a'*64)},{q('b'*64)},'{{}}'::jsonb,'UNKNOWN');")
   sql(admin,"GRANT USAGE ON SCHEMA transfer_authority TO nx_fixture_legacy; GRANT SELECT,INSERT,UPDATE,DELETE ON transfer_authority.jobs,transfer_authority.claims,core_dispatch.claims TO nx_fixture_legacy; GRANT DELETE ON helper_selection.leases TO nx_fixture_legacy;")
   must(args(admin)+['-f',str(ROOT/'sql/helper-selection-lifecycle-review.sql')]);must(args(admin)+['-f',str(ROOT/'sql/legacy-terminal-cas-review.sql')]);
   # Contaminated genesis is deliberately synthetic, never a deployment step.
   sql(admin,f"ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard; UPDATE core_dispatch.authorities SET lifecycle_store_id={q(store)},lifecycle_sequence=0,lifecycle_head={q(genesis)} WHERE authority_id={q(a)}; ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard;")
   kinds={'HELPER_LEASE':('helper_selection.leases','id',lease),'CORE_CLAIM':('core_dispatch.claims','request_id',core),'TRANSFER_CLAIM':('transfer_authority.claims','request_id',claim)}
   def raw(kind):
    table,key,rid=kinds[kind];return sql(admin,f"SELECT row_to_json(c)::text FROM {table} c WHERE {key}={q(rid)}")
   def raw_job():return sql(admin,f"SELECT row_to_json(j)::text FROM transfer_authority.jobs j WHERE id={q(job)}")
   def anchor():return sql(admin,f"SELECT lifecycle_sequence||':'||lifecycle_head FROM core_dispatch.authorities WHERE authority_id={q(a)}")
   def sha(s):return hashlib.sha256(s.encode()).hexdigest()
   def transition(kind,outcome='NO_EFFECT',**kw):
    original=raw(kind);original_job=raw_job() if kind=='TRANSFER_CLAIM' else None;seq,prev=anchor().split(':')
    t=dict(authorityId=a,storeId=store,kind=kind,rowId=kinds[kind][2],originalSha256=sha(original),jobSha256=sha(original_job) if original_job else genesis,originalState=json.loads(original)['state'],previousSequence=seq,previousHash=prev,outcome=outcome,evidenceSha256='e'*64,ownerAccountId=uid(),ownerEpoch='2',directoryHead='d'*64,frozenWitnessSha256='f'*64);t.update(kw)
    keys=['authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','previousSequence','previousHash'];tail=['outcome','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256']
    t['nextHash']=sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[t[k] for k in keys]+[str(int(t['previousSequence'])+1)]+[t[k] for k in tail]));return t,original,original_job
   def call(tr):
    t,o,j=tr;return f"SELECT helper_selection.stage_legacy_terminal({q(json.dumps(t))}::jsonb,{q(o)},{q(j) if j is not None else 'NULL'})"
   initial=transition('HELPER_LEASE');sql(recon,call(initial),'permission denied');ok('review extension grants no stage execution even to reconcile')
   sql(admin,'GRANT EXECUTE ON FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text),helper_selection.read_legacy_terminal_record(uuid,text,uuid) TO nx_lifecycle_reconcile');sql(consume,call(initial),'permission denied');sql(legacy,call(initial),'permission denied');ok('fixture-only reconcile execute; consume and legacy denied')
   for kind,(table,key,rid) in kinds.items():
    sql(legacy,f"UPDATE {table} SET legacy_terminal='{{}}'::jsonb WHERE {key}={q(rid)}",'LEGACY_TERMINAL_DIRECT_WRITE_DENIED');
    sql(legacy,f"UPDATE {table} SET state={q('APPLIED' if kind=='TRANSFER_CLAIM' else 'RELEASED')} WHERE {key}={q(rid)}",'LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED');
   ok('raw metadata and state updates denied for all three tables')
   for kind in kinds:
    record=json.loads(sql(recon,f"SELECT helper_selection.read_legacy_terminal_record({q(a)},{q(kind)},{q(kinds[kind][2])})"));assert record['original']==raw(kind) and record['head']=={'sequence':'0','hash':genesis};assert record['terminal'] is None
   ok('restricted exact original read with common anchor and no raw table grant')
   bad=transition('HELPER_LEASE',previousHash='a'*64);sql(recon,call(bad),'LEGACY_TERMINAL_ANCHOR_CAS_FAILED');assert anchor()=='0:'+genesis;ok('stale previous head denied')
   bad=transition('HELPER_LEASE',originalSha256='b'*64);sql(recon,call(bad),'LEGACY_TERMINAL_ORIGINAL_DIGEST_DENIED');ok('original digest mismatch denied')
   t,o,j=initial;drift=o.replace('ACTIVE','COMMITTED');bad=transition('HELPER_LEASE',originalSha256=sha(drift));sql(recon,call((bad[0],drift,j)),'LEGACY_TERMINAL_ROW_CAS_FAILED');ok('changed original bytes with internally valid digest still denied')
   bad=transition('HELPER_LEASE',storeId=uid());sql(recon,call(bad),'LEGACY_TERMINAL_ANCHOR_CAS_FAILED');ok('wrong store denied')
   t,o,j=initial;t2=dict(t,nextHash='b'*64);sql(recon,call((t2,o,j)),'LEGACY_TERMINAL_HEAD_DIGEST_DENIED');ok('invalid successor digest denied')
   # Transaction rollback must revert both original row and anchor.
   sql(recon,'BEGIN; '+call(initial)+'; ROLLBACK;');assert raw('HELPER_LEASE')==o and anchor()=='0:'+genesis;ok('staged row and anchor atomic rollback')
   # Test-only commit shows SQL cannot verify an external witness. Not a permit.
   assert sql(recon,call(initial))==t['nextHash'];after=json.loads(raw('HELPER_LEASE'));before=json.loads(o);assert after.pop('legacy_terminal')==t;before.pop('legacy_terminal');assert after.pop('state')=='RELEASED';before.pop('state');assert after==before;assert anchor()=='1:'+t['nextHash'];ok('helper terminal CAS retains exact historical identity and advances same anchor')
   sql(recon,call(initial),'LEGACY_TERMINAL_ANCHOR_CAS_FAILED');sql(recon,call(transition('HELPER_LEASE',originalState='ACTIVE')),'LEGACY_TERMINAL_ROW_CAS_FAILED');ok('replay at stale and current head denied')
   c=transition('CORE_CLAIM');assert sql(recon,call(c))==c[0]['nextHash'];assert json.loads(raw('CORE_CLAIM'))['state']=='RELEASED';assert anchor()=='2:'+c[0]['nextHash'];ok('CORE original claim terminal only')
   v=transition('TRANSFER_CLAIM','APPLIED');drift=v[2].replace('CANCELLED','ACTIVE');bad=transition('TRANSFER_CLAIM','APPLIED',jobSha256=sha(drift));sql(recon,call((bad[0],bad[1],drift)),'LEGACY_TERMINAL_ROW_CAS_FAILED');ok('transfer job snapshot drift denies even with matching digest')
   v=transition('TRANSFER_CLAIM','APPLIED');assert sql(recon,call(v))==v[0]['nextHash'];assert json.loads(raw('TRANSFER_CLAIM'))['state']=='APPLIED';assert raw_job()==v[2];assert anchor()=='3:'+v[0]['nextHash'];ok('transfer claim terminal only; exact pending job preserved')
   # Even terminal transfer claim cannot imply drain if pending pointer remains.
   for d in (dev,target):
    sql(admin,f"SET ROLE nx_lifecycle_sql_owner; SELECT helper_selection.assert_recovery_writer_drained({q(a)},{q(d)});",'LIFECYCLE_WRITER_DRAIN_REQUIRED')
   ok('retained pending pointer blocks both endpoint drain')
   for kind,(table,key,rid) in kinds.items():
    sql(legacy,f"UPDATE {table} SET legacy_terminal=NULL WHERE {key}={q(rid)}",'LEGACY_TERMINAL_HISTORY_IMMUTABLE');sql(legacy,f"DELETE FROM {table} WHERE {key}={q(rid)}",'LEGACY_TERMINAL_HISTORY_IMMUTABLE')
   ok('terminal metadata and history immutable')
   print(f'REAL_PG_LEGACY_TERMINAL_CAS {passed} PASS; synthetic SQL staging only; independent witness/provider/effect NOT_RUN',flush=True)
  finally:
   if started:must(['pg_ctl','-D',str(data),'-m','immediate','-w','stop'])
if __name__=='__main__':main()
