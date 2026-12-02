#!/usr/bin/env python3
"""Disposable PG CAS tests; no production DSN, actual provider or native effect."""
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
 with tempfile.TemporaryDirectory(prefix='nx07-pending-job-') as d:
  p=pathlib.Path(d);sock=p/'sock';sock.mkdir(mode=0o700);data=p/'data';port='55497';started=False;passed=0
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

   sql(admin,"GRANT USAGE ON SCHEMA transfer_authority TO nx_fixture_legacy; GRANT SELECT,INSERT,UPDATE,DELETE ON transfer_authority.jobs,transfer_authority.claims TO nx_fixture_legacy;")
   must(args(admin)+['-f',str(ROOT/'sql/helper-selection-lifecycle-review.sql')])
   must(args(admin)+['-f',str(ROOT/'sql/legacy-terminal-cas-review.sql')])
   must(args(admin)+['-f',str(ROOT/'sql/transfer-pending-job-reconciliation-review.sql')])
   genesis='0'*64
   def sha(s):return hashlib.sha256(s.encode()).hexdigest()
   def js(s):return json.dumps(s,sort_keys=True,separators=(',',':'))
   def raw(table,key,val):return sql(admin,f"SELECT row_to_json(x)::text FROM transfer_authority.{table} x WHERE {key}={q(val)}")
   def head(a):return sql(admin,f"SELECT lifecycle_sequence||':'||lifecycle_head FROM core_dispatch.authorities WHERE authority_id={q(a)}")
   def seed(kind='write',state='ACTIVE',outcome='APPLIED',anchor=True,epoch=1,claim_epoch=1,lease_hash=None,wrong_pointer=False,terminal=True,empty=False):
    a,dev,target,owner,dep,sess,broker,store,job,claim,cid=[uid() for _ in range(11)]
    root=r'C:\ProgramData\Nexowire';target_path=root+r'\target\file.bin';source_path=root+r'\source\file.bin'
    size=0 if empty else 3;h=sha('' if empty else 'abc');offset=size if kind=='publish' else 0;length=0 if kind=='publish' else size
    b=dict(id=job,ownerId=owner,projectId='fixture',sourceDeviceId=dev,targetDeviceId=target,sourcePath=source_path,targetPath=target_path,stagePath=target_path+'.nexowire-upload-'+job+'.part',size=size,sha256=h)
    p=dict(kind=kind,requestId=claim,epoch=claim_epoch,offset=offset,length=length,sha256=h,dispatched=True)
    lh=lease_hash or 'a'*64;ch='a'*64
    sql(admin,f"INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES({q(a)},1)")
    for d in (dev,target):
     sql(admin,f"INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state) VALUES({q(a)},{q(d)},{q(owner)},{q(dep)},{q(sess)},1,1,{q(broker)},'ACTIVE')")
    sql(admin,f"INSERT INTO transfer_authority.grants(authority_id,owner_id,project_id,source_device_id,target_device_id,source_device_epoch,source_session_epoch,source_owner_epoch,source_generation,target_device_epoch,target_session_epoch,target_owner_epoch,target_generation,source_root,target_root,target_public_key_pem,state,expires_ms) VALUES({q(a)},{q(owner)},'fixture',{q(dev)},{q(target)},{q(dep)},{q(sess)},1,1,{q(dep)},{q(sess)},1,1,'fixture-source','fixture-target','fixture-public-key','ACTIVE',1)")
    pending=uid() if wrong_pointer else claim
    sql(admin,f"INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash,confirmed_offset,stage_created,pending_id,state) VALUES({q(job)},{q(a)},{q(owner)},'fixture',{q(dev)},{q(target)},{q(target_path.lower())},{q(js(b))}::jsonb,{epoch},{q(lh)},{offset},{str(kind=='publish').lower()},{q(pending)},{q(state)}); INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES({q(claim)},{q(job)},{q(cid)},{claim_epoch},{q(ch)},{q('b'*64)},{q(js(p))}::jsonb,'UNKNOWN')")
    if anchor:
     # Contaminated fixture genesis only, never production provisioning.
     sql(admin,f"ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard; UPDATE core_dispatch.authorities SET lifecycle_store_id={q(store)},lifecycle_sequence=0,lifecycle_head={q(genesis)} WHERE authority_id={q(a)}; ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard")
    j=raw('jobs','id',job);c=raw('claims','request_id',claim)
    if terminal:
     t=dict(authorityId=a,storeId=store,kind='TRANSFER_CLAIM',rowId=claim,originalSha256=sha(c),jobSha256=sha(j),originalState='UNKNOWN',previousSequence='0',previousHash=genesis,outcome=outcome,evidenceSha256='e'*64,ownerAccountId=owner,ownerEpoch='1',directoryHead='d'*64,frozenWitnessSha256='f'*64)
     keys=['authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','previousSequence','previousHash'];tail=['outcome','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256']
     t['nextHash']=sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[t[k] for k in keys]+['1']+[t[k] for k in tail]))
     assert sql(recon,f"SELECT helper_selection.stage_legacy_terminal({q(js(t))}::jsonb,{q(c)},{q(j)})")==t['nextHash']
     c=raw('claims','request_id',claim)
    else:t=None
    return dict(a=a,store=store,job=job,claim=claim,dev=dev,target=target,owner=owner,j=j,c=c,term=t,b=b,p=p,state=state,outcome=outcome)
   def plan(x):
    p=x['p'];j=json.loads(x['j']);r=None;cm=None;state=j['state'];offset=j['confirmed_offset'];stage=j['stage_created']
    if x['outcome']=='APPLIED':
     if p['kind']=='write':offset+=p['length'];stage=True
     else:
      state='COMPLETE';b=x['b'];r=dict(jobId=b['id'],requestId=p['requestId'],epoch=p['epoch'],targetDeviceId=b['targetDeviceId'],targetPath=b['targetPath'],size=b['size'],sha256=b['sha256'],proof='A'*86)
      cm=dict(jobId=b['id'],requestId=p['requestId'],epoch=p['epoch'],sha256=b['sha256'],commitId=uid())
    return dict(outcome=x['outcome'],offset=offset,stageCreated=stage,state=state,finalReceipt=r,finalCommit=cm)
   def trans(x,pl=None,j=None,c=None,**kw):
    j=x['j'] if j is None else j;c=x['c'] if c is None else c;pl=js(plan(x) if pl is None else pl)
    s,h=head(x['a']).split(':')
    t=dict(authorityId=x['a'],storeId=x['store'],jobId=x['job'],requestId=x['claim'],jobSha256=sha(j),claimSha256=sha(c),terminalHead=x['term']['nextHash'] if x['term'] else genesis,planSha256=sha(pl),previousSequence=s,previousHash=h,evidenceSha256='c'*64,ownerAccountId=x['owner'],ownerEpoch='1',directoryHead='d'*64,frozenWitnessSha256='f'*64)
    t.update(kw);keys=['authorityId','storeId','jobId','requestId','jobSha256','claimSha256','terminalHead','planSha256','previousSequence','previousHash'];tail=['evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256']
    t['nextHash']=sha('|'.join(['nexowire.lifecycle.transfer-pending-job.v1']+[t[k] for k in keys]+[str(int(t['previousSequence'])+1)]+[t[k] for k in tail]))
    return t,j,c,pl
   def stage(tr):
    t,j,c,p=tr;return f"SELECT helper_selection.stage_pending_transfer_job({q(js(t))}::jsonb,{q(j)},{q(c)},{q(p)})"
   def read(x):return f"SELECT helper_selection.read_pending_transfer_job({q(x['a'])},{q(x['job'])},{q(x['claim'])})"
   def unchanged(x):
    assert raw('jobs','id',x['job'])==x['j'];assert raw('claims','request_id',x['claim'])==x['c']
   def apply(x,tr):
    assert sql(recon,stage(tr))==tr[0]['nextHash']
    r=json.loads(raw('jobs','id',x['job']));j=json.loads(x['j']);p=json.loads(tr[3])
    expected={**j,'pending_id':None,'confirmed_offset':p['offset'],'stage_created':p['stageCreated'],'state':p['state'],'final_receipt':p['finalReceipt'],'final_commit':p['finalCommit']}
    assert r==expected,(r,expected)
    assert raw('claims','request_id',x['claim'])==x['c']
    assert head(x['a'])==str(int(tr[0]['previousSequence'])+1)+':'+tr[0]['nextHash']
   # Ordinary unanchored history remains possible, including original pointer clear.
   u=seed(anchor=False,terminal=False)
   sql(legacy,f"UPDATE transfer_authority.claims SET state='APPLIED' WHERE request_id={q(u['claim'])}")
   sql(legacy,f"UPDATE transfer_authority.jobs SET pending_id=NULL,confirmed_offset=3,stage_created=true WHERE id={q(u['job'])}")
   assert json.loads(raw('jobs','id',u['job']))['confirmed_offset']==3
   ok('unanchored legacy update unchanged')
   sql(admin,'GRANT EXECUTE ON FUNCTION helper_selection.stage_legacy_terminal(jsonb,text,text) TO nx_lifecycle_reconcile')
   x=seed();tr=trans(x)
   sql(recon,stage(tr),'permission denied');sql(recon,read(x),'permission denied');ok('no new execution grant by default')
   sql(admin,'GRANT EXECUTE ON FUNCTION helper_selection.stage_pending_transfer_job(jsonb,text,text,text),helper_selection.read_pending_transfer_job(uuid,uuid,uuid) TO nx_lifecycle_reconcile')
   sql(legacy,stage(tr),'permission denied');sql(consume,stage(tr),'permission denied');ok('only fixture reconcile execute')
   sql(legacy,f"UPDATE transfer_authority.jobs SET pending_id=NULL WHERE id={q(x['job'])}",'LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED')
   sql(legacy,f"UPDATE transfer_authority.jobs SET confirmed_offset=3 WHERE id={q(x['job'])}",'LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED')
   sql(recon,f"UPDATE transfer_authority.jobs SET pending_id=NULL WHERE id={q(x['job'])}",'permission denied')
   for d in (x['dev'],x['target']):sql(admin,f"SET ROLE nx_lifecycle_sql_owner; SELECT helper_selection.assert_recovery_writer_drained({q(x['a'])},{q(d)})",'LIFECYCLE_WRITER_DRAIN_REQUIRED')
   unchanged(x);ok('terminal claim alone cannot clear pointer or either endpoint drain')
   r=json.loads(sql(recon,read(x)));assert r['job']==x['j'] and r['claim']==x['c'] and r['devices']==[x['dev'],x['target']]
   ok('exact pair read on same locked anchor')
   for drift in [trans(x,previousHash='a'*64),trans(x,storeId=uid())]:
    sql(recon,stage(drift),'PENDING_JOB_ANCHOR_DENIED')
   unchanged(x);ok('wrong store and stale head denied')
   bad=trans(x,jobSha256='a'*64);sql(recon,stage(bad),'PENDING_JOB_DIGEST_DENIED')
   bad=trans(x,j=x['j'].replace('"ACTIVE"','"CANCELLED"'));sql(recon,stage(bad),'PENDING_JOB_ROW_DENIED')
   bad=trans(x,c=x['c'].replace('"APPLIED"','"NO_EFFECT"'));sql(recon,stage(bad),'PENDING_JOB_CLAIM_DENIED')
   unchanged(x);ok('exact job and claim digest/CAS rejects changed bytes')
   bad=trans(x,terminalHead='a'*64);sql(recon,stage(bad),'PENDING_JOB_TERMINAL_HISTORY_DENIED')
   bad=trans(x,pl={**plan(x),'offset':2});sql(recon,stage(bad),'PENDING_JOB_WRITE_DIVERGED')
   unchanged(x);ok('terminal receipt head and incorrect APPLIED offset denied')
   y=seed(terminal=False);sql(recon,stage(trans(y)),'PENDING_JOB_CLAIM_DENIED');unchanged(y)
   z=seed(wrong_pointer=True);sql(recon,stage(trans(z)),'PENDING_JOB_ROW_DENIED');unchanged(z)
   z=seed(epoch=1,claim_epoch=1,lease_hash='c'*64);sql(recon,stage(trans(z)),'PENDING_JOB_CLAIM_DENIED');unchanged(z)
   ok('nonterminal claim wrong pending pointer and same-epoch wrong lease denied')
   sql(recon,'BEGIN; '+stage(tr)+'; ROLLBACK;');unchanged(x);assert head(x['a'])=='1:'+x['term']['nextHash'];ok('job and anchor roll back atomically')
   # Real separate connection holds common lock; competitor times out then
   # succeeds after release. Never connect to an external PG service.
   hold=subprocess.Popen(args(recon)+['-c',"SET application_name='nx07_pending_lock'; BEGIN; "+read(x)+"; SELECT pg_sleep(2); ROLLBACK;"],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   try:
    deadline=time.monotonic()+3
    while time.monotonic()<deadline:
     if sql(admin,"SELECT count(*) FROM pg_stat_activity WHERE application_name='nx07_pending_lock' AND wait_event='PgSleep'")=='1':break
     time.sleep(.03)
    else:raise AssertionError('first connection did not hold common lock')
    sql(recon,"SET lock_timeout='150ms'; "+stage(tr),'lock timeout')
    unchanged(x)
   finally:
    out,err=hold.communicate(timeout=10);assert hold.returncode==0,out+err
   apply(x,tr);ok('real common-lock competitor denied then exact APPLIED CAS succeeds')
   sql(recon,stage(tr),'PENDING_JOB_ANCHOR_DENIED')
   sql(recon,stage(trans(x)),'PENDING_JOB_ROW_DENIED');ok('stale and fresh-head replay deny')
   for d in (x['dev'],x['target']):sql(admin,f"SET ROLE nx_lifecycle_sql_owner; SELECT helper_selection.assert_recovery_writer_drained({q(x['a'])},{q(d)})")
   ok('both endpoints drain after exact reconciliation only')
   n=seed(outcome='NO_EFFECT');bad=trans(n,pl={**plan(n),'offset':1});sql(recon,stage(bad),'PENDING_JOB_NO_EFFECT_DIVERGED');unchanged(n);apply(n,trans(n));ok('NO_EFFECT preserves offset stage receipt and state')
   w=seed(epoch=2,claim_epoch=1,lease_hash='c'*64);apply(w,trans(w));ok('ACTIVE APPLIED write preserves rotated lease/epoch')
   p=seed(kind='publish');pl=plan(p);bad=trans(p,pl={**pl,'finalCommit':{**pl['finalCommit'],'requestId':uid()}});sql(recon,stage(bad),'PENDING_JOB_PUBLICATION_DIVERGED');unchanged(p);apply(p,trans(p,pl=pl));ok('publication exact original receipt and commit fields only (synthetic SQL evidence)')
   n=seed(kind='publish',outcome='NO_EFFECT');apply(n,trans(n));ok('NO_EFFECT publication retains existing stage and no final receipt')
   for kind in ('write','publish'):
    for outcome in ('APPLIED','NO_EFFECT'):
     p=seed(kind=kind,state='CANCELLED',outcome=outcome);before=head(p['a']);sql(recon,stage(trans(p)),'PENDING_JOB_ROW_DENIED');unchanged(p);assert head(p['a'])==before
     for d in (p['dev'],p['target']):sql(admin,f"SET ROLE nx_lifecycle_sql_owner; SELECT helper_selection.assert_recovery_writer_drained({q(p['a'])},{q(d)})",'LIFECYCLE_WRITER_DRAIN_REQUIRED')
   ok('all CANCELLED outcomes and both endpoint blockers remain immutable')
   e=seed(empty=True);apply(e,trans(e));assert json.loads(raw('jobs','id',e['job']))['stage_created'];ok('zero byte original write preserves exact zero offset and creates stage')
   print(f'REAL_PG_PENDING_JOB_CAS {passed} PASS; synthetic SQL proof inputs; production provider/native effect NOT_RUN',flush=True)
  finally:
   if started:must(['pg_ctl','-D',str(data),'-m','immediate','-w','stop'])
if __name__=='__main__':main()
