"""TEST ONLY. Ephemeral fixture trust; real SQLite and real subprocess crashes.
Never imported by serve.py, no production adapter or authority.
"""
import contextlib, hashlib, http.client, json, os, sqlite3, ssl, subprocess, sys, tempfile, threading, unittest, uuid
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from provider import *
from serve import Application, Server, tls_context

def u():return str(uuid.uuid4())
def h(s):return sha(s.encode())
def keypin(k):
    b=k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo);return {'publicKeyPem':k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode(),'spkiSha256':sha(b)}
class TestGate:
    # Actual separate disk checkpoint for crash test. This is NOT an independently
    # operated provider or proof of real authorization or restore separation.
    def __init__(self,owner,checkpoint=None,crash=None,key=None):self.owner=owner;self.file=Path(checkpoint) if checkpoint else None;self.crash=crash;self.key=key
    def save(self,d):
        if self.file is None:return
        # SQLite durable checkpoint in separate file, persists across os._exit.
        with contextlib.closing(sqlite3.connect(self.file)) as db:
            db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL');db.execute('CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY, record TEXT)');db.execute('INSERT OR REPLACE INTO checkpoint VALUES(1,?)',(json.dumps(d),));db.commit()
    def read(self):
        if self.file is None or not self.file.exists():return None
        with contextlib.closing(sqlite3.connect(self.file)) as db:return json.loads(db.execute('SELECT record FROM checkpoint').fetchone()[0])
    @contextlib.contextmanager
    def hold(self,role,a,s,action,principal,request,checkpoint,state):
        prior=self.read()
        if prior is not None:need(prior=={'confirmed':checkpoint})
        outer=self
        class Custody:
            owner=outer.owner
            directory_registration=getattr(outer,'directory_registration',None)
            def prepare(self,cp):
                outer.save({'pending':cp,'previous':checkpoint})
                if outer.crash=='before_commit':os._exit(91)
            def committed(self,cp):
                if outer.crash=='after_commit':os._exit(92)
                outer.save({'confirmed':cp})
        yield Custody()
    def sign(self,b):return self.key.sign(b)

def read(j):
    with contextlib.closing(j.connect()) as db:return j.latest(db)
def state(owner):return {'state':'COMMITTED','head':{'sequence':'0','hash':h('genesis')},'transitionSha256':h('anchor'),'transition':None,'owner':owner,'active':None}
def make_t(a,s,old,owner,kind='CONSUME',active=None):
    if active:
        scope=active['scope'];lease=active['leaseId']
    else:
        scope={'authorityId':a,'storeId':s,**owner,**{k:u() for k in ('deviceId','installationLineageId','resourceId','bootId','sessionEpoch','authorizationId','attemptId','requestId')},**{k:h(k+u()) for k in ('transactionSha256','challenge','requestSha256','bindingSha256','envelopeSha256','signerSpkiSha256')},'generation':'1','purpose':'rollback','deadlineMs':ms()+28000};lease=u()
    prev=old['head'];n=str(int(prev['sequence'])+1);body=[kind,scope,lease];t={'kind':kind,'scope':scope,'leaseId':lease,'previous':prev}
    if kind=='TERMINAL':
        t.update(originalConsume=active['next'],terminal={'outcome':'NO_EFFECT','evidenceSha256':h('proof')},operator=owner);body += [t['originalConsume'],t['terminal'],owner]
    t['next']={'sequence':n,'hash':dh(['nexowire.lifecycle.transition.v1',prev['sequence'],prev['hash'],n,body])};return t
def req(j,action,t=None):
    q={'authorityId':j.a,'storeId':j.s,'action':action,'nonce':h(u()),'domain':READ if action=='READBACK' else MUT}
    if t is not None:q.update(transition=t,transitionSha256=transition(t,j.a,j.s))
    if action=='FREEZE_UNKNOWN':q['reason']='ACK_UNKNOWN'
    return q

def make_legacy(j,old,owner):
    t={'authorityId':j.a,'storeId':j.s,'kind':'CORE_CLAIM','rowId':u(),'originalSha256':h('original'),'jobSha256':'0'*64,'originalState':'COMMITTED','previousSequence':old['head']['sequence'],'previousHash':old['head']['hash'],'outcome':'NO_EFFECT','evidenceSha256':h('terminal'),**owner,'frozenWitnessSha256':old['transitionSha256']}
    t['nextHash']=sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[t[k] for k in LEG_BOUND]+[str(int(t['previousSequence'])+1)]+[t[k] for k in LEG_TAIL]).encode());return t

def leg(j,action,p):return {'authorityId':j.a,'storeId':j.s,'action':action,'nonce':h(u()),'domain':LEG,'payload':p}

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.a=u();self.s=u();self.owner={'ownerAccountId':u(),'ownerEpoch':'2','directoryHead':h('dir')};self.j=Journal(self.root/'w.sqlite','witness',self.a,self.s);self.j.initialize(state(self.owner));self.w=Witness(self.j);self.g=TestGate(self.owner)
    def tearDown(self):self.tmp.cleanup()
    def t(self):return make_t(self.a,self.s,read(self.j)[2],self.owner)
    def call(self,act,t=None):return self.w.run(req(self.j,act,t),'test-only',self.g)['snapshot']
    def test_pending_exclusion_restart_append_and_terminal(self):
        t=self.t();self.assertEqual(self.call('PREPARE_PENDING',t)['state'],'PENDING');self.w=Witness(Journal(self.j.path,'witness',self.a,self.s))
        with self.assertRaises(Denied):self.call('PREPARE_PENDING',self.t())
        self.assertEqual(self.call('COMPARE_APPEND',t)['head'],t['next'])
        with self.assertRaises(Denied):self.call('COMPARE_APPEND',t)
        with self.assertRaises(Denied):self.call('PREPARE_PENDING',self.t())
        terminal=make_t(self.a,self.s,read(self.j)[2],self.owner,'TERMINAL',t);self.call('PREPARE_PENDING',terminal);self.call('COMPARE_APPEND',terminal)
        # Same transaction/authorization tombstone cannot be recycled with new head.
        replay=make_t(self.a,self.s,read(self.j)[2],self.owner,'CONSUME',t)
        with self.assertRaises(Denied):self.call('PREPARE_PENDING',replay)
    def test_owner_rotation_between_prepare_and_append(self):
        t=self.t();self.call('PREPARE_PENDING',t);self.g.owner={**self.owner,'ownerEpoch':'3','directoryHead':h('new')}
        with self.assertRaises(Denied):self.call('COMPARE_APPEND',t)
        self.assertEqual(self.call('FREEZE_UNKNOWN',t)['state'],'FROZEN');self.assertEqual(read(self.j)[2]['head'],t['previous'])
    def test_pending_only_frozen_history_denied(self):
        t=self.t();self.call('PREPARE_PENDING',t);self.call('FREEZE_UNKNOWN',t);q=req(self.j,'READ_FROZEN');q.update(local=t['previous'],operatorEvidence=b64(b'x'*64))
        with self.assertRaises(Denied):self.w.run(q,'test-only',self.g)
    def test_appended_frozen_history_exact(self):
        t=self.t();self.call('PREPARE_PENDING',t);self.call('COMPARE_APPEND',t);self.call('FREEZE_UNKNOWN',t);q=req(self.j,'READ_FROZEN');q.update(local=t['previous'],operatorEvidence=b64(b'x'*64));self.assertEqual(self.w.run(q,'test-only',self.g)['transition'],t)
        q['local']={'sequence':'5','hash':h('fake')}
        with self.assertRaises(Denied):self.w.run(q,'test-only',self.g)
    def test_real_process_death_before_and_after_commit(self):
        for where,code,expected in [('before_commit',91,'COMMITTED'),('after_commit',92,'PENDING')]:
            j=Journal(self.root/(where+'.sqlite'),'witness',self.a,self.s);j.initialize(state(self.owner));cp=self.root/(where+'-external.sqlite');t=make_t(self.a,self.s,read(j)[2],self.owner)
            payload={'db':str(j.path),'a':self.a,'s':self.s,'owner':self.owner,'cp':str(cp),'where':where,'q':req(j,'PREPARE_PENDING',t)}
            child=subprocess.run([sys.executable,__file__,'--crash-child'],input=json.dumps(payload),text=True,capture_output=True);self.assertEqual(child.returncode,code,child.stderr)
            self.assertEqual(read(j)[2]['state'],expected);self.assertIn('pending',TestGate(self.owner,cp).read())
            # Actual restarted process/store cannot turn unresolved checkpoint into clean response.
            with self.assertRaises(Denied):Witness(j).run(req(j,'READBACK'),'test-only',TestGate(self.owner,cp))
    def test_append_commit_before_reply_crash(self):
        t=self.t();self.call('PREPARE_PENDING',t);cp=self.root/'external.sqlite';payload={'db':str(self.j.path),'a':self.a,'s':self.s,'owner':self.owner,'cp':str(cp),'where':'after_commit','q':req(self.j,'COMPARE_APPEND',t)}
        child=subprocess.run([sys.executable,__file__,'--crash-child'],input=json.dumps(payload),text=True,capture_output=True);self.assertEqual(child.returncode,92,child.stderr);self.assertEqual(read(self.j)[2]['head'],t['next']);self.assertEqual(read(self.j)[2]['state'],'COMMITTED');self.assertIn('pending',TestGate(self.owner,cp).read())
        with self.assertRaises(Denied):Witness(self.j).run(req(self.j,'READBACK'),'test-only',TestGate(self.owner,cp))
    def test_restore_valid_old_prefix_denied_by_independent_checkpoint(self):
        cp=self.root/'external.sqlite';g=TestGate(self.owner,cp);backup=self.root/'old.sqlite'
        with contextlib.closing(self.j.connect()) as source,contextlib.closing(sqlite3.connect(backup)) as dest:source.backup(dest)
        self.w.run(req(self.j,'PREPARE_PENDING',self.t()),'test-only',g);old=Journal(backup,'witness',self.a,self.s)
        with self.assertRaises(Denied):Witness(old).run(req(old,'READBACK'),'test-only',g)
    def test_frozen_legacy_same_journal_and_history(self):
        t=self.t();self.call('PREPARE_PENDING',t);self.call('COMPARE_APPEND',t);self.call('FREEZE_UNKNOWN',t);old=read(self.j)[2];lt=make_legacy(self.j,old,self.owner)
        challenge={**{k:lt[k] for k in ('authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256')},'domain':'nexowire.lifecycle.legacy-terminal.mutation.v1','head':old['head'],'devices':[u()],'nonce':h(u())}
        ks={name:ed25519.Ed25519PrivateKey.generate() for name in ('directory','CORE_WRITER')};self.w.legacy_keys={n:k.public_key() for n,k in ks.items()};self.g.directory_registration={'directoryId':u(),'directoryGeneration':'5','restoreEpoch':u(),'registrationSha256':h('registered'),**self.owner}
        op=b64(b'x'*64)
        def envelope(name,action,payload,result):
            nonce=h(u());q={'domain':LEG,'action':action,'authorityId':self.a,'storeId':self.s,'nonce':nonce,'payload':payload};now=ms();raw=canonical({'domain':LEG,'action':action,'authorityId':self.a,'storeId':self.s,'nonce':nonce,'requestSha256':dh(q),'issuedMs':now,'expiresMs':now+4000,'result':{**result,'expiresMs':now+3000}});return {'payload':b64(raw),'signature':b64(ks[name].sign(raw))}
        proofs={'directory':envelope('directory','VERIFY_TERMINAL_MUTATION',{'challenge':challenge,'operatorEvidence':op},{'decision':'TERMINAL_MUTATION_ONLY','challengeSha256':dh(challenge),'devices':challenge['devices'],**self.g.directory_registration}),'observations':[envelope('CORE_WRITER','READ_ORIGINAL_FENCE',{'challenge':challenge,'writer':'CORE_WRITER','deviceId':challenge['devices'][0]},{'challengeSha256':dh(challenge),'writer':'CORE_WRITER','deviceId':challenge['devices'][0],'permanentlyFenced':True,'outcome':'NO_EFFECT','evidenceSha256':h('test-fence')})]};lt['evidenceSha256']=dh(proofs);lt['nextHash']=sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[lt[k] for k in LEG_BOUND]+[str(int(lt['previousSequence'])+1)]+[lt[k] for k in LEG_TAIL]).encode())
        prepare=leg(self.j,'PREPARE_FROZEN_TERMINAL',{'transition':lt,'challenge':challenge,'proofs':proofs,'operatorEvidence':b64(b'x'*64)})
        self.assertEqual(legacy_run(self.w,prepare,'test-only',self.g)['state'],'FROZEN_PENDING')
        with self.assertRaises(Denied):legacy_run(self.w,leg(self.j,'READ_FROZEN_TERMINAL_STATE',{}),'test-only',self.g)
        self.w=Witness(Journal(self.j.path,'witness',self.a,self.s));self.assertEqual(legacy_run(self.w,leg(self.j,'APPEND_FROZEN_TERMINAL',{'transition':lt}),'test-only',self.g)['state'],'FROZEN_APPENDED');self.assertEqual(read(self.j)[2]['state'],'FROZEN')
        q=leg(self.j,'READ_FROZEN_TERMINAL_HISTORY',{'local':old['head'],'kind':lt['kind'],'rowId':lt['rowId'],'operatorEvidence':b64(b'x'*64)})
        self.assertEqual(legacy_run(self.w,q,'test-only',self.g)['transition'],lt)
    def test_two_actual_sqlite_connections_one_pending_winner(self):
        t1,t2=self.t(),self.t();barrier=threading.Barrier(2);results=[];lock=threading.Lock()
        def attempt(t):
            barrier.wait()
            try:Witness(Journal(self.j.path,'witness',self.a,self.s)).run(req(self.j,'PREPARE_PENDING',t),'test-only',TestGate(self.owner));out='PENDING'
            except (Denied,sqlite3.Error):out='DENIED'
            with lock:results.append(out)
        threads=[threading.Thread(target=attempt,args=(t,)) for t in (t1,t2)]
        for x in threads:x.start()
        for x in threads:x.join(5);self.assertFalse(x.is_alive())
        self.assertEqual(sorted(results),['DENIED','PENDING']);self.assertEqual(read(self.j)[0],2)
    def test_signing_failure_does_not_undo_durable_prepare(self):
        c={'role':'witness','authorityId':self.a,'storeId':self.s,'databasePath':str(self.j.path),'principals':[{'certificateSha256':sha(b'fixture-client'),'notBeforeMs':ms()-100,'expiresMs':ms()+20000,'actions':['PREPARE_PENDING']} ]}
        k=ed25519.Ed25519PrivateKey.generate();self.g.key=ed25519.Ed25519PrivateKey.generate();app=Application(c,k.public_key(),None,self.g);t=self.t()
        with self.assertRaises(Exception):app.handle('/v1/lifecycle/transition',canonical(req(self.j,'PREPARE_PENDING',t)),b'fixture-client')
        self.assertEqual(read(self.j)[2]['state'],'PENDING');self.assertEqual(read(self.j)[2]['transition'],t)
    def test_wrong_scope_and_mutated_transition(self):
        t=self.t();t['scope']['storeId']=u()
        with self.assertRaises(Denied):self.call('PREPARE_PENDING',t)
        self.assertEqual(read(self.j)[0],1)
    def test_gate_failure_no_commit(self):
        class DenyGate:
            @contextlib.contextmanager
            def hold(self,*args):raise Denied('NO_PROVIDER');yield
        with self.assertRaises(Denied):self.w.run(req(self.j,'PREPARE_PENDING',self.t()),'test-only',DenyGate())
        self.assertEqual(read(self.j)[0],1)
    def test_registration_signed_cas_restart_replay_and_owner_epoch(self):
        j=Journal(self.root/'d.sqlite','directory',self.a,self.s);j.initialize({'registration':None,'registrationSha256':'0'*64});op=ed25519.Ed25519PrivateKey.generate();d=Directory(j,op.public_key());issuer=keypin(ed25519.Ed25519PrivateKey.generate());auth=keypin(ec.generate_private_key(ec.SECP256R1()));r={'authorityId':self.a,'storeId':self.s,**{k:u() for k in ('directoryId','restoreEpoch','deviceId','installationId','installationLineageId','enrollmentId')},**self.owner,'generation':'1','grantGeneration':1,'revokeEpoch':0,'issuerPublicKeyPem':issuer['publicKeyPem'],'issuerSpkiSha256':issuer['spkiSha256'],'authenticatorPublicKeyPem':auth['publicKeyPem'],'authenticatorSpkiSha256':auth['spkiSha256'],'rpId':'core.fixture.invalid','credentialId':'AA','windowsUserSid':'S-1-5-21-100-200-300-1001','previousRegistrationSha256':'0'*64,'issuedMs':ms(),'expiresMs':ms()+20000}
        def q(record,signer=op):
            raw=canonical(record);return {'authorityId':self.a,'storeId':self.s,'domain':REG,'action':'REGISTER','nonce':h(u()),'decision':{'payload':b64(raw),'signature':b64(signer.sign(REG.encode()+b'\0'+raw))}}
        first=q(r)
        with self.assertRaises(Exception):d.run(q(r,ed25519.Ed25519PrivateKey.generate()),'test-only',self.g)
        self.assertFalse(d.run(first,'test-only',self.g)['authorityGranted']);d=Directory(Journal(j.path,'directory',self.a,self.s),op.public_key())
        with self.assertRaises(Denied):d.run(first,'test-only',self.g)
        r2={**r,'generation':'2','previousRegistrationSha256':dh(r),'directoryHead':h('new'),'enrollmentId':u()}
        with self.assertRaises(Denied):d.run(q(r2),'test-only',self.g)
        r2['ownerEpoch']='3';self.assertFalse(d.run(q(r2),'test-only',self.g)['authorityGranted']);self.assertEqual(read(j)[2]['registration'],r2)
        self.assertIn('operatorDecision',read(j)[2])
    def test_mtls_wire_actual_socket_and_principal(self):
        # Test-only keys and certificates, never shipped; real TLS handshake.
        p=self.root;run=lambda *args:subprocess.run(['openssl',*args],cwd=p,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=NX test CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash')
        for side in ('server','client','other'):
            run('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side)
            (p/(side+'.ext')).write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' if side=='server' else 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid,issuer\nextendedKeyUsage=clientAuth\n');run('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext')
        signer=ed25519.Ed25519PrivateKey.generate();self.g.key=signer
        cert=x509.load_pem_x509_certificate((p/'client.pem').read_bytes());fp=sha(cert.public_bytes(serialization.Encoding.DER));c={'role':'witness','authorityId':self.a,'storeId':self.s,'databasePath':str(self.j.path),'principals':[{'certificateSha256':fp,'notBeforeMs':ms()-100,'expiresMs':ms()+20000,'actions':['READBACK']}],'tls':{'certificateFile':str(p/'server.pem'),'keyFile':str(p/'server.key'),'clientCaFile':str(p/'ca.pem')}}
        app=Application(c,signer.public_key(),None,self.g);server=Server(('127.0.0.1',0),app,tls_context(c));thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            def call(side,q,path='/v1/lifecycle/readback'):
                ctx=ssl.create_default_context(cafile=str(p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
                if side:ctx.load_cert_chain(str(p/(side+'.pem')),str(p/(side+'.key')))
                conn=http.client.HTTPSConnection('127.0.0.1',server.server_port,context=ctx,timeout=3)
                try:conn.request('POST',path,canonical(q),{'Content-Type':'application/json'});res=conn.getresponse();return res.status,res.read()
                finally:conn.close()
            q=req(self.j,'READBACK');status,raw=call('client',q);self.assertEqual(status,200);e=parse(raw);b=unb64(e['payload']);signer.public_key().verify(unb64(e['signature']),b);v=parse(b);self.assertEqual(v['requestSha256'],sha(canonical(q)));self.assertEqual(v['nonce'],q['nonce']);self.assertEqual(v['snapshot']['head'],read(self.j)[2]['head']);self.assertEqual(call('other',q)[0],503)
            self.assertEqual(call('client',req(self.j,'PREPARE_PENDING',self.t()),'/v1/lifecycle/transition')[0],503)
            with self.assertRaises((ssl.SSLError,ConnectionError,OSError)):call(None,q)
        finally:server.shutdown();server.server_close();thread.join()

if __name__=='__main__':
    if '--crash-child' in sys.argv:
        v=json.load(sys.stdin);j=Journal(v['db'],'witness',v['a'],v['s']);Witness(j).run(v['q'],'test-only',TestGate(v['owner'],v['cp'],v['where']));sys.exit(1)
    unittest.main(verbosity=2)
