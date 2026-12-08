"""Acceptance-only Linux fixture: real mTLS, files, flock, SQLite and signatures.
The LAB evidence codec and native adapter are NOT production enrollment.
The production observer must use existing evidence verifier and native host.
"""
import contextlib, datetime, fcntl, http.client, os, shutil, sqlite3, ssl, subprocess, tempfile, threading, unittest, uuid
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from provider import canonical, parse, sha, dh, ms, b64, unb64, need, Denied
from installer_correspondence_observer import *

def u():return str(uuid.uuid4())
def h(v):return sha(v.encode())
def envelope(key,v):
    raw=canonical(v);return canonical({'payload':b64(raw),'signature':b64(key.sign(raw))})
def verify_envelope(key,raw):
    e=parse(raw);need(exact(e,'payload signature'));v=unb64(e['payload']);key.verify(unb64(e['signature']),v);return parse(v)
def pin(k):return sha(k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
def pem(k):return k.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
def create_certs(root):
    now=datetime.datetime.now(datetime.timezone.utc);ca=rsa.generate_private_key(public_exponent=65537,key_size=2048);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'isolated LAB CA')]);base=x509.CertificateBuilder().issuer_name(name).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1))
    ca_cert=base.subject_name(name).public_key(ca.public_key()).serial_number(x509.random_serial_number()).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(ca.public_key()),critical=False).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True).sign(ca,hashes.SHA256());(root/'ca.pem').write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    for n in ('server','client','foreign'):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048);builder=base.subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,n)])).public_key(k.public_key()).serial_number(x509.random_serial_number()).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),critical=False).add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()),critical=False).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=True,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=False,decipher_only=False),critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if n=='server' else ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
        if n=='server':builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),critical=False)
        c=builder.sign(ca,hashes.SHA256());(root/(n+'.pem')).write_bytes(c.public_bytes(serialization.Encoding.PEM));(root/(n+'.key')).write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))

def snapshot(root):
    # LAB implementation of exact AI04 tree hash format, no claim Windows
    # verifier ran. Real schema/status/quick_check, actual bytes, WAL included.
    with contextlib.closing(sqlite3.connect((root/'idempotency-records.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
        need(db.execute('PRAGMA quick_check').fetchall()==[('ok',)] and db.execute("SELECT value FROM idempotency_meta WHERE key='schema_version'").fetchall()==[('1',)])
        rows=dict(db.execute('SELECT status,count(*) FROM idempotency_records GROUP BY status'));need(set(rows)<= {'succeeded','failed'})
    names=sorted(p.name for p in root.iterdir());need(set(names)-{'idempotency-records.sqlite-wal','idempotency-records.sqlite-shm'}=={'audit.jsonl','credentials.json','devices.json','idempotency-records.json','idempotency-records.sqlite'})
    files=[]
    for n in names:
        p=root/n;need(p.is_file() and not p.is_symlink() and p.stat().st_nlink==1)
        if n!='idempotency-records.sqlite-shm':
            raw=p.read_bytes();files.append((n,len(raw),sha(raw)))
    return sha(''.join(f'{n}\0{length}\0{digest}\n' for n,length,digest in files).encode()),sum(rows.values())

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certdir=tempfile.TemporaryDirectory();cls.certs=Path(cls.certdir.name);create_certs(cls.certs)
    @classmethod
    def tearDownClass(cls):cls.certdir.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.observerkey=ed25519.Ed25519PrivateKey.generate();self.ledgerkey=ed25519.Ed25519PrivateKey.generate();self.publisher=ed25519.Ed25519PrivateKey.generate();self.anchor_key=ed25519.Ed25519PrivateKey.generate();self.signs=0;self.measures=0;self.held_calls=0;self.hook=None;self.changed_session=False;self.cancel=False;self.fds=[];self.current=self.root/'current';self.saved=self.root/'preserved';self.current.mkdir()
        for n in ('audit.jsonl','credentials.json','devices.json','idempotency-records.json'):(self.current/n).write_bytes(b'{}\n')
        db=sqlite3.connect(self.current/'idempotency-records.sqlite');db.executescript("CREATE TABLE idempotency_meta(key TEXT PRIMARY KEY,value TEXT); INSERT INTO idempotency_meta VALUES('schema_version','1'); CREATE TABLE idempotency_records(id INTEGER PRIMARY KEY,status TEXT); INSERT INTO idempotency_records VALUES(1,'succeeded'),(2,'failed');");db.commit();db.close();shutil.copytree(self.current,self.saved)
        tree,n=snapshot(self.current);self.approved=tree;self.records=n;self.a,self.s,self.d=u(),u(),u();self.reg=h(u());self.file=h(u());self.attempt=u();self.nonce=h(u());self.policy=h('approved policy');self.release_authority=u();self.expiry=ms()+60000
        # Independently signed actual LAB release manifests and accepted anchor.
        self.old_manifest={'authorityId':self.release_authority,'sequence':8,'previousManifestSha256':h('older'),'contentSha256':h('rollback runtime')};self.new_manifest={'authorityId':self.release_authority,'sequence':9,'previousManifestSha256':dh(self.old_manifest),'contentSha256':h('target runtime')}
        self.anchor={'authorityId':self.release_authority,'publisherSpkiSha256':pin(self.publisher.public_key()),'acceptedSequence':8,'acceptedManifestSha256':dh(self.old_manifest)};self.anchorpath=self.root/'anchor';self.anchorpath.write_bytes(envelope(self.anchor_key,self.anchor))
        self.files=[]
        for i in range(13):
            p=self.root/f'artifact-{i}';p.write_bytes(f'artifact {i}'.encode());self.files.append(p)
        self.files[3].write_bytes(canonical(self.new_manifest));self.files[4].write_bytes(self.publisher.sign(self.files[3].read_bytes()));self.files[6].write_bytes(canonical(self.old_manifest));self.files[7].write_bytes(self.publisher.sign(self.files[6].read_bytes()));self.hashes=[sha(p.read_bytes()) for p in self.files];self.release=sha(b'nexowire.installer.release-set.v1\0'+b''.join(bytes.fromhex(x) for x in self.hashes))
        self.link={'authorityId':self.a,'storeId':self.s,'deviceId':self.d,'attemptId':self.attempt,'operationNonce':self.nonce,'registrationSha256':self.reg,'fileIdentitySha256':self.file,'sqliteBaselineSha256':tree,'approvedStateSha256':self.approved,'sqliteRecords':n}
        self.ledger=self.root/'original-ledger-evidence';self.ledger.write_bytes(envelope(self.ledgerkey,self.link));self.ledger_hash=sha(self.ledger.read_bytes());self.binding={'action':'update','attemptId':self.attempt,'operationNonce':self.nonce,'registrationSha256':self.reg,'fileIdentitySha256':self.file,'ledgerEvidenceSha256':self.ledger_hash,'policySha256':self.policy,'releaseSetSha256':self.release}
        intent=sha(b'nexowire.installer.original-intent.v1\0\x02'+self.attempt.encode()+b''.join(bytes.fromhex(self.binding[k]) for k in ('operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256')));self.scope={**{k:u() for k in ('tenantId','ownerAccountId','directoryId','installationLineageId','resourceId','restoreEpoch','bootId','sessionEpoch')},'ownerEpoch':'1','directoryGeneration':'1','generation':'1','directoryHead':h('directory head'),'authorityId':self.a,'storeId':self.s,'deviceId':self.d,'registrationSha256':self.reg,'fileIdentitySha256':self.file,'writer':'MANUAL','operationId':self.attempt,'operationNonce':self.nonce,'intentSha256':intent,'head':{'sequence':'17','hash':h('head')}}
        self.forward={'attemptId':self.attempt,'runtimeManifestSha256':dh(self.new_manifest),'expiresAtMs':self.expiry};self.forwardpath=self.root/'scheduled';self.forwardpath.write_bytes(envelope(self.ledgerkey,self.forward))
        self.prep=self.calculate_preparation(tree);self.enrolled={'scope':self.scope,'originalBinding':self.binding,'releaseFileSha256':self.hashes,'preparation':self.prep,'approvedStateSha256':self.approved,'sqliteRecords':self.records}
        self.server_cert=x509.load_pem_x509_certificate((self.certs/'server.pem').read_bytes());self.client_cert=x509.load_pem_x509_certificate((self.certs/'client.pem').read_bytes());self.peer=sha(self.client_cert.public_bytes(serialization.Encoding.DER));self.obs=InstallerCorrespondenceObserver(enrolled=self.enrolled,observer_public_key_pem=pem(self.observerkey.public_key()),observer_spki_sha256=pin(self.observerkey.public_key()),peer_certificate_sha256=self.peer,held_state=self.hold,sign_existing=self.sign)
    def tearDown(self):
        if hasattr(self,'server'):self.server.shutdown();self.server.server_close();self.thread.join(2)
        self.tmp.cleanup()
    def sign(self,raw):
        self.signs+=1
        if self.hook:self.hook('SIGN')
        return self.observerkey.sign(raw)
    def calculate_preparation(self,tree):
        # Read actual signed release chain/anchor; not caller digest projection.
        for i in (3,6):self.publisher.public_key().verify(self.files[i+1].read_bytes(),self.files[i].read_bytes())
        old=parse(self.files[6].read_bytes());new=parse(self.files[3].read_bytes());a=verify_envelope(self.anchor_key.public_key(),self.anchorpath.read_bytes());need(a==self.anchor and a['acceptedManifestSha256']==dh(old) and new['previousManifestSha256']==dh(old) and new['sequence']==old['sequence']+1 and new['authorityId']==old['authorityId']==a['authorityId'])
        f=verify_envelope(self.ledgerkey.public_key(),self.forwardpath.read_bytes());need(f['attemptId']==self.attempt and f['runtimeManifestSha256']==dh(new) and ms()<f['expiresAtMs'])
        rs=sha(b'nexowire.installer.release-set.v1\0'+b''.join(bytes.fromhex(sha(p.read_bytes())) for p in self.files))
        return {'status':'INSTALLER_PRODUCT_EVIDENCE_REVIEWED_STATUS_ONLY','attemptId':self.attempt,'intentSha256':self.scope['intentSha256'],'releaseSetSha256':rs,'policySha256':self.policy,'ledgerEvidenceSha256':sha(self.ledger.read_bytes()),'sqliteBaselineSha256':tree,'targetRuntimeManifestSha256':dh(new),'rollbackRuntimeManifestSha256':dh(old),'releaseAuthorityId':a['authorityId'],'releasePublisherSpkiSha256':a['publisherSpkiSha256'],'acceptedReleaseSequence':a['acceptedSequence'],'acceptedReleaseManifestSha256':a['acceptedManifestSha256'],'targetReleaseSequence':new['sequence'],'scheduledForwardSha256':sha(self.forwardpath.read_bytes()),'scheduledForwardExpiresAtMs':f['expiresAtMs'],**{k:False for k in FALSE_FIELDS}}
    def q(self):return {'domain':DOMAIN,'nonce':h(u()),'authorityId':self.a,'storeId':self.s,'deviceId':self.d,'operation':{k:self.scope[k] for k in OPERATION.split()},'originalBinding':dict(self.binding),'preparation':dict(self.prep),'approvedStateSha256':self.approved,'sqliteRecords':self.records}
    @contextlib.contextmanager
    def hold(self,rq,nonce,end):
        self.held_calls+=1;paths=[self.ledger,self.anchorpath,self.forwardpath,*self.files,*sorted(self.current.iterdir()),*sorted(self.saved.iterdir())];opened=[]
        try:
            for p in paths:
                fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);opened.append((p,fd));fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.fds=opened;session=h(u());outer=self
            def identity(p,fd):
                a=os.fstat(fd);b=p.stat();need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns));need(a.st_nlink==1);return [a.st_dev,a.st_ino,a.st_size,sha(os.pread(fd,a.st_size,0))]
            def live_values():
                all_ids=[]
                for p,fd in opened:
                    # Independent competing descriptor must be excluded by real lock.
                    test=os.open(p,os.O_RDONLY)
                    try:
                        try:fcntl.flock(test,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        except BlockingIOError:pass
                        else:raise Denied('LAB_LOCK_LOST')
                    finally:os.close(test)
                    all_ids.append(identity(p,fd))
                need(sorted(x.name for x in outer.current.iterdir())==sorted(p.name for p,_ in opened if p.parent==outer.current) and sorted(x.name for x in outer.saved.iterdir())==sorted(p.name for p,_ in opened if p.parent==outer.saved))
                return {'sessionBinding':h('wrong native session') if outer.changed_session else session,'fileIdentitySha256':outer.file,'heldArtifactsSha256':dh(all_ids[3:16]),'ledgerIdentitySha256':dh(all_ids[0]),'stateInventorySha256':dh(all_ids[16:]),'anchorReadbackSha256':sha(outer.anchorpath.read_bytes()),'fenceEvidenceSha256':dh(['LAB flock observations only',all_ids]),'releaseSetSha256':outer.release}
            class Held:
                ledger_fd=opened[0][1]
                def observe(self,stage,n,r):
                    need(n==nonce and r==rq)
                    if outer.hook:outer.hook(stage)
                    return {**live_values(),'scopeSha256':dh(outer.scope),'authorityId':outer.a,'storeId':outer.s,'deviceId':outer.d,'registrationSha256':outer.reg,'attemptId':outer.attempt,'nonce':n,'requestSha256':r,'stage':stage,'issuedMs':ms(),'expiresMs':ms()+2000,'effectAuthorized':False}
                def verify_ledger_evidence(self,raw):return verify_envelope(outer.ledgerkey.public_key(),raw)
                def measure(self,deadline):
                    outer.measures+=1;v=live_values();a,n=snapshot(outer.current);b,m=snapshot(outer.saved);need(a==b and n==m and a==outer.approved and n==outer.records);p=outer.calculate_preparation(a);return {'preparation':p,'sqliteBaselineSha256':a,'approvedStateSha256':a,'sqliteRecords':n,'stateInventorySha256':v['stateInventorySha256'],'anchorReadbackSha256':v['anchorReadbackSha256']}
            yield Held()
        finally:
            for p,fd in opened:os.close(fd)
            self.fds=[]
    def start_server(self):
        outer=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                if not dispatch_correspondence(self,outer.obs,lambda:outer.cancel):self.send_error(404)
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=tls.maximum_version=ssl.TLSVersion.TLSv1_3;tls.verify_mode=ssl.CERT_REQUIRED;tls.load_cert_chain(self.certs/'server.pem',self.certs/'server.key');tls.load_verify_locations(self.certs/'ca.pem');self.server.socket=tls.wrap_socket(self.server.socket,server_side=True);self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def call(self,q,cert='client'):
        if not hasattr(self,'server'):self.start_server()
        ctx=ssl.create_default_context(cafile=str(self.certs/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(self.certs/(cert+'.pem'),self.certs/(cert+'.key'))
        with contextlib.closing(http.client.HTTPSConnection('localhost',self.server.server_port,context=ctx,timeout=3)) as con:
            con.connect();need(pin(x509.load_der_x509_certificate(con.sock.getpeercert(binary_form=True)).public_key())==pin(self.server_cert.public_key()));con.request('POST',PATH,body=canonical(q),headers={'Content-Type':'application/json'});r=con.getresponse();return r.status,parse(r.read())
    def test_positive_actual_measurement_node_tls_and_signature(self):
        self.start_server();q=self.q();config={'endpoint':f'https://localhost:{self.server.server_port}{PATH}','ca':str(self.certs/'ca.pem'),'cert':str(self.certs/'client.pem'),'key':str(self.certs/'client.key'),'observerTlsSpkiSha256':pin(self.server_cert.public_key()),'observerPem':pem(self.observerkey.public_key()),'challenge':q}
        result=subprocess.run(['node',str(Path(__file__).with_name('test-correspondence-client.mjs'))],input=canonical(config),capture_output=True,timeout=8);self.assertEqual(result.returncode,0,result.stderr.decode());v=parse(result.stdout);self.assertEqual(v['observedLedgerEvidenceSha256'],self.ledger_hash);self.assertEqual(v['observedSqliteBaselineSha256'],self.approved);self.assertNotEqual(self.ledger_hash,self.approved);self.assertIs(v['effectAuthorized'],False);self.assertEqual(self.signs,1);self.assertEqual(self.measures,1)
    def test_foreign_principal_and_changed_attempt(self):
        q=self.q();self.assertEqual(self.call(q,'foreign')[0],403);q['operation']['operationId']=u();self.assertEqual(self.call(q)[0],403);self.assertEqual(self.held_calls,0);self.assertEqual(self.signs,0)
    def test_caller_echo_and_false_authority_denied(self):
        for k,val in [('ledgerEvidenceSha256',self.approved),('sqliteBaselineSha256',self.ledger_hash),('effectAuthorized',True),('acceptedReleaseSequence',9)]:
            q=self.q();q['preparation'][k]=val;self.assertEqual(self.call(q)[0],403)
        self.assertEqual(self.held_calls,0)
    def test_real_ledger_replacement_and_sqlite_drift(self):
        original=self.ledger.read_bytes();self.ledger.write_bytes(envelope(self.ledgerkey,{**self.link,'attemptId':u()}));self.assertEqual(self.call(self.q())[0],403);self.ledger.write_bytes(original)
        with contextlib.closing(sqlite3.connect(self.current/'idempotency-records.sqlite')) as db:
            db.execute("UPDATE idempotency_records SET status='succeeded' WHERE id=2");db.commit()
        self.assertEqual(self.call(self.q())[0],403);self.assertEqual(self.signs,0)
    def test_wrong_accepted_anchor_and_release_signature(self):
        original=self.anchorpath.read_bytes();self.anchorpath.write_bytes(envelope(self.anchor_key,{**self.anchor,'acceptedSequence':9}));self.assertEqual(self.call(self.q())[0],403);self.anchorpath.write_bytes(original);self.files[7].write_bytes(b'x'*64);self.assertEqual(self.call(self.q())[0],403);self.assertEqual(self.signs,0)
    def test_actual_held_lock_loss_and_cancel(self):
        def lose(stage):
            if stage=='BEFORE_SIGN':fcntl.flock(self.fds[3][1],fcntl.LOCK_UN)
        self.hook=lose;self.assertEqual(self.call(self.q())[0],403);self.assertEqual(self.signs,0);self.hook=lambda stage:setattr(self,'cancel',True) if stage=='AFTER_MEASUREMENT' else None;self.assertEqual(self.call(self.q())[0],403);self.assertEqual(self.signs,0)
    def test_replay_and_after_sign_loss(self):
        q=self.q();self.assertEqual(self.call(q)[0],200);self.assertEqual(self.call(q)[0],403);self.assertEqual(self.signs,1)
        def lose(stage):
            if stage=='SIGN':fcntl.flock(self.fds[0][1],fcntl.LOCK_UN)
        self.hook=lose;self.assertEqual(self.call(self.q())[0],403);self.assertEqual(self.signs,2)
    def test_expiry_and_wrong_native_session(self):
        self.hook=lambda stage: setattr(self,'cancel',True) if stage=='BEFORE_SIGN' else None;self.cancel=True;self.assertEqual(self.call(self.q())[0],403);self.assertEqual(self.signs,0)
        self.cancel=False;self.hook=lambda stage:setattr(self,'changed_session',True) if stage=='AFTER_MEASUREMENT' else None;self.assertEqual(self.call(self.q())[0],403);self.assertEqual(self.signs,0);self.changed_session=False;self.hook=None;enrolled={**self.enrolled,'preparation':{**self.prep,'scheduledForwardExpiresAtMs':ms()-1}};self.obs=InstallerCorrespondenceObserver(enrolled=enrolled,observer_public_key_pem=pem(self.observerkey.public_key()),observer_spki_sha256=pin(self.observerkey.public_key()),peer_certificate_sha256=self.peer,held_state=self.hold,sign_existing=self.sign);q=self.q();q['preparation']=enrolled['preparation'];self.assertEqual(self.call(q)[0],403);self.assertEqual(self.signs,0)

if __name__=='__main__':unittest.main(verbosity=2)
