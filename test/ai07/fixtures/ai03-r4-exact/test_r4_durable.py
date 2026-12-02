"""Real SQLite/CAS and loopback mTLS ACK transport; all evidence is lab-only."""
import contextlib,subprocess,ssl,threading,unittest,socket,sqlite3
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from provider import *
from binding import *
from checkpoint_adapter import CustodyAdapter
from checkpoint_recovery import recover_exact,DOMAIN as RECOVERY
from durable_operations import WRITER,ISSUE,ACK_DOMAIN,WRITER_EVIDENCE,ACK_EVIDENCE,WRITERS
from test_external_checkpoint import Policy
from test_r4_runtime import RuntimeTests
from test_provider import u,h,keypin,read,req
from serve import Application

class DurableTests(RuntimeTests):
    def setUp(self):
        super().setUp();self.writerkeys={w:ed25519.Ed25519PrivateKey.generate() for w in WRITERS};self.ackevkey=ed25519.Ed25519PrivateKey.generate();self.witnesskey=ed25519.Ed25519PrivateKey.generate();self.nativefile=h('LAB file identity');self.sign_calls=0;self.lose=False;self.no_evidence=False;self.sign_error=None;self.ack_evidence_lifetime=4000
        def run(*args):subprocess.run(['openssl',*args],cwd=self.p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        run('req','-newkey','rsa:2048','-nodes','-keyout','ackserver.key','-out','ackserver.csr','-subj','/CN=ackserver');run('x509','-req','-in','ackserver.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out','ackserver.pem','-days','1','-extfile',str(Path(self.certs.name)/'server.ext'))
        cert=x509.load_pem_x509_certificate((self.p/'ackserver.pem').read_bytes());self.ackpin=sha(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo));outer=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                try:
                    need(self.path=='/v1/lifecycle/sign-reserved-ack');need(sha(self.connection.getpeercert(binary_form=True))==outer.fp);q=parse(self.rfile.read(int(self.headers['Content-Length'])));v=q['payload'];outer.sign_calls+=1
                    n,d,w=read(outer.j);need(w['ackIssuance']==v['issuance'] and w['ackIssuance']['ackSha256']==dh(v['ack']))
                    with outer.store.txn() as db:
                        need(db.execute("SELECT seq,hash,pending_seq FROM checkpoint WHERE role='witness'").fetchone()==(n,d,None));need(db.execute('SELECT confirmed FROM authority').fetchone()==(1,))
                    out=canonical(outer.env(v['ack'],outer.ackkey))
                    if outer.lose:self.connection.shutdown(socket.SHUT_RDWR);return
                    self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(out)));self.end_headers();self.wfile.write(out)
                except Exception as e:
                    outer.sign_error=str(e);self.send_response(503);self.end_headers()
        self.ackserver=ThreadingHTTPServer(('127.0.0.1',0),Handler);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'ackserver.pem',self.p/'ackserver.key');ctx.load_verify_locations(cafile=self.p/'ca.pem');self.ackserver.socket=ctx.wrap_socket(self.ackserver.socket,server_side=True);self.ackthread=threading.Thread(target=self.ackserver.serve_forever,daemon=True);self.ackthread.start()
        self.c={'role':'witness','authorityId':self.j.a,'storeId':self.j.s,'databasePath':str(self.j.path),'instanceScope':{k:self.s[k] for k in INSTANCE_FIELDS},'originalAuthorizationSigner':keypin(self.issuer),'signer':keypin(self.witnesskey),'tls':{'serverSpkiSha256':self.pin},'legacyProofKeys':{},'durableOperations':{'directoryOperatorKey':keypin(self.operator),'writerKeys':{w:keypin(k) for w,k in self.writerkeys.items()},'ackEvidenceKey':keypin(self.ackevkey),'ackSigner':{**keypin(self.ackkey),'endpoint':f'https://127.0.0.1:{self.ackserver.server_port}/v1/lifecycle/sign-reserved-ack','caFile':str(self.p/'ca.pem'),'certificateFile':str(self.p/'client.pem'),'keyFile':str(self.p/'client.key'),'serverSpkiSha256':self.ackpin}},'principals':[{'certificateSha256':sha(b'lab principal'),'notBeforeMs':ms()-100,'expiresMs':ms()+30000,'actions':['RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER','ISSUE_COMMITTED_ACK']}]}
        self.g=self.durable_gate();self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g)
    def tearDown(self):
        if getattr(self,'ackserver',None):self.ackserver.shutdown();self.ackserver.server_close();self.ackthread.join(2)
        super().tearDown()
    def durable_gate(self):
        outer=self
        class P(Policy):
            @contextlib.contextmanager
            def hold(self,*args):
                class E:pass
                e=E();e.tenant_id=outer.s['tenantId'];e.owner=outer.owner;e.runtime_registration=outer.rr;e.original_authorization=outer.raw;e.enrolled_file_identity_sha256=outer.nativefile
                with contextlib.closing(outer.dj.connect()) as db:
                    n,d,x=outer.dj.latest(db);prev=db.execute('SELECT previous FROM journal WHERE seq=?',(n,)).fetchone()[0]
                e.directory_journal_row={'sequence':str(n),'previous':prev,'digest':d,'state':x};e.directory_registration=outer.rr;q=args[5];act=q['action']
                if act=='READ_PENDING_TERMINAL_CLAIM' and callable(getattr(outer,'pending_mapping',None)):e.pending_job_mapping=outer.pending_mapping(q['payload']['challenge'])
                if not outer.no_evidence and act in ('RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER'):
                    p=q['payload'];v=p['scope'];base={'domain':WRITER_EVIDENCE,'decision':'RESERVE_HELD_WRITER' if act=='RESERVE_ORDINARY_WRITER' else 'SETTLE_HELD_WRITER','scopeSha256':dh(v),'nonce':q['nonce'],'requestSha256':dh(q),'issuedMs':ms(),'expiresMs':ms()+4000}
                    if act=='SETTLE_ORDINARY_WRITER':base.update(reservationSha256=p['reservationSha256'],outcome=p['outcome'],terminalEvidenceSha256=p['terminalEvidenceSha256'])
                    e.ordinary_writer_evidence=outer.env(base,outer.writerkeys[v['writer']])
                if not outer.no_evidence and act=='ISSUE_COMMITTED_ACK':
                    p=q['payload'];base={'domain':ACK_EVIDENCE,'decision':'EXACT_CONSUME_COMMITTED_AND_FENCE_HELD','tenantId':outer.s['tenantId'],'consumeSha256':transition(p['transition'],outer.j.a,outer.j.s),'ackSha256':dh(p['ack']),'nonce':q['nonce'],'requestSha256':dh(q),'registrationSha256':outer.rr['registrationSha256'],'pgCommitSha256':h('LAB PG attestation not PG execution'),'nativeFenceSha256':h('LAB native fence'),'originalConsentSha256':h('LAB original consent'),'issuedMs':ms(),'expiresMs':ms()+outer.ack_evidence_lifetime};e.ack_commit_evidence=outer.env(base,outer.ackevkey)
                yield e
            def sign(self,raw):return outer.witnesskey.sign(raw)
        return BoundGate(CustodyAdapter(self.r,self.s,P(self.s['tenantId'],self.owner)),self.c['instanceScope'],self.c['originalAuthorizationSigner'])
    def rpc_d(self,act,p):
        domain=ISSUE if act=='ISSUE_COMMITTED_ACK' else WRITER;path='/v1/lifecycle/ack-issuance' if domain==ISSUE else '/v1/lifecycle/ordinary-writer';q={'domain':domain,'action':act,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p};env=parse(self.app0.handle(path,canonical(q),b'lab principal'));raw=unb64(env['payload']);self.witnesskey.public_key().verify(unb64(env['signature']),raw);return parse(raw)['result']
    def ws(self):
        fields='authorityId storeId ownerAccountId ownerEpoch directoryHead directoryId directoryGeneration restoreEpoch registrationSha256 deviceId installationLineageId resourceId bootId sessionEpoch generation'.split();return {**{k:self.rr[k] for k in fields},'tenantId':self.s['tenantId'],'fileIdentitySha256':self.nativefile,'writer':'CORE_WRITER','operationId':u(),'operationNonce':h(u()),'intentSha256':h(u()),'head':self.whead}
    def consume(self):
        t={'kind':'CONSUME','scope':self.sc,'leaseId':u(),'previous':self.whead};n=str(int(self.whead['sequence'])+1);t['next']={'sequence':n,'hash':dh(['nexowire.lifecycle.transition.v1',self.whead['sequence'],self.whead['hash'],n,[t['kind'],t['scope'],t['leaseId']]])};self.w.run(req(self.j,'PREPARE_PENDING',t),'lab',self.g);self.w.run(req(self.j,'COMPARE_APPEND',t),'lab',self.g);return t
    def make_ack(self,t):return {'domain':ACK_DOMAIN,'scope':t['scope'],'leaseId':t['leaseId'],'head':t['next'],'state':'CONSUMED','issuedMs':ms(),'expiresMs':ms()+3500}
    def recover(self):
        with self.store.txn() as db:a=db.execute('SELECT token,holder,confirmed FROM authority').fetchone();r=db.execute("SELECT seq,hash,pending_seq,pending_hash FROM checkpoint WHERE role='witness'").fetchone()
        n,d,_=read(self.j);cp={'sequence':str(n),'hash':d};k=ed25519.Ed25519PrivateKey.generate();q={'domain':RECOVERY,'scope':self.s,'role':'witness','holdTokenSha256':sha(a[0].encode()),'holderSha256':a[1],'confirmed':bool(a[2]),'committed':{'sequence':str(r[0]),'hash':r[1]},'pending':None if r[2] is None else {'sequence':str(r[2]),'hash':r[3]},'observed':cp,'quiescenceSha256':h('LAB quiescence'),'issuedMs':ms(),'expiresMs':ms()+10000,'decision':'RECOVER_CHECKPOINT_ONLY'};raw=canonical(q);recover_exact(self.store,self.j,{'payload':b64(raw),'signature':b64(k.sign(RECOVERY.encode()+b'\0'+raw))},keypin(k))
    def test_durable_writer_reserve_settle_replay(self):
        v=self.ws();r=self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':v});self.assertFalse(r['effectAuthorized']);self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING');
        with self.assertRaises(Denied):self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':self.ws()})
        with self.assertRaises(Denied):self.consume()
        with self.assertRaises(Denied):self.rpc_d('SETTLE_ORDINARY_WRITER',{'scope':v,'reservationSha256':h('wrong'),'outcome':'APPLIED','terminalEvidenceSha256':h('proof')})
        self.assertEqual(self.rpc_d('SETTLE_ORDINARY_WRITER',{'scope':v,'reservationSha256':r['reservationSha256'],'outcome':'APPLIED','terminalEvidenceSha256':h('proof')})['status'],'SETTLED')
        with self.assertRaises(Denied):self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':v})
        self.assertEqual(self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':self.ws()})['status'],'PENDING')
    def test_durable_writer_missing_and_foreign_evidence(self):
        v=self.ws();self.no_evidence=True
        with self.assertRaises(Denied):self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':v})
        self.no_evidence=False
        for k in ('tenantId','deviceId','installationLineageId','resourceId','fileIdentitySha256'):
            with self.assertRaises(Denied):self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':{**v,k:u()}})
        self.assertEqual(self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':v})['status'],'PENDING')
    def test_durable_concurrent_writer_and_directory_rotation(self):
        vals=[self.ws(),self.ws()];results=[];barrier=threading.Barrier(2)
        def worker(v):
            barrier.wait()
            try:results.append((v,self.rpc_d('RESERVE_ORDINARY_WRITER',{'scope':v})))
            except (Denied,sqlite3.OperationalError):pass
        threads=[threading.Thread(target=worker,args=(v,)) for v in vals]
        for t in threads:t.start()
        for t in threads:t.join(4)
        self.assertEqual(len(results),1);v,r=results[0];before=read(self.dj);reg=before[2]['registration'];new={**reg,'generation':'2','directoryHead':h('rotated'),'previousRegistrationSha256':dh(reg),'issuedMs':ms(),'expiresMs':ms()+20000};raw=canonical(new);decision={'payload':b64(raw),'signature':b64(self.operator.sign(REG.encode()+b'\0'+raw))};q={'authorityId':self.j.a,'storeId':self.j.s,'domain':REG,'action':'REGISTER','nonce':h(u()),'decision':decision}
        with self.assertRaises(Denied):Directory(self.dj,self.operator.public_key()).run(q,'lab',self.gate())
        self.assertEqual(read(self.dj),before)
        self.rpc_d('SETTLE_ORDINARY_WRITER',{'scope':v,'reservationSha256':r['reservationSha256'],'outcome':'NO_EFFECT','terminalEvidenceSha256':h('proof')})
        self.assertFalse(Directory(self.dj,self.operator.public_key()).run(q,'lab',self.gate())['authorityGranted'])
    def test_durable_ack_one_use_real_remote(self):
        t=self.consume();p={'transition':t,'ack':self.make_ack(t)};r=self.rpc_d('ISSUE_COMMITTED_ACK',p);self.assertEqual(r['status'],'ACK_ISSUED_ONCE');self.ackkey.public_key().verify(unb64(r['ack']['signature']),unb64(r['ack']['payload']));self.assertIsNone(self.sign_error);self.assertEqual(self.sign_calls,1)
        with self.assertRaises(Denied):self.rpc_d('ISSUE_COMMITTED_ACK',p)
        self.assertEqual(self.sign_calls,1)
    def test_durable_ack_lost_response_burned_after_recovery(self):
        t=self.consume();p={'transition':t,'ack':self.make_ack(t)};self.lose=True
        with self.assertRaises((OSError,Denied)):self.rpc_d('ISSUE_COMMITTED_ACK',p)
        self.assertEqual(self.sign_calls,1);self.assertIsNone(self.sign_error);self.assertEqual(read(self.j)[2]['ackIssuance']['consumeSha256'],transition(t,self.j.a,self.j.s))
        self.recover();self.lose=False;self.stop();self.start();self.g=self.durable_gate();self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g)
        with self.assertRaises(Denied):self.rpc_d('ISSUE_COMMITTED_ACK',{'transition':t,'ack':self.make_ack(t)})
        self.assertEqual(self.sign_calls,1)
    def test_durable_ack_cannot_outlive_commit_evidence(self):
        t=self.consume();self.ack_evidence_lifetime=500
        with self.assertRaises(Denied):self.rpc_d('ISSUE_COMMITTED_ACK',{'transition':t,'ack':self.make_ack(t)})
        self.assertIsNone(read(self.j)[2].get('ackIssuance'));self.assertEqual(self.sign_calls,0)
        self.ack_evidence_lifetime=4000;self.assertEqual(self.rpc_d('ISSUE_COMMITTED_ACK',{'transition':t,'ack':self.make_ack(t)})['status'],'ACK_ISSUED_ONCE')
    def test_durable_ack_missing_evidence_no_reservation(self):
        t=self.consume();self.no_evidence=True
        with self.assertRaises(Denied):self.rpc_d('ISSUE_COMMITTED_ACK',{'transition':t,'ack':self.make_ack(t)})
        self.assertIsNone(read(self.j)[2].get('ackIssuance'));self.assertEqual(self.sign_calls,0)
        self.no_evidence=False;self.assertEqual(self.rpc_d('ISSUE_COMMITTED_ACK',{'transition':t,'ack':self.make_ack(t)})['status'],'ACK_ISSUED_ONCE')
if __name__=='__main__':
    suite=unittest.TestSuite(DurableTests(n) for n in dir(DurableTests) if n.startswith('test_durable_'));result=unittest.TextTestRunner(verbosity=2).run(suite);raise SystemExit(not result.wasSuccessful())
