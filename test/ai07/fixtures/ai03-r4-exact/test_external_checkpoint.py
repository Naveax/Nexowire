"""Isolated tests: actual separate-process SQLite checkpoint + TLS1.3 mTLS.
Ephemeral policy and signer are TEST ONLY, not production consent/custody.
"""
import contextlib, multiprocessing as mp, os, shutil, ssl, subprocess, tempfile, threading, unittest
from pathlib import Path
CTX=mp.get_context('spawn')
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from provider import Journal, Witness, Directory, Denied, sha, need, dh, canonical, b64, ms, REG
from test_provider import u,h,state,read,make_t,req,keypin
from external_checkpoint import CheckpointStore,CheckpointServer,RemoteCheckpoint
from checkpoint_adapter import CustodyAdapter

class Policy:
    def __init__(self,tenant,owner,crash=None):self.tenant=tenant;self.owner=owner;self.crash=crash;self.key=ed25519.Ed25519PrivateKey.generate()
    def preflight(self,*args):
        # Fixture only. The actual preflight must be read-only.
        need(bool(self.tenant))
    @contextlib.contextmanager
    def hold(self,*args):
        class Evidence:pass
        e=Evidence();e.tenant_id=self.tenant;e.owner=self.owner
        if args[0]=='directory' and getattr(self,'witness',None) is not None:
            with contextlib.closing(self.witness.connect()) as db:
                n,d,state=self.witness.latest(db);prev=db.execute('SELECT previous FROM journal WHERE seq=?',(n,)).fetchone()[0]
            e.witness_journal_row={'sequence':str(n),'previous':prev,'digest':d,'state':state}
        yield e
    def sign(self,raw):
        if self.crash=='sign':os._exit(93)
        return self.key.sign(raw)

def child_server(pipe,root,allowed,drop_action=None):
    p=Path(root);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(p/'server.pem',p/'server.key');ctx.load_verify_locations(cafile=p/'ca.pem')
    class DropStore(CheckpointStore):
        def apply(self,q,principal):
            result=super().apply(q,principal)
            if q['action']==drop_action:os._exit(94)
            return result
    srv=CheckpointServer(('127.0.0.1',0),DropStore(p/'external.sqlite'),ctx,allowed);pipe.send(srv.server_port);pipe.close();srv.serve_forever()

def crash_provider(root,endpoint,pin,s,owner,t,where):
    p=Path(root);r=RemoteCheckpoint(endpoint,str(p/'ca.pem'),str(p/'client.pem'),str(p/'client.key'),pin)
    orig=r.call
    def call(act,*args,**kw):
        ans=orig(act,*args,**kw)
        if act==where:os._exit(91)
        return ans
    r.call=call
    gate=CustodyAdapter(r,s,Policy(s['tenantId'],owner));j=Journal(p/'local.sqlite','witness',s['authorityId'],s['storeId'])
    Witness(j).run(req(j,'PREPARE_PENDING',t),'test',gate)

class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certs=tempfile.TemporaryDirectory();p=Path(cls.certs.name)
        def run(*args):subprocess.run(['openssl',*args],cwd=p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=AI03 R3 Test CA','-addext','keyUsage=critical,keyCertSign,cRLSign')
        for side in ('server','client','foreign'):
            run('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side)
            (p/(side+'.ext')).write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\nextendedKeyUsage='+('serverAuth\nsubjectAltName=IP:127.0.0.1\n' if side=='server' else 'clientAuth\n'))
            run('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext')
        cert=x509.load_pem_x509_certificate((p/'server.pem').read_bytes());cls.pin=sha(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo));cls.fp=sha(x509.load_pem_x509_certificate((p/'client.pem').read_bytes()).public_bytes(serialization.Encoding.DER))
    @classmethod
    def tearDownClass(cls):cls.certs.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.p=Path(self.tmp.name)
        for x in Path(self.certs.name).glob('*.pem'):shutil.copyfile(x,self.p/x.name)
        for x in Path(self.certs.name).glob('*.key'):shutil.copyfile(x,self.p/x.name)
        self.s={k:u() for k in ('tenantId','authorityId','storeId','deviceId','installationLineageId')};self.owner={'ownerAccountId':u(),'ownerEpoch':'1','directoryHead':h('dir')}
        self.j=Journal(self.p/'local.sqlite','witness',self.s['authorityId'],self.s['storeId']);self.j.initialize(state(self.owner));self.w=Witness(self.j)
        self.old=self.checkpoint();self.store=CheckpointStore(self.p/'external.sqlite');self.store.create();self.store.enroll(self.s,'witness',self.old)
        self.dj=Journal(self.p/'directory.sqlite','directory',self.j.a,self.j.s);self.dj.initialize({'registration':None,'registrationSha256':'0'*64});n,d,_=read(self.dj);self.dircp={'sequence':str(n),'hash':d};self.store.enroll(self.s,'directory',self.dircp)
        self.s2={**self.s,'deviceId':u(),'installationLineageId':u()}
        self.allowed={self.fp:[(self.s,'witness'),(self.s,'directory'),(self.s2,'witness')]};self.proc=None;self.start()
    def start(self,drop_action=None):
        a,b=CTX.Pipe(False);self.proc=CTX.Process(target=child_server,args=(b,str(self.p),self.allowed,drop_action),daemon=True);self.proc.start();b.close();self.assertTrue(a.poll(5));port=a.recv();a.close();self.endpoint=f'https://127.0.0.1:{port}/v1/checkpoint';self.r=self.remote()
    def stop(self):
        if self.proc is not None:self.proc.terminate();self.proc.join(5);self.proc=None
    def tearDown(self):self.stop();self.tmp.cleanup()
    def remote(self,side='client',pin=None):return RemoteCheckpoint(self.endpoint,str(self.p/'ca.pem'),str(self.p/(side+'.pem')),str(self.p/(side+'.key')),pin or self.pin)
    def checkpoint(self):n,d,_=read(self.j);return {'sequence':str(n),'hash':d}
    def call(self,act,cp=None,token=None,s=None,role='witness'):return self.r.call(act,s or self.s,role,cp or (self.dircp if role=='directory' else self.old),token)
    def new(self):return {'sequence':'2','hash':h('new')}
    def t(self):
        t=make_t(self.j.a,self.j.s,read(self.j)[2],self.owner);t['scope'].update(deviceId=self.s['deviceId'],installationLineageId=self.s['installationLineageId']);prev=t['previous'];n=t['next']['sequence'];t['next']['hash']=dh(['nexowire.lifecycle.transition.v1',prev['sequence'],prev['hash'],n,[t['kind'],t['scope'],t['leaseId']]]);return t
    def gate(self,tenant=None):
        p=Policy(tenant or self.s['tenantId'],self.owner);p.witness=self.j
        return CustodyAdapter(self.r,self.s,p)
    def test_real_r2_commit_restart_stale_restore(self):
        backup=self.p/'before.sqlite';shutil.copyfile(self.j.path,backup);t=self.t();g=self.gate()
        result=self.w.run(req(self.j,'PREPARE_PENDING',t),'test',g,lambda x:(g.sign(b'response'),x)[1]);self.assertEqual(result['snapshot']['state'],'PENDING')
        self.stop();self.start();self.w.run(req(self.j,'COMPARE_APPEND',t),'test',self.gate());self.assertEqual(read(self.j)[2]['state'],'COMMITTED')
        oldj=Journal(backup,'witness',self.j.a,self.j.s)
        with self.assertRaises(Denied):Witness(oldj).run(req(oldj,'READBACK'),'test',self.gate())
    def test_same_authority_directory_witness_and_second_device_excluded(self):
        token=self.call('ACQUIRE')
        for s,role in ((self.s,'directory'),(self.s2,'witness')):
            with self.assertRaises(Denied):self.call('ACQUIRE',s=s,role=role)
        self.call('CONFIRM',token=token);self.call('RELEASE',token=token)
        with self.assertRaises(Denied):self.call('ACQUIRE',s=self.s2)
        with self.assertRaises(Exception):self.store.enroll(self.s2,'witness',self.old)
    def test_real_signed_directory_rotation_serialized_with_witness(self):
        op=ed25519.Ed25519PrivateKey.generate();d=Directory(self.dj,op.public_key());issuer=keypin(ed25519.Ed25519PrivateKey.generate());auth=keypin(ec.generate_private_key(ec.SECP256R1()))
        r={**{k:self.s[k] for k in ('authorityId','storeId','deviceId','installationLineageId')},**{k:u() for k in ('directoryId','restoreEpoch','installationId','enrollmentId')},**self.owner,'generation':'1','grantGeneration':1,'revokeEpoch':0,'issuerPublicKeyPem':issuer['publicKeyPem'],'issuerSpkiSha256':issuer['spkiSha256'],'authenticatorPublicKeyPem':auth['publicKeyPem'],'authenticatorSpkiSha256':auth['spkiSha256'],'rpId':'core.fixture.invalid','credentialId':'AA','windowsUserSid':'S-1-5-21-100-200-300-1001','previousRegistrationSha256':'0'*64,'issuedMs':ms(),'expiresMs':ms()+20000}
        def q(r):
            raw=canonical(r);return {'authorityId':self.j.a,'storeId':self.j.s,'domain':REG,'action':'REGISTER','nonce':h(u()),'decision':{'payload':b64(raw),'signature':b64(op.sign(REG.encode()+b'\0'+raw))}}
        self.assertFalse(d.run(q(r),'test',self.gate())['authorityGranted']);n,hh,_=read(self.dj);self.dircp={'sequence':str(n),'hash':hh}
        rotate={**r,'generation':'2','ownerEpoch':'2','ownerAccountId':u(),'directoryHead':h('rotated'),'previousRegistrationSha256':dh(r),'issuedMs':ms(),'expiresMs':ms()+20000}
        t=self.t();token=self.call('ACQUIRE')
        with self.assertRaises(Denied):d.run(q(rotate),'test',self.gate())
        self.assertEqual(read(self.dj)[2]['registration'],r)
        self.call('CONFIRM',token=token);self.call('RELEASE',token=token)
        self.assertFalse(d.run(q(rotate),'test',self.gate())['authorityGranted']);self.assertEqual(read(self.dj)[2]['registration'],rotate)
        current={k:rotate[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')}
        # Policy current owner fixture is advanced only after actual directory commit.
        g=CustodyAdapter(self.r,self.s,Policy(self.s['tenantId'],current))
        with self.assertRaises(Denied):self.w.run(req(self.j,'PREPARE_PENDING',t),'test',g)
        self.assertEqual(self.checkpoint(),self.old)
    def test_concurrent_single_winner(self):
        results=[];barrier=threading.Barrier(2)
        def worker():
            barrier.wait()
            try:results.append(self.call('ACQUIRE'))
            except Denied:results.append(None)
        a,b=threading.Thread(target=worker),threading.Thread(target=worker);a.start();b.start();a.join();b.join();self.assertEqual(sum(x is not None for x in results),1)
    def test_foreign_tenant_device_lineage_and_store(self):
        for k in ('tenantId','deviceId','installationLineageId','authorityId','storeId'):
            with self.assertRaises(Denied):self.call('ACQUIRE',s={**self.s,k:u()})
        # Even an allowlisted certificate cannot provision a foreign tenant.
        with self.assertRaises(Denied):self.store.enroll({**self.s,'tenantId':u()},'directory',self.old)
    def test_direct_adapter_foreign_transition_rejected_before_acquire(self):
        t=make_t(self.j.a,self.j.s,read(self.j)[2],self.owner)
        with self.assertRaises(Denied):self.w.run(req(self.j,'PREPARE_PENDING',t),'test',self.gate())
        self.assertEqual(self.checkpoint(),self.old)
        self.assertTrue(self.call('ACQUIRE'))
    def test_unregistered_certificate_and_wrong_pin(self):
        for remote in (self.remote('foreign'),self.remote(pin=h('wrong'))):
            with self.assertRaises(Denied):remote.call('ACQUIRE',self.s,'witness',self.old)
        self.assertTrue(self.call('ACQUIRE'))
    def test_prepare_exact_monotonic_and_no_release(self):
        token=self.call('ACQUIRE');new=self.new()
        for v in (self.old,{'sequence':'3','hash':h('jump')}):
            with self.assertRaises(Denied):self.call('PREPARE',v,token)
        self.call('PREPARE',new,token)
        for act,v in (('PREPARE',new),('CONFIRM',self.old),('RELEASE',new)):
            with self.assertRaises(Denied):self.call(act,v,token)
        self.call('CONFIRM',new,token);self.call('RELEASE',new,token)
        with self.assertRaises(Denied):self.call('ACQUIRE')
        self.assertTrue(self.call('ACQUIRE',new))
    def test_foreign_token_role_and_replay(self):
        token=self.call('ACQUIRE');new=self.new()
        for kw in ({'token':h('fake')},{'token':token,'role':'directory'},{'token':token,'s':self.s2}):
            with self.assertRaises(Denied):self.call('PREPARE',new,**kw)
        self.call('PREPARE',new,token);self.call('CONFIRM',new,token)
        with self.assertRaises(Denied):self.call('CONFIRM',new,token)
        self.call('RELEASE',new,token)
        with self.assertRaises(Denied):self.call('RELEASE',new,token)
    def test_crash_after_external_prepare_before_local_commit(self):self.crash_case('PREPARE',False)
    def test_crash_after_local_commit_and_external_confirm(self):self.crash_case('CONFIRM',True)
    def crash_case(self,where,committed):
        p=CTX.Process(target=crash_provider,args=(str(self.p),self.endpoint,self.pin,self.s,self.owner,self.t(),where));p.start();p.join(10);self.assertEqual(p.exitcode,91)
        self.assertEqual(self.checkpoint()!=self.old,committed);self.stop();self.start()
        with self.assertRaises(Denied):self.call('ACQUIRE',self.checkpoint())
        with self.assertRaises(Denied):self.call('ACQUIRE',role='directory')
    def test_lost_remote_prepare_response_durable_hold(self):
        g=self.gate();original=self.r.call
        def drop(act,*args,**kw):
            val=original(act,*args,**kw)
            if act=='PREPARE':raise OSError('simulated loss after real remote commit')
            return val
        self.r.call=drop
        with self.assertRaises(OSError):self.w.run(req(self.j,'PREPARE_PENDING',self.t()),'test',g)
        self.assertEqual(self.checkpoint(),self.old);self.stop();self.start()
        with self.assertRaises(Denied):self.call('ACQUIRE')
    def test_actual_socket_loss_after_external_prepare_commit(self):
        import http.client
        self.stop();self.start('PREPARE')
        with self.assertRaises((OSError,http.client.RemoteDisconnected)):
            self.w.run(req(self.j,'PREPARE_PENDING',self.t()),'test',self.gate())
        self.proc.join(5);self.assertEqual(self.proc.exitcode,94);self.assertEqual(self.checkpoint(),self.old)
        self.stop();self.start()
        with self.assertRaises(Denied):self.call('ACQUIRE')
        with self.store.txn() as db:
            self.assertEqual(db.execute('SELECT pending_seq FROM checkpoint WHERE role=? AND device=?',('witness',self.s['deviceId'])).fetchone(),(2,))
    def test_actual_socket_loss_after_external_confirmation(self):
        import http.client
        self.stop();self.start('CONFIRM')
        with self.assertRaises((OSError,http.client.RemoteDisconnected)):
            self.w.run(req(self.j,'PREPARE_PENDING',self.t()),'test',self.gate())
        self.proc.join(5);self.assertEqual(self.proc.exitcode,94);self.assertNotEqual(self.checkpoint(),self.old)
        self.stop();self.start()
        with self.assertRaises(Denied):self.call('ACQUIRE',self.checkpoint())
        with self.store.txn() as db:
            self.assertEqual(db.execute('SELECT seq,pending_seq FROM checkpoint WHERE role=? AND device=?',('witness',self.s['deviceId'])).fetchone(),(2,None))
    def test_wrong_policy_tenant_never_commits(self):
        with self.assertRaises(Denied):self.w.run(req(self.j,'PREPARE_PENDING',self.t()),'test',self.gate(u()))
        self.assertEqual(self.checkpoint(),self.old)
        self.assertTrue(self.call('ACQUIRE'))
    def test_sign_only_inside_confirmed_hold(self):
        g=self.gate()
        with self.assertRaises(Denied):g.sign(b'x')
        def finalize(result):
            with self.assertRaises(Denied):self.call('ACQUIRE',role='directory')
            return g.sign(b'x')
        self.assertEqual(len(self.w.run(req(self.j,'READBACK'),'test',g,finalize)),64)
        with self.assertRaises(Denied):g.sign(b'x')
        self.assertTrue(self.call('ACQUIRE',role='directory'))
    def test_no_auto_initialization_or_reenrollment(self):
        with self.assertRaises(FileExistsError):self.store.create()
        with self.assertRaises(Exception):self.store.enroll(self.s,'witness',self.new())
        with self.assertRaises(Denied):
            with CheckpointStore(self.p/'missing.sqlite').txn():pass
        self.assertFalse((self.p/'missing.sqlite').exists())

if __name__=='__main__':unittest.main(verbosity=2)
