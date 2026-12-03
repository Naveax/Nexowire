"""Actual two-hop TLS1.3 provider/native supervisor LAB integration.
The independent lab witness policy signs ordinary custody evidence only.
No product effect issuer, installation, physical reboot, or production keys.
"""
import contextlib,importlib.util,os,ssl,subprocess,sys,threading,unittest
from pathlib import Path
from cryptography import x509
from provider import canonical,dh,sha,need
from test_provider import read,keypin
from test_r4_durable import DurableTests
from serve import Application,Server,tls_context
from durable_operations import WRITER_EVIDENCE

REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('protected_supervisor_transport',REPO/'src/security/protected-supervisor-transport.py')
mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod;spec.loader.exec_module(mod)
WORKER=Path(os.environ['NX_WORKER']).resolve()
INSPECT=Path(os.environ['NX_INSPECT']).resolve()

class Cases(DurableTests):
    def setUp(self):
        super().setUp()
        self.sup=None;self.custody=None;self.provider=None;self.terminal=None
        self.c['principals']=[{'certificateSha256':self.fp,'notBeforeMs':mod.utc()-100,'expiresMs':mod.utc()+120000,
            'actions':[mod.RESERVE,mod.SETTLE]}]
        self.c['tls']={'certificateFile':str(self.p/'server.pem'),'keyFile':str(self.p/'server.key'),
            'clientCaFile':str(self.p/'ca.pem'),'serverSpkiSha256':self.pin}
        def openssl(*args):
            subprocess.run(['openssl',*args],cwd=self.p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for name,ext in [('observer','client.ext'),('supervisor','server.ext')]:
            openssl('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name)
            openssl('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial',
                '-out',name+'.pem','-days','1','-extfile',str(Path(self.certs.name)/ext))
        self.observerfp=sha(ssl.PEM_cert_to_DER_cert((self.p/'observer.pem').read_text()))
        self.supervisorpin=mod.spki(ssl.PEM_cert_to_DER_cert((self.p/'supervisor.pem').read_text()))
        self.desc=self.p/'enrolled.bin';self.desc.write_bytes(b'disposable supervisor enrollment')
        acl=subprocess.run(['icacls',str(self.desc),'/setowner','*S-1-5-32-544'],capture_output=True,text=True)
        self.assertEqual(acl.returncode,0,acl.stdout+acl.stderr)
        acl=subprocess.run(['icacls',str(self.desc),'/inheritance:r','/grant:r','*S-1-5-32-544:F','*S-1-5-18:F'],capture_output=True,text=True)
        self.assertEqual(acl.returncode,0,acl.stdout+acl.stderr)
        self.descsha=sha(self.desc.read_bytes())
        self.vol,self.fid=subprocess.check_output([str(INSPECT),'--identity',str(self.desc),self.descsha],text=True,timeout=5).strip().split()
        self.nativefile=dh({'domain':'nexowire.lab.ntfs-descriptor.v1','volumeSerialHex':self.vol,'fileIdHex':self.fid,'descriptorSha256':self.descsha})
        self.provider=Server(('127.0.0.1',0),self.app0,tls_context(self.c))
        self.providerthread=threading.Thread(target=self.provider.serve_forever,daemon=True);self.providerthread.start()
        self.ep=f'https://127.0.0.1:{self.provider.server_port}/v1/lifecycle/ordinary-writer'
    def client(self,name):
        c=ssl.create_default_context(cafile=str(self.p/'ca.pem'));c.minimum_version=c.maximum_version=ssl.TLSVersion.TLSv1_3
        c.load_cert_chain(self.p/(name+'.pem'),self.p/(name+'.key'));return c
    def open_scope(self,role='MANUAL'):
        v={**self.ws(),'writer':role};stable={k:z for k,z in v.items() if k not in ('writer','operationId','operationNonce','intentSha256','head')}
        kp=keypin(self.witnesskey)
        e=mod.Enrollment(self.desc.resolve(),self.descsha,self.vol,self.fid,canonical(stable),self.fp,self.observerfp,WORKER,
            sha(WORKER.read_bytes()),kp['publicKeyPem'].encode(),kp['spkiSha256'])
        self.sup=mod.Supervisor(e,v)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'supervisor.pem',self.p/'supervisor.key')
        ctx.load_verify_locations(cafile=self.p/'ca.pem')
        self.custody=mod.CustodyServer(('127.0.0.1',0),ctx,self.sup)
        self.ct=threading.Thread(target=self.custody.serve_forever,daemon=True);self.ct.start()
        self.custody_ep=f'https://127.0.0.1:{self.custody.server_port}{mod.PATH}'
        self.remote=mod.RemoteWriterBoundary(self.custody_ep,self.client('observer'),self.supervisorpin,self.nativefile,self.fp)
        policy=self.g.upstream.policy;policy.writer_boundary=self.remote.writer_boundary
        original=policy.hold;owner=self
        @contextlib.contextmanager
        def hold(*args):
            q=args[5];p=q['payload'];owner.sup.check(p['scope'])
            if q['action']==mod.SETTLE:
                # Independently enrolled lab signer will only attest the
                # no-effect operation (the service has no effect path).
                need(owner.terminal is not None and p['outcome']=='NO_EFFECT' and
                     p['terminalEvidenceSha256']==dh(owner.terminal))
            with original(*args) as e:yield e
        policy.hold=hold
        return v
    def tearDown(self):
        if getattr(self,'sup',None):self.sup.cancel()
        if getattr(self,'custody',None):self.custody.shutdown();self.custody.server_close();self.ct.join(3)
        if getattr(self,'provider',None):self.provider.shutdown();self.provider.server_close();self.providerthread.join(3)
        super().tearDown()
    def reserve(self):
        return self.sup.submit(self.ep,self.client('client'),self.pin,mod.RESERVE)
    def test_real_transport_reserve_settle(self):
        v=self.open_scope();r=self.reserve();self.assertEqual(r,{'status':'PENDING','reservationSha256':dh(v),'effectAuthorized':False})
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
        self.assertEqual(subprocess.run([str(INSPECT),'--compete',str(self.desc)],timeout=5).returncode,2)
        self.terminal={'domain':'nexowire.lab.native-no-effect.v1','scopeSha256':dh(v),'outcome':'NO_EFFECT'}
        result=self.sup.submit(self.ep,self.client('client'),self.pin,mod.SETTLE,{'reservationSha256':dh(v),
            'outcome':'NO_EFFECT','terminalEvidenceSha256':dh(self.terminal)})
        self.assertEqual(result,{'status':'SETTLED','reservationSha256':dh(v),'effectAuthorized':False})
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['terminalEvidenceSha256'],dh(self.terminal))
        self.sup.close()
        self.assertEqual(subprocess.run([str(INSPECT),'--compete',str(self.desc)],timeout=5).returncode,0)
        print('NX_SUPERVISOR_TLS actual_two_hop_reservation_and_signed_terminal_NO_EFFECT PASS',flush=True)
    def test_real_foreign_peer(self):
        v=self.open_scope();q={'domain':mod.DOMAIN,'action':mod.RESERVE,'authorityId':self.j.a,'storeId':self.j.s,'nonce':'1'*64,'payload':{'scope':v}}
        foreign=mod.RemoteWriterBoundary(self.custody_ep,self.client('client'),self.supervisorpin,self.nativefile,self.fp)
        with self.assertRaises(mod.CustodyDenied):foreign._call(q,self.fp,'BEGIN',None)
        self.assertEqual(self.sup.state,'HELD');self.assertEqual(self.reserve()['status'],'PENDING')
        print('NX_SUPERVISOR_TLS foreign_CA_valid_peer_denied_legitimate_reserve_succeeds PASS',flush=True)
    def test_real_cancel_and_custody_loss(self):
        v=self.open_scope();before=read(self.j)
        original=self.remote._call
        def call(q,principal,cmd,stage):
            if stage=='BEFORE_PREPARE':self.sup.cancel()
            return original(q,principal,cmd,stage)
        self.remote._call=call
        with self.assertRaises(Exception):self.reserve()
        self.assertEqual(read(self.j),before);self.assertEqual(self.sup.state,'UNKNOWN')
        self.assertEqual(subprocess.run([str(INSPECT),'--compete',str(self.desc)],timeout=5).returncode,0)
        print('NX_SUPERVISOR_TLS cancellation_native_handle_loss_before_prepare PASS',flush=True)
    def test_real_replay(self):
        v=self.open_scope();self.reserve();before=read(self.j)
        q={'domain':mod.DOMAIN,'action':mod.RESERVE,'authorityId':self.j.a,'storeId':self.j.s,
            'nonce':next(iter(self.sup.sent_nonces)),'payload':{'scope':v}}
        with self.assertRaises(mod.CustodyDenied):self.remote._call(q,self.fp,'BEGIN',None)
        self.assertEqual(read(self.j),before);self.assertEqual(self.sup.state,'UNKNOWN')
        print('NX_SUPERVISOR_TLS authenticated_replay_retains_pending PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Cases(n) for n in Cases.__dict__ if n.startswith('test_real_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
