"""Actual product supervisor historical transport against exact R6 provider.
Original archive and consent/permanent-fence signatures are isolated LAB
evidence only, not proof of real permanent fence or physical reboot."""
import contextlib,importlib.util,os,ssl,subprocess,sys,threading,unittest
from pathlib import Path
from provider import canonical,dh,sha,need,parse,unb64
from test_provider import read,keypin,h,u
from test_r6_historical_writer import HistoricalTests

REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('protected_supervisor_transport',REPO/'src/security/protected-supervisor-transport.py')
mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod;spec.loader.exec_module(mod)
WORKER=Path(os.environ['NX_WORKER']).resolve()
INSPECT=Path(os.environ['NX_INSPECT']).resolve()
def acl(path):
    for args in (('/setowner','*S-1-5-32-544'),('/inheritance:r','/grant:r','*S-1-5-32-544:F','*S-1-5-18:F')):
        subprocess.run(['icacls',str(path),*args],check=True,stdout=subprocess.DEVNULL)
def identity(path):
    return subprocess.check_output([str(INSPECT),'--identity',str(path),sha(path.read_bytes())],text=True,timeout=5).strip().split()
class Cases(HistoricalTests):
    def setUp(self):
        super().setUp();self.sup=None;self.custody=None
        self.c['principals'][0]['expiresMs']=mod.utc()+120000
        for name,ext in [('observer','client.ext'),('supervisor','server.ext')]:
            for args in [('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name),
                ('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',name+'.pem','-days','1','-extfile',str(Path(self.certs.name)/ext))]:
                subprocess.run(['openssl',*args],cwd=self.p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.observerfp=sha(ssl.PEM_cert_to_DER_cert((self.p/'observer.pem').read_text()))
        self.sup_pin=mod.spki(ssl.PEM_cert_to_DER_cert((self.p/'supervisor.pem').read_text()))
        self.desc=self.p/'enrolled.bin';self.desc.write_bytes(b'isolated historical descriptor');acl(self.desc)
        self.vol,self.fid=identity(self.desc);self.descsha=sha(self.desc.read_bytes())
        self.nativefile=dh({'domain':'nexowire.lab.ntfs-descriptor.v1','volumeSerialHex':self.vol,'fileIdHex':self.fid,'descriptorSha256':self.descsha})
        self.endpoint=f'https://127.0.0.1:{self.server.server_port}/v1/lifecycle/ordinary-writer'
    def ws(self):return {**super().ws(),'writer':'MANUAL'}
    def client(self,name):
        c=ssl.create_default_context(cafile=str(self.p/'ca.pem'));c.minimum_version=c.maximum_version=ssl.TLSVersion.TLSv1_3
        c.load_cert_chain(self.p/(name+'.pem'),self.p/(name+'.key'));return c
    def prepared(self):
        v,status,p=self.prepare_old()
        self.archive_path=self.p/'original.json';self.archive_path.write_bytes(canonical(self.archive));acl(self.archive_path)
        av,af=identity(self.archive_path)
        self.a=mod.ArchiveEnrollment(self.archive_path.resolve(),av,af,p['terminalEvidenceSha256'],p['currentRegistrationSha256'])
        stable={k:z for k,z in v.items() if k not in ('writer','operationId','operationNonce','intentSha256','head')}
        kp=keypin(self.witnesskey)
        self.e=mod.Enrollment(self.desc.resolve(),self.descsha,self.vol,self.fid,canonical(stable),self.fp,self.observerfp,WORKER,
            sha(WORKER.read_bytes()),kp['publicKeyPem'].encode(),kp['spkiSha256'])
        q={'domain':mod.DOMAIN,'action':mod.HISTORICAL,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p}
        return v,status,p,canonical(q)
    def start_history(self,raw):
        self.sup=mod.HistoricalSupervisor(self.e,raw,self.a)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'supervisor.pem',self.p/'supervisor.key');ctx.load_verify_locations(cafile=self.p/'ca.pem')
        self.custody=mod.CustodyServer(('127.0.0.1',0),ctx,self.sup)
        self.ct=threading.Thread(target=self.custody.serve_forever,daemon=True);self.ct.start()
        ep=f'https://127.0.0.1:{self.custody.server_port}{mod.PATH}'
        self.remote=mod.RemoteWriterBoundary(ep,self.client('observer'),self.sup_pin,self.nativefile,self.fp)
        owner=self
        @contextlib.contextmanager
        def boundary(q,principal):
            with owner.remote.historical_writer_boundary(q,principal) as guard:
                owner.history_binding=guard.binding
                yield guard
        self.g.upstream.policy.historical_writer_boundary=boundary
    def tearDown(self):
        if self.sup is not None:self.sup.cancel()
        if self.custody is not None:self.custody.shutdown();self.custody.server_close();self.ct.join(3)
        super().tearDown()
    def test_exact_historical_signed_terminal(self):
        v,status,p,raw=self.prepared();self.start_history(raw)
        self.assertEqual(subprocess.run([str(INSPECT),'--compete',str(self.desc)],timeout=5).returncode,2)
        with self.assertRaises(PermissionError):self.archive_path.open('r+b')
        result=self.sup.submit_exact(self.endpoint,self.client('client'),self.pin,raw)
        body=parse(unb64(parse(result)['payload']))['result']
        self.assertEqual(body['originalScope'],v);self.assertEqual(body['status'],'SETTLED');self.assertFalse(body['effectAuthorized'])
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],v)
        self.assertEqual(body['terminalEvidenceSha256'],p['terminalEvidenceSha256'])
        self.sup.close();self.assertEqual(subprocess.run([str(INSPECT),'--compete',str(self.desc)],timeout=5).returncode,0)
        print('NX_HISTORY_TRANSPORT exact_signed_terminal_original_archive_ten_stages PASS',flush=True)
    def test_historical_file_substitution(self):
        v,status,p,raw=self.prepared();before=read(self.j)
        new=self.archive_path.with_suffix('.new');new.write_bytes(self.archive_path.read_bytes());acl(new);os.replace(new,self.archive_path)
        with self.assertRaises(Exception):self.start_history(raw)
        self.assertEqual(read(self.j),before)
        print('NX_HISTORY_TRANSPORT archive_same_bytes_foreign_id_denied PASS',flush=True)
    def test_historical_custody_loss(self):
        v,status,p,raw=self.prepared();before=read(self.j);self.start_history(raw)
        original=self.remote._call;reached=[]
        def call(q,principal,cmd,stage):
            if stage=='BEFORE_PREPARE':reached.append(stage);self.sup.cancel()
            return original(q,principal,cmd,stage)
        self.remote._call=call
        with self.assertRaises(Exception):self.sup.submit_exact(self.endpoint,self.client('client'),self.pin,raw)
        self.assertEqual(reached,['BEFORE_PREPARE'])
        self.assertEqual(read(self.j),before);self.assertEqual(self.sup.state,'UNKNOWN')
        print('NX_HISTORY_TRANSPORT real_archive_worker_loss_pending_preserved PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Cases(n) for n in Cases.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
