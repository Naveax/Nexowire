"""Actual R8 directory recovery-only registration to native held archive.
Independent LAB enrollment, boot and permanent-fence evidence; no physical reboot."""
import contextlib,importlib.util,os,ssl,subprocess,sys,threading,unittest
from pathlib import Path
from dataclasses import replace
from provider import canonical,dh,sha,parse,unb64
from test_provider import read,keypin
from test_r8_recovery import RecoveryTests
REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('history_transport_cases',REPO/'test/ai01/protected-supervisor-history-transport.py')
base=importlib.util.module_from_spec(spec);sys.modules[spec.name]=base;spec.loader.exec_module(base)
mod=base.mod
class Cases(RecoveryTests):
    def setUp(self):
        super().setUp();self.sup=None;self.custody=None
        for cfg in (self.c,self.dc):
            for p in cfg['principals']:p['expiresMs']=mod.utc()+120000
        self.desc=self.p/'device2-native-descriptor.bin';self.desc.write_bytes(b'R8 isolated enrolled descriptor');base.acl(self.desc)
        self.vol,self.fid=base.identity(self.desc);self.descsha=sha(self.desc.read_bytes())
        self.nativefile=dh({'domain':'nexowire.lab.ntfs-descriptor.v1','volumeSerialHex':self.vol,'fileIdHex':self.fid,'descriptorSha256':self.descsha})
        rr,sc,raw,op,_=self.routes[self.fp2];rr={**rr,'generation':str(int(rr['generation'])+1)}
        self.routes[self.fp2]=(rr,sc,raw,op,self.nativefile)
        self.entries=[{**e,'runtimeRegistration':rr,'fileIdentitySha256':self.nativefile} if self.fp2 in e['principals'] else e for e in self.entries]
        self.setrec=self.make_set(self.entries,'2',dh(self.setrec));self.register_set(self.setrec)
        for name,ext in [('observer','client.ext'),('supervisor','server.ext')]:
            for args in [('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name),
                ('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',name+'.pem','-days','1','-extfile',str(Path(self.certs.name)/ext))]:
                subprocess.run(['openssl',*args],cwd=self.p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.observerfp=sha(ssl.PEM_cert_to_DER_cert((self.p/'observer.pem').read_text()))
        self.sup_pin=mod.spki(ssl.PEM_cert_to_DER_cert((self.p/'supervisor.pem').read_text()))
        self.certs_by_fp[self.observerfp]='observer'
    def writer_scope(self,fp):return {**super().writer_scope(fp),'writer':'MANUAL'}
    def tls(self,fp):
        n=self.certs_by_fp[fp];c=ssl.create_default_context(cafile=str(self.p/'ca.pem'));c.minimum_version=c.maximum_version=ssl.TLSVersion.TLSv1_3
        c.load_cert_chain(self.p/(n+'.pem'),self.p/(n+'.key'));return c
    def signer(self,k):
        p=keypin(k);return mod.SignerPin(p['publicKeyPem'].encode(),p['spkiSha256'])
    def test_r8_replacement_to_native_history(self):
        fp=self.setup_enrollment();v=self.reserve(self.fp2);entry=next(e for e in self.entries if self.fp2 in e['principals'])
        d=self.decision(v,self.fp2);rr=self.replacement(d,fp)['currentRegistration'];self.activate_lab(fp,rr);self.activate_lab(self.fp2,rr)
        stored=read(self.dj)[2]['rebootRecovery'];record=canonical(stored['decision']);enroll=canonical(stored['enrollmentDecision'])
        p=self.settlement(v,rr);path=self.p/'original-signed-terminal.json';path.write_bytes(canonical(self.archive));base.acl(path);av,af=base.identity(path)
        a=mod.ArchiveEnrollment(path.resolve(),av,af,p['terminalEvidenceSha256'],rr['registrationSha256'])
        stable={k:z for k,z in v.items() if k not in ('writer','operationId','operationNonce','intentSha256','head')}
        kp=keypin(self.witnesskey);e=mod.Enrollment(self.desc.resolve(),self.descsha,self.vol,self.fid,canonical(stable),fp,self.observerfp,
            base.WORKER,sha(base.WORKER.read_bytes()),kp['publicKeyPem'].encode(),kp['spkiSha256'])
        cfg=mod.RecoveryRegistryEnrollment(canonical(entry['runtimeRegistration']),dh(self.setrec),tuple(entry['principals']),
            self.signer(self.operator),self.signer(self.dirkey),self.signer(self.enrollkey),self.admin,self.pin,
            f'https://127.0.0.1:{self.dp}/v1/directory/devices')
        raw=canonical(self.q(mod.DOMAIN,mod.HISTORICAL,payload=p));before=read(self.j)
        with self.assertRaises(Exception):mod.HistoricalSupervisor.from_r8(replace(e,device_principal=self.fp2),raw,a,cfg,self.tls(self.admin),record,enroll)
        with self.assertRaises(Exception):mod.HistoricalSupervisor.from_r8(e,raw,a,cfg,self.tls(self.admin),record)
        self.assertEqual(read(self.j),before)
        self.sup=mod.HistoricalSupervisor.from_r8(e,raw,a,cfg,self.tls(self.admin),record,enroll)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'supervisor.pem',self.p/'supervisor.key');ctx.load_verify_locations(cafile=self.p/'ca.pem')
        self.custody=mod.CustodyServer(('127.0.0.1',0),ctx,self.sup);self.ct=threading.Thread(target=self.custody.serve_forever,daemon=True);self.ct.start()
        remote=mod.RemoteWriterBoundary(f'https://127.0.0.1:{self.custody.server_port}{mod.PATH}',self.tls(self.observerfp),self.sup_pin,self.nativefile,fp)
        owner=self
        @contextlib.contextmanager
        def boundary(q,principal):
            with remote.historical_writer_boundary(q,principal) as guard:
                owner.history_binding=guard.binding;yield guard
        self.wapp.adapter.upstream.policy.historical_writer_boundary=boundary
        signed=self.sup.submit_exact(f'https://127.0.0.1:{self.wp}/v1/lifecycle/ordinary-writer',self.tls(fp),self.pin,raw)
        result=parse(unb64(parse(signed)['payload']))['result']
        self.assertEqual(result['originalScope'],v);self.assertEqual(result['currentRegistrationSha256'],rr['registrationSha256'])
        self.assertEqual(result['status'],'SETTLED');self.assertFalse(result['effectAuthorized'])
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],v);self.sup.close()
        self.writer_rpc(self.fp2,'READ_ORDINARY_WRITER_STATUS',self.status(v,rr),503)
        print('NX_R8_SUPERVISOR real_recovery_replacement_registry_to_native_history PASS',flush=True)
    def tearDown(self):
        if getattr(self,'sup',None):self.sup.cancel()
        if getattr(self,'custody',None):self.custody.shutdown();self.custody.server_close();self.ct.join(3)
        super().tearDown()
if __name__=='__main__':
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Cases('test_r8_replacement_to_native_history')])).wasSuccessful())
