"""R9 native host relay with real 13 held artifact files, not fixed-write LAB.
No install/update execution or production signer; only actual custody and
durable R9 request/receipt delivery through the existing launcher.
"""
import importlib.util,os,sys,subprocess,threading,time,unittest
from pathlib import Path
from provider import canonical,dh,sha,parse,unb64,b64
from test_provider import read,h
REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('private_pipe_base',REPO/'test/ai01/protected-supervisor-r9-private-pipe.py')
pipe=importlib.util.module_from_spec(spec);sys.modules[spec.name]=pipe;spec.loader.exec_module(pipe)
mod=pipe.mod
class Cases(pipe.Cases):
    def prepare_lab_target(self):
        root=self.p/'host-artifacts';root.mkdir();pipe.base.base.acl(root)
        self.lab_worker=root/'windows-protected-supervisor-worker.exe'
        self.lab_worker.write_bytes(pipe.base.base.WORKER.read_bytes());pipe.base.base.acl(self.lab_worker)
        # Actual exact repository artifacts, NOT signed release inventory.
        files=sorted(p for p in (REPO/'native').glob('windows-*') if p.is_file() and p.suffix in ('.c','.h'))[:13]
        self.assertEqual(len(files),13);self.artifacts=[]
        for n,source in enumerate(files):
            raw=source.read_bytes();target=root/('%02d-%s'%(n,source.name))
            target.write_bytes(raw);pipe.base.base.acl(target);self.artifacts.append((target,sha(raw)))
        self.before=tuple(v for _,v in self.artifacts);self.approved=b'LAB exact installer artifact custody only'
    def check_target(self,content):
        self.assertEqual(tuple(sha(p.read_bytes()) for p,_ in self.artifacts),content)
    def make_scope(self):
        v=self.ws();self.ledger=h('LAB original ledger');self.policy=h('LAB release policy')
        release=sha(b'nexowire.installer.release-set.v1\0'+b''.join(bytes.fromhex(z) for _,z in self.artifacts))
        intent=sha(b'nexowire.installer.original-intent.v1\0'+bytes([2])+v['operationId'].encode('ascii')+
            b''.join(bytes.fromhex(vv) for vv in (v['operationNonce'],v['registrationSha256'],v['fileIdentitySha256'],self.ledger,self.policy,release)))
        return {**v,'intentSha256':intent}
    def make_supervisor(self,e,scope,consent,signer):
        from dataclasses import replace
        e=replace(e,worker=self.lab_worker.resolve(),worker_sha256=sha(self.lab_worker.read_bytes()))
        args=[os.environ['NX_HOST_RELAY'],str(e.worker),e.worker_sha256,str(e.descriptor),e.descriptor_sha256,
            dh(scope),scope['operationNonce'],scope['intentSha256'],scope['registrationSha256'],scope['operationId'],
            scope['fileIdentitySha256'],self.ledger,self.policy,str(os.getpid())]
        for p,d in self.artifacts:args.extend((str(p),d))
        self.host=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,close_fds=True)
        rd=os.dup(self.host.stdout.fileno());wr=os.dup(self.host.stdin.fileno())
        self.host.stdout.close();self.host.stdin.close()
        binding={'action':'update','attemptId':scope['operationId'],'operationNonce':scope['operationNonce'],
            'registrationSha256':scope['registrationSha256'],'fileIdentitySha256':scope['fileIdentitySha256'],
            'ledgerEvidenceSha256':self.ledger,'policySha256':self.policy,
            'releaseSetSha256':sha(b'nexowire.installer.release-set.v1\0'+b''.join(bytes.fromhex(z) for _,z in self.artifacts))}
        self.installer=mod.InstallerEnrollment(canonical(binding),canonical(scope['head']),tuple(self.artifacts))
        return mod.EffectSupervisor(e,scope,consent,signer,native_host=mod.NativeHostChannel(rd,wr),installer=self.installer)
    def tearDown(self):
        try:super().tearDown()
        finally:
            if getattr(self,'host',None):
                if self.host.poll() is None:self.host.kill()
                self.host.wait(timeout=5)
                self.host.stderr.close()
    def assert_artifacts_held(self):
        for p,_ in self.artifacts:
            with self.assertRaises(PermissionError):
                with p.open('r+b'):pass
    def test_actual_host_relay_and_thirteen_handles(self):
        self.assertIsInstance(self.sup.native,mod.HostNativeWorker);self.assert_artifacts_held()
        q=self.issued_pipe();self.assert_artifacts_held()
        receipt,r=self.exchange(q);self.assertTrue(r['effectAuthorized']);self.assert_artifacts_held()
        self.send(canonical({'domain':mod.PIPE_DOMAIN,'command':'ACK_CONSUMPTION','requestSha256':dh(q),'receiptSha256':sha(receipt)}))
        self.await_ack();self.assert_artifacts_held();self.assert_burned_no_action()
        # Closing the client cancels the protected native worker; the same
        # thirteen handles release only when the original host exits.
        self.close_fd('in_w');self.await_state('UNKNOWN')
        self.assertEqual(self.host.wait(timeout=5),0)
        log=self.host.stderr.read().decode('ascii');self.assertIn('thirteen_original_handles_attached_to_live_worker',log)
        for p,_ in self.artifacts:
            with p.open('r+b'):pass
        self.check_target(self.before)
        print('NX_R9_HOST actual_native_job_pipe_thirteen_handles_through_consume PASS',flush=True)
    def test_cancel_before_slot_take(self):
        q=self.issued_pipe();receipt,r=self.exchange(q)
        self.send(canonical({'domain':mod.PIPE_DOMAIN,'command':'ACK_CONSUMPTION','requestSha256':dh(q),'receiptSha256':sha(receipt)}))
        self.await_ack()
        # Cancellation event must take precedence even before its owner can
        # acquire the supervisor lock. No actual artifact changes.
        with self.sup.lock:
            cancelling=threading.Thread(target=self.pipe.cancel);cancelling.start()
            self.assertTrue(self.pipe._stopped.wait(1))
            with self.assertRaises(Exception):self.sup._take_verified_consumption(canonical(q))
        cancelling.join(5);self.await_state('UNKNOWN');self.assert_burned_no_action()
        print('NX_R9_HOST cancellation_event_precedes_slot_take PASS',flush=True)
if __name__=='__main__':
    names=['test_actual_host_relay_and_thirteen_handles','test_cancel_before_slot_take']
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Cases(n) for n in names)).wasSuccessful())
