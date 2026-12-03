"""Acceptance-only R6 historical guard on actual Windows NTFS + exact AI02 client.
Independent consent, archived terminal signature and permanent fence are LAB
fixtures. No real reboot, production enrollment, product writer or effect.
"""
import contextlib,importlib.util,os,queue,subprocess,threading,unittest
from pathlib import Path
from provider import canonical,dh,ms,need,sha
from test_provider import h,u,read
from historical_writer import SETTLE
from durable_operations import WRITER

EXE=Path(os.environ['NX_R6_NATIVE_EXE']).resolve()
CLIENT=Path(os.environ['NX_R6_AI02_CLIENT']).resolve()
spec=importlib.util.spec_from_file_location('exact_ai02_client',CLIENT)
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
STAGES=('BEFORE_JOURNAL','BEFORE_LOCAL_LOCK','AFTER_ACQUIRE','BEFORE_HISTORICAL_SETTLEMENT',
        'BEFORE_PREPARE','BEFORE_COMMIT','BEFORE_CONFIRM','AFTER_CONFIRM','AFTER_RESPONSE_SIGN','AFTER_RELEASE')

class Native:
    def __init__(self,case,q,principal):
        p=q['payload'];v=p['scope'];self.request=dh(q);self.principal=principal
        self.p=subprocess.Popen([str(EXE),'--historical',str(case.file),case.file_sha,case.vol,case.fid,
            dh(v),v['operationNonce'],v['intentSha256'],p['reservationSha256'],v['fileIdentitySha256'],
            p['terminalEvidenceSha256'],p['currentRegistrationSha256'],self.request,principal,p['outcome']],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding='ascii',close_fds=True,bufsize=1)
        self.q=queue.Queue()
        def pump():
            try:
                for x in self.p.stdout:self.q.put(x.rstrip('\r\n'))
            finally:self.q.put('EOF')
        self.reader=threading.Thread(target=pump,daemon=True);self.reader.start()
        try:need(self.q.get(timeout=5)=='HELD_STATUS_ONLY')
        except BaseException:self.cleanup();raise
    def command(self,op,stage,request=None,principal=None):
        need(self.p.poll() is None)
        self.p.stdin.write(f'{op} {stage} {request or self.request} {principal or self.principal}\n')
        self.p.stdin.flush();need(self.q.get(timeout=4)=='MATCHED_STATUS_ONLY')
    def kill(self):
        if self.p.poll() is None:self.p.kill();self.p.wait(timeout=5)
    def cleanup(self):
        self.kill();self.p.stdin.close();self.reader.join(3);self.p.stdout.close()
    def close(self):
        need(self.p.poll() is None)
        self.p.stdin.write('CLOSE\n');self.p.stdin.flush()
        need(self.q.get(timeout=5)=='OS_CLOSED_STATUS_ONLY' and self.p.wait(timeout=5)==0)

class NativeHistorical(mod.ClientTests):
    def setUp(self):
        super().setUp()
        self.file=self.p/'r6-enrolled-descriptor.bin';self.file.write_bytes(b'isolated R6 native custody descriptor')
        self.file_sha=sha(self.file.read_bytes())
        self.vol,self.fid=subprocess.check_output([str(EXE),'--identity',str(self.file),self.file_sha],text=True,timeout=5).strip().split()
        self.nativefile=dh({'domain':'nexowire.lab.ntfs-descriptor.v1','volumeSerialHex':self.vol,'fileIdHex':self.fid,'descriptorSha256':self.file_sha})
        self.c['principals'][0]['expiresMs']=ms()+120000
        self.native=None;self.kill_stage=None;self.guard_stages=[];self.completed=0
        self.mutex=threading.Lock();self.original_scope=None
        self.g.upstream.policy.historical_writer_boundary=self.boundary
    def compete(self):
        return subprocess.run([str(EXE),'--compete',str(self.file)],timeout=5).returncode
    def prepare_old(self,*a):
        v,s,p=super().prepare_old(*a);self.original_scope=canonical(v);return v,s,p
    def packet(self,p):
        return {'domain':WRITER,'action':SETTLE,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p}
    @contextlib.contextmanager
    def boundary(self,q,principal):
        p=q['payload'];v=p['scope'];need(principal==self.fp and canonical(v)==self.original_scope
            and v['fileIdentitySha256']==self.nativefile and p['currentRegistrationSha256']==self.rr['registrationSha256'])
        need(self.mutex.acquire(blocking=False))
        n=None
        try:
            n=Native(self,q,principal);self.native=n
            snapshot=canonical(q);registration=self.rr['registrationSha256'];identity=self.nativefile
            self.history_binding=dh(['nexowire.lab.r6.native-history.v1',dh(q),principal,identity,registration,
                                     str(n.p.pid),self.vol,self.fid,self.file_sha])
            bound=self.history_binding;owner=self;stages=[]
            class Guard:
                binding=bound
                file_identity_sha256=identity
                current_registration_sha256=registration
                def assert_held(self,stage,request):
                    need(len(stages)<len(STAGES) and STAGES[len(stages)]==stage and canonical(request)==snapshot
                         and owner.native is n and owner.rr['registrationSha256']==registration
                         and owner.nativefile==identity and owner.history_binding==bound)
                    if owner.kill_stage==stage:n.kill()
                    need(n.p.poll() is None)
                    n.command('STEP',len(stages),dh(request),principal)
                    need(owner.compete()==2 and n.p.poll() is None)
                    stages.append(stage);owner.guard_stages.append(stage)
            yield Guard()
            need(tuple(stages)==STAGES)
            n.command('END',len(STAGES));n.close();self.completed+=1
        finally:
            if n is not None:n.cleanup()
            self.native=None;self.mutex.release()
    def test_nx_r6_exact_client_status_and_settlement(self):
        v,s,p=self.prepare_old();before=read(self.j)
        self.assertEqual(self.node('read',v,s,p)['status'],'PENDING');self.assertEqual(read(self.j),before)
        self.assertEqual(self.compete(),0)
        self.assertTrue(self.node('bad_scope',v,s,p)['denied'])
        self.assertTrue(self.node('cancelled',v,s,p)['denied'])
        r=self.node('settle',v,s,p)
        self.assertEqual((r['status'],r['originalScope'],r['effectAuthorized']),('SETTLED',v,False))
        self.assertEqual(r['terminalEvidenceSha256'],p['terminalEvidenceSha256'])
        self.assertEqual(tuple(self.guard_stages),STAGES);self.assertEqual(self.completed,1)
        self.assertEqual(self.compete(),0);self.assertEqual(self.node('read',v,s,p),r)
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(self.completed,1)
        print('NX_R6_NATIVE exact_client_ten_live_stages PASS',flush=True)
    def test_nx_r6_old_handle_and_missing_fence(self):
        v,s,p=self.prepare_old();before=read(self.j)
        old=Native(self,self.packet(p),self.fp)
        try:
            self.assertEqual(self.compete(),2)
            self.assertTrue(self.node('denied',v,s,p)['denied'])
            self.assertEqual(read(self.j),before);old.kill()
        finally:old.cleanup()
        self.assertEqual(self.compete(),0)
        self.assertEqual(self.node('read',v,s,p)['status'],'PENDING')
        self.history_missing='fence'
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j),before);self.assertEqual(self.completed,0)
        print('NX_R6_NATIVE old_handle_death_not_permanent_fence PASS',flush=True)
    def test_nx_r6_native_loss_before_prepare(self):
        v,s,p=self.prepare_old();before=read(self.j);self.kill_stage='BEFORE_PREPARE'
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j),before);self.assertEqual(self.compete(),0)
        self.assertEqual(self.node('read',v,s,p)['status'],'PENDING')
        self.assertEqual(self.completed,0)
        print('NX_R6_NATIVE actual_handle_loss_before_prepare PASS',flush=True)
    def test_nx_r6_native_loss_before_confirm(self):
        v,s,p=self.prepare_old();self.kill_stage='BEFORE_CONFIRM'
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'SETTLED')
        self.assertTrue(self.node('status_denied',v,s,p)['denied']);self.recover();self.kill_stage=None
        self.assertEqual(self.node('read',v,s,p)['status'],'SETTLED')
        self.assertTrue(self.node('denied',v,s,p)['denied']);self.assertEqual(self.completed,0)
        print('NX_R6_NATIVE actual_handle_loss_before_confirm_readback_only PASS',flush=True)
    def test_nx_r6_changed_original_archive_and_registration(self):
        v,s,p=self.prepare_old();before=read(self.j)
        for change in ({'scope':{**v,'operationNonce':h('foreign')}},
                       {'scope':{**v,'fileIdentitySha256':h('foreign')}},
                       {'currentRegistrationSha256':h('foreign')},
                       {'terminalEvidenceSha256':h('foreign')}):
            self.rpc_h(SETTLE,{**p,**change},503);self.assertEqual(read(self.j),before)
        self.assertEqual(self.compete(),0);self.assertEqual(self.completed,0)
        print('NX_R6_NATIVE original_scope_archive_registration_denied PASS',flush=True)
    def test_nx_r6_native_stage_replay_and_principal(self):
        v,s,p=self.prepare_old();before=read(self.j)
        for stage,principal in ((0,None),(1,h('foreign principal'))):
            n=Native(self,self.packet(p),self.fp)
            try:
                n.command('STEP',0)
                with self.assertRaises(Exception):n.command('STEP',stage,principal=principal)
                self.assertEqual(n.p.wait(timeout=5),10)
            finally:n.cleanup()
        self.assertEqual(read(self.j),before);self.assertEqual(self.compete(),0)
        print('NX_R6_NATIVE stage_replay_principal_denied PASS',flush=True)
    def test_nx_r6_after_release_discard(self):
        v,s,p=self.prepare_old();self.kill_stage='AFTER_RELEASE'
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'SETTLED')
        self.kill_stage=None;self.assertEqual(self.node('read',v,s,p)['status'],'SETTLED')
        self.assertTrue(self.node('denied',v,s,p)['denied']);self.assertEqual(self.completed,0)
        print('NX_R6_NATIVE after_release_response_discard PASS',flush=True)

if __name__=='__main__':
    suite=unittest.TestSuite(NativeHistorical(n) for n in dir(NativeHistorical) if n.startswith('test_nx_r6_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
