"""Actual held original signed envelope bytes plus exact R6 provider/client.
Archive write/enrollment and signer are disposable LAB fixtures, not a
production archive issuance API or evidence that an old operation is fenced."""
import importlib.util,os,queue,subprocess,threading,unittest,sys,time
from pathlib import Path
from provider import canonical,dh,need,sha,parse,unb64,ms
from test_provider import read

p=Path(__file__).with_name('r6-native-history.py')
spec=importlib.util.spec_from_file_location('prior_native_history',p)
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
EXE=mod.EXE
class ArchiveNative(mod.Native):
    def __init__(self,case,q,principal):
        self.case=case;p=q['payload'];v=p['scope'];self.request=dh(q);self.principal=principal
        self.p=subprocess.Popen([str(EXE),'--historical-archive',str(case.file),case.file_sha,case.vol,case.fid,
          dh(v),v['operationNonce'],v['intentSha256'],p['reservationSha256'],v['fileIdentitySha256'],
          p['terminalEvidenceSha256'],p['currentRegistrationSha256'],self.request,principal,p['outcome'],
          str(case.archive_path),case.archive_vol,case.archive_fid],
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
        case=self.case
        if op=='STEP' and mod.STAGES[stage]==case.drop_archive_stage:
            self.p.stdin.write('DROP_ARCHIVE\n');self.p.stdin.flush()
            need(self.q.get(timeout=4)=='ARCHIVE_DROPPED')
        super().command(op,stage,request,principal)
        if op=='STEP' and stage==0 and case.probe_archive:
            try:
                with case.archive_path.open('r+b'):pass
            except PermissionError:case.write_denied=True
            try:case.archive_path.rename(case.archive_path.with_suffix('.renamed'))
            except PermissionError:case.rename_denied=True
            need(case.write_denied and case.rename_denied)
mod.Native=ArchiveNative
class ArchiveCases(mod.NativeHistorical):
    def setUp(self):
        super().setUp();self.drop_archive_stage=None;self.probe_archive=False
        self.write_denied=False;self.rename_denied=False
    def prepare_old(self,*a):
        v,s,p=super().prepare_old(*a)
        self.archive_path=self.p/'original-signed-terminal.json'
        self.archive_bytes=canonical(self.archive)
        self.assertEqual(sha(self.archive_bytes),p['terminalEvidenceSha256'])
        with self.archive_path.open('xb') as f:
            f.write(self.archive_bytes);f.flush();os.fsync(f.fileno())
        self.archive_vol,self.archive_fid=subprocess.check_output([str(EXE),'--identity',
            str(self.archive_path),p['terminalEvidenceSha256']],text=True,timeout=5).strip().split()
        return v,s,p
    def test_nx_r6_archive_exact_bytes_and_sharing(self):
        v,s,p=self.prepare_old();self.probe_archive=True
        # LAB transport latency only. Keep exact signed response bytes, strict
        # freshness and single-attempt semantics; no client or provider edits.
        app=self.server.app
        original=app.handle
        def delivered(*args,**kwargs):
            raw=original(*args,**kwargs)
            response=parse(unb64(parse(raw)['payload']))
            if 'issuedMs' in response:
                before=ms();time.sleep(0.05);after=ms()
                need(response['issuedMs']<=before<=after<response['expiresMs'])
                print(f"NX_R6_ARCHIVE LAB_DELIVERY {response['action']} issued={response['issuedMs']} expires={response['expiresMs']} delivered={after}",flush=True)
            return raw
        app.handle=delivered
        self.assertEqual(self.node('read',v,s,p)['status'],'PENDING')
        r=self.node('settle',v,s,p)
        self.assertEqual((r['status'],r['originalScope'],r['effectAuthorized']),('SETTLED',v,False))
        self.assertTrue(self.write_denied and self.rename_denied)
        self.assertEqual(tuple(self.guard_stages),mod.STAGES)
        self.assertEqual(self.archive_path.read_bytes(),self.archive_bytes)
        self.assertEqual(self.node('read',v,s,p),r)
        print('NX_R6_ARCHIVE exact_envelope_ten_stages_write_rename_denied PASS',flush=True)
    def test_nx_r6_archive_replacement_same_bytes(self):
        v,s,p=self.prepare_old();before=read(self.j)
        replacement=self.archive_path.with_suffix('.new');replacement.write_bytes(self.archive_bytes)
        newvol,newid=subprocess.check_output([str(EXE),'--identity',str(replacement),p['terminalEvidenceSha256']],
            text=True,timeout=5).strip().split()
        self.assertNotEqual((newvol,newid),(self.archive_vol,self.archive_fid))
        os.replace(replacement,self.archive_path)
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j),before);self.assertEqual(self.compete(),0);self.assertEqual(self.completed,0)
        print('NX_R6_ARCHIVE same_bytes_new_file_identity_denied PASS',flush=True)
    def test_nx_r6_archive_tampered_bytes(self):
        v,s,p=self.prepare_old();before=read(self.j)
        self.archive_path.write_bytes(self.archive_bytes+b' ')
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j),before);self.assertEqual(self.compete(),0)
        print('NX_R6_ARCHIVE altered_envelope_denied PASS',flush=True)
    def test_nx_r6_archive_handle_loss_before_prepare(self):
        v,s,p=self.prepare_old();before=read(self.j);self.drop_archive_stage='BEFORE_PREPARE'
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j),before);self.assertEqual(self.node('read',v,s,p)['status'],'PENDING')
        self.assertEqual(self.compete(),0);self.assertEqual(self.completed,0)
        print('NX_R6_ARCHIVE real_archive_handle_loss_before_prepare PASS',flush=True)
    def test_nx_r6_archive_handle_loss_before_confirm(self):
        v,s,p=self.prepare_old();self.drop_archive_stage='BEFORE_CONFIRM'
        self.assertTrue(self.node('denied',v,s,p)['denied'])
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'SETTLED')
        self.assertTrue(self.node('status_denied',v,s,p)['denied'])
        self.recover();self.drop_archive_stage=None
        self.assertEqual(self.node('read',v,s,p)['status'],'SETTLED')
        self.assertTrue(self.node('denied',v,s,p)['denied']);self.assertEqual(self.completed,0)
        print('NX_R6_ARCHIVE real_archive_handle_loss_before_confirm_readback_only PASS',flush=True)

if __name__=='__main__':
    names=sys.argv[1:] or [n for n in dir(ArchiveCases) if n.startswith('test_nx_r6_archive_')]
    suite=unittest.TestSuite(ArchiveCases(n) for n in names)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
