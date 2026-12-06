"""New exact TS delivery ACK against AI01 actual native host relay.
All thirteen artifact handles stay held. No product effect or installer mutation.
"""
import importlib.util,os,sys,json,threading,subprocess,contextlib,unittest,queue,time
from pathlib import Path
from provider import canonical,dh,sha,parse,b64,unb64
from test_provider import keypin,read
from durable_operations import WRITERS
from ordinary_effect import CONSUME_EFFECT
ROOT=Path(__file__).resolve().parents[2]
REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('ai01_host_ack',REPO/'test/ai01/protected-supervisor-r9-host-relay.py')
base=importlib.util.module_from_spec(spec);sys.modules[spec.name]=base;spec.loader.exec_module(base)
mod=base.mod
class Cases(base.Cases):
    def _nx_node_config(self,v):
        origin=f'https://127.0.0.1:{self.server.server_port}'
        def ep(k,path):
            return {**keypin(k),'endpoint':origin+path,'caPem':(self.p/'ca.pem').read_text(),'clientCertificatePem':(self.p/'client.pem').read_text(),'clientKeyPem':(self.p/'client.key').read_text(),'serverSpkiSha256':self.pin,'timeoutMs':2500}
        w=ep(self.witnesskey,'/v1/lifecycle/readback')
        witness={k:w[k] for k in ('endpoint','caPem','clientCertificatePem','clientKeyPem','serverSpkiSha256')}
        witness.update(authorityId=self.j.a,storeId=self.j.s,witnessPublicKeyPem=w['publicKeyPem'],witnessSpkiSha256=w['spkiSha256'],recoveryAckSpkiSha256=keypin(self.ackkey)['spkiSha256'])
        keys={k:self.dirkey if k=='OWNER_DIRECTORY' else self.writerkeys[k] for k in WRITERS}
        clock=Path(os.environ['NX_TEST_PRECISE_CLOCK_PATH'])
        rr=self.rr
        return {'registration':rr,'preciseClock':{'modulePath':str(clock),'moduleSha256':sha(clock.read_bytes())},'witness':witness,'evidence':{'authorityId':self.j.a,'storeId':self.j.s,'directory':keypin(self.dirkey),'directoryId':rr['directoryId'],'installationId':rr['installationId'],'enrollmentId':rr['enrollmentId'],'participants':{k:keypin(keys[k]) for k in WRITERS},'originalAuthorizationSignerSpkiSha256':keypin(self.issuer)['spkiSha256'],'restoreWitnessSpkiSha256':w['spkiSha256'],'recoveryAckSpkiSha256':keypin(self.ackkey)['spkiSha256']},'originalSigner':keypin(self.issuer),'directory':ep(self.dirkey,'/v1/lifecycle/owner-directory'),'participants':{k:ep(keys[k],'/v1/lifecycle/writer-evidence') for k in WRITERS},'ack':ep(self.ackkey,'/v1/lifecycle/ack'),'ackRegistration':{'serviceIdentity':self.ack['ackServiceIdentity'],'registrationReceiptSha256':self.ack['ackRegistrationReceiptSha256'],'custodyReceiptSha256':self.ack['ackCustodyReceiptSha256']},'durableOperations':{'tenantId':v['tenantId'],'fileIdentitySha256':v['fileIdentitySha256'],'writer':ep(self.witnesskey,'/v1/lifecycle/ordinary-writer'),'issuance':ep(self.witnesskey,'/v1/lifecycle/ack-issuance')}}
    @contextlib.contextmanager
    def child(self,mode='ok',keep_writer=False):
        v=self.scope;c=self._nx_node_config(v)
        hashes=[z for _,z in self.artifacts]
        binding={'action':'update','attemptId':v['operationId'],'operationNonce':v['operationNonce'],'registrationSha256':v['registrationSha256'],'fileIdentitySha256':v['fileIdentitySha256'],'ledgerEvidenceSha256':self.ledger,'policySha256':self.policy,'releaseSetSha256':sha(b'nexowire.installer.release-set.v1\0'+b''.join(bytes.fromhex(z) for z in hashes))}
        original={k:z for k,z in binding.items() if k!='releaseSetSha256'}
        original.update(releaseFileSha256=hashes,head=v['head'])
        c['durableOperations']['ordinaryEffect']={**self.c['ordinaryEffect'],'installerIntent':{'binding':binding,'original':original}}
        cfg=self.p/'node-ack-config.json'
        cfg.write_text(json.dumps({'mode':mode,'config':c,'operation':{k:v[k] for k in ('writer','operationId','operationNonce','intentSha256','head')},'approval':b64(self.approved)}),encoding='utf8')
        self.delivery=None;self.consume_raw=None
        original_accept=self.pipe._accept_delivery
        def capture(raw,receipt):
            self.delivery={'domain':mod.PIPE_DOMAIN,'command':'ACK_CONSUMPTION','requestSha256':sha(raw),'receiptSha256':sha(receipt)}
            self.consume_raw=raw
            return original_accept(raw,receipt)
        self.pipe._accept_delivery=capture
        proc=subprocess.Popen(['node',str(Path(__file__).with_suffix('.cjs')),str(cfg)],stdin=self.out_r,stdout=self.in_w,stderr=subprocess.PIPE,close_fds=True)
        self.close_fd('out_r')
        if not keep_writer:self.close_fd('in_w')
        lines=queue.Queue()
        def pump():
            for line in proc.stderr:lines.put(line)
            lines.put(None)
        thread=threading.Thread(target=pump,daemon=True);thread.start()
        try:yield proc,lines
        finally:
            if proc.poll() is None:proc.kill()
            proc.wait(timeout=5);thread.join(5);proc.stderr.close();cfg.unlink()
    def status(self,lines):
        log=[]
        while True:
            line=lines.get(timeout=10)
            if line is None:raise AssertionError(b''.join(log).decode(errors='replace'))
            if line.startswith(b'NX_TS_STATUS '):return json.loads(line[len(b'NX_TS_STATUS '):])
            log.append(line)
    def assert_denied(self):
        self.await_state('UNKNOWN');self.assertFalse(self.sup._pipe_ack);self.assertIsNone(self.sup._slot)
        self.assert_burned_no_action()
    def test_ts_exact_ack_thirteen_handles_then_eof(self):
        with self.child() as (proc,lines):
            result=self.status(lines);self.await_ack();self.assert_artifacts_held()
            self.assertFalse(result['effectAuthorized']);self.assertEqual(result['consumptionSha256'],dh(read(self.j)[2]['ordinaryWriter']['effect']))
            self.assert_burned_no_action()
            # This is a live native TAKE on the exact acknowledged RPC, but
            # the consent is custody-only; deliberately no installer mutation.
            with self.sup.lock:
                self.assertEqual(self.sup._take_verified_consumption(self.consume_raw),result['consumptionSha256'])
                self.assert_artifacts_held()
            proc.kill();proc.wait(timeout=5);self.assert_denied()
        self.assertEqual(self.host.wait(timeout=5),0)
        for p,_ in self.artifacts:
            with p.open('r+b'):pass
        print('NX_AI02_ACK_EXACT_TS_NATIVE_TAKE_THIRTEEN_EOF PASS',flush=True)
    def test_wrong_ack(self):
        with self.child('wrong_ack') as (proc,lines):self.assert_denied()
        print('NX_AI02_ACK_WRONG_RECEIPT_BURNED PASS',flush=True)
    def test_cancel_before_ack(self):
        with self.child('cancel') as (proc,lines):self.assert_denied()
        print('NX_AI02_ACK_CANCEL_BEFORE_DELIVERY PASS',flush=True)
    def test_replay_ack(self):
        with self.child(keep_writer=True) as (proc,lines):
            self.status(lines);self.await_ack()
            self.send(canonical(self.delivery));self.assert_denied()
        print('NX_AI02_ACK_REPLAY_INVALIDATES_SLOT PASS',flush=True)
    def test_bad_inner_grant_no_ack(self):
        original=self.pipe._write_frame
        def tamper(raw):
            outer=parse(unb64(parse(raw)['payload']))
            if outer['action']==CONSUME_EFFECT:
                sig=outer['result']['grant']['signature'];outer['result']['grant']['signature']=('A' if sig[0]!='A' else 'B')+sig[1:]
                raw=canonical(self.env(outer,self.witnesskey))
            return original(raw)
        self.pipe._write_frame=tamper
        with self.child() as (proc,lines):self.assert_denied()
        print('NX_AI02_ACK_INVALID_INNER_GRANT_NO_DELIVERY PASS',flush=True)
    def test_lost_response(self):
        original=self.pipe._write_frame
        def lost(raw):
            if parse(unb64(parse(raw)['payload']))['action']==CONSUME_EFFECT:raise BrokenPipeError('LAB lost consumption response')
            return original(raw)
        self.pipe._write_frame=lost
        with self.child() as (proc,lines):self.assert_denied()
        print('NX_AI02_ACK_LOST_RESPONSE_BURNED PASS',flush=True)
if __name__=='__main__':
    names=['test_ts_exact_ack_thirteen_handles_then_eof','test_wrong_ack','test_cancel_before_ack','test_replay_ack','test_bad_inner_grant_no_ack','test_lost_response']
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Cases(n) for n in names)).wasSuccessful())
