"""New TypeScript -> private child pipe -> exact AI01 native supervisor ->
provider mTLS -> independent observer mTLS. No effect issuer or effect execution.
Exact R6 provider; unsigned worker/addon are isolated LAB artifacts.
"""
import importlib.util,sys,os,json,queue,threading,subprocess,unittest,contextlib
from pathlib import Path
from provider import canonical,dh,sha,parse
from test_provider import keypin,read
from durable_operations import WRITERS
ROOT=Path(__file__).resolve().parents[2]
p=Path(os.environ['NX_REPO'])/'test/ai01/protected-supervisor-transport.py'
spec=importlib.util.spec_from_file_location('ai01_transport_cases',p)
base=importlib.util.module_from_spec(spec);sys.modules[spec.name]=base;spec.loader.exec_module(base)
spec2=importlib.util.spec_from_file_location('ai02_supervisor_transport',ROOT/'src/security/protected-supervisor-transport.py')
mod=importlib.util.module_from_spec(spec2);sys.modules[spec2.name]=mod;spec2.loader.exec_module(mod)
base.mod=mod
class NewCases(base.Cases):
    def node_config(self,v):
        origin=f'https://127.0.0.1:{self.provider.server_port}'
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
    def child(self,v):
        self.terminal={'domain':'nexowire.lab.native-no-effect.v1','scopeSha256':dh(v),'outcome':'NO_EFFECT'}
        cfg=self.p/'node-config.json'
        cfg.write_text(json.dumps({'config':self.node_config(v),'operation':{k:v[k] for k in ('writer','operationId','operationNonce','intentSha256','head')},'settlement':{'reservationSha256':dh(v),'outcome':'NO_EFFECT','terminalEvidenceSha256':dh(self.terminal)}}),encoding='utf8')
        proc=subprocess.Popen(['node',str(Path(__file__).with_suffix('.cjs')),str(cfg)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        lines=queue.Queue(maxsize=4)
        def pump():
            for line in proc.stdout:lines.put(line,timeout=5)
        thread=threading.Thread(target=pump,daemon=True);thread.start()
        try:yield proc,lines
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
            proc.stdin.close();thread.join(5);proc.stdout.close();proc.stderr.close()
            cfg.unlink()
    def exchange(self,proc,lines,action,v,tamper=False):
        raw=lines.get(timeout=8).rstrip(b'\r\n');q=parse(raw)
        self.assertEqual(q['action'],action);self.assertEqual(q['payload']['scope'],v)
        receipt=self.sup.submit_exact(self.ep,self.client('client'),self.pin,raw)
        if tamper:
            env=parse(receipt);sig=env['signature'];env['signature']=('A' if sig[0]!='A' else 'B')+sig[1:];receipt=canonical(env)
        proc.stdin.write(receipt+b'\n');proc.stdin.flush()
        return q
    def test_new_ts_exact_supervisor_status(self):
        v=self.open_scope()
        with self.child(v) as (proc,lines):
            q=self.exchange(proc,lines,mod.RESERVE,v)
            self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
            self.assertEqual(self.sup.state,'PENDING')
            t=self.exchange(proc,lines,mod.SETTLE,v)
            self.assertNotEqual(q['nonce'],t['nonce'])
            self.assertEqual(self.sup.state,'SETTLED')
            result=json.loads(lines.get(timeout=8));self.assertEqual(result['reserve']['reservationSha256'],dh(v));self.assertEqual(result['settle']['status'],'SETTLED');self.assertFalse(result['reserve']['effectAuthorized']);self.assertFalse(result['settle']['effectAuthorized'])
            proc.stdin.close();self.assertEqual(proc.wait(timeout=8),0,proc.stderr.read())
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['terminalEvidenceSha256'],dh(self.terminal))
        self.sup.close()
        print('NX_AI02_TS_SUPERVISOR_EXACT_RESERVE_SETTLE PASS',flush=True)
    def test_new_ts_reject_tampered_supervisor_reply(self):
        v=self.open_scope()
        with self.child(v) as (proc,lines):
            self.exchange(proc,lines,mod.RESERVE,v,True)
            proc.stdin.close()
            self.assertNotEqual(proc.wait(timeout=8),0)
            self.assertIn(b'RECOVERY_RUNTIME_SIGNATURE_DENIED',proc.stderr.read())
            self.assertTrue(lines.empty())
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
        self.sup.cancel()
        self.assertEqual(self.sup.state,'UNKNOWN')
        print('NX_AI02_TS_SUPERVISOR_TAMPERED_REPLY_PENDING_RETAINED PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(NewCases(n) for n in dir(NewCases) if n.startswith('test_new_ts_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
