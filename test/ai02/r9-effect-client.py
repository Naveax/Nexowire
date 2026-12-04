"""New TypeScript -> existing AI01 supervisor -> exact R9 issuer tests.
Only fixed enrolled disposable LAB action. No prior owner test executed.
"""
import importlib.util,sys,os,json,queue,threading,subprocess,unittest,contextlib
from pathlib import Path
from provider import canonical,dh,sha,parse,b64,unb64,need,ms
from test_provider import keypin,read
from durable_operations import WRITERS
from ordinary_effect import ISSUE_EFFECT,CONSUME_EFFECT
from historical_writer import SETTLE,TERMINAL
ROOT=Path(__file__).resolve().parents[2]
p=Path(os.environ['NX_REPO'])/'test/ai01/protected-supervisor-r9-transport.py'
spec=importlib.util.spec_from_file_location('ai01_r9_cases',p)
base=importlib.util.module_from_spec(spec);sys.modules[spec.name]=base;spec.loader.exec_module(base)
mod=base.mod
class NewCases(base.Cases):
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
    def _nx_child(self,action,settlement=None):
        v=self.scope;c=self._nx_node_config(v)
        if action=='effect':c['durableOperations']['ordinaryEffect']=self.c['ordinaryEffect']
        cfg=self.p/'node-config.json'
        cfg.write_text(json.dumps({'action':action,'config':c,'operation':{k:v[k] for k in ('writer','operationId','operationNonce','intentSha256','head')},'scope':v,'reservationSha256':dh(v),'settlement':settlement,'approval':b64(self.approved if action=='effect' else b'LAB independent explicit terminal settlement approval')}),encoding='utf8')
        proc=subprocess.Popen(['node',str(Path(__file__).with_suffix('.cjs')),str(cfg)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        lines=queue.Queue(maxsize=4)
        def pump():
            for line in proc.stdout:lines.put(line,timeout=5)
            lines.put(None,timeout=5)
        thread=threading.Thread(target=pump,daemon=True);thread.start()
        try:yield proc,lines
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
            proc.stdin.close();thread.join(5);proc.stdout.close();proc.stderr.close()
            cfg.unlink()
    def _nx_raw(self,lines,action):
        line=lines.get(timeout=8)
        if line is None:raise RuntimeError('Node RPC driver exited before request')
        raw=line.rstrip(b'\r\n');q=parse(raw)
        self.assertEqual(q['action'],action);self.assertEqual(q['payload']['scope'],self.scope)
        return raw,q
    def _nx_send(self,proc,receipt):
        proc.stdin.write(receipt+b'\n');proc.stdin.flush()
    def _nx_exchange(self,proc,lines,action,tamper=False):
        raw,q=self._nx_raw(lines,action)
        receipt=self.sup.submit_exact(self.endpoint,self.client('client'),self.pin,raw)
        if tamper:
            outer=parse(unb64(parse(receipt)['payload']));sig=outer['result']['grant']['signature']
            outer['result']['grant']['signature']=('A' if sig[0]!='A' else 'B')+sig[1:]
            receipt=canonical(self.env(outer,self.witnesskey))
        self._nx_send(proc,receipt);return raw,q
    def _nx_done(self,proc,lines):
        result=json.loads(lines.get(timeout=8));proc.stdin.close()
        self.assertEqual(proc.wait(timeout=8),0,proc.stderr.read());return result
    def test_new_ts_actual_slot_and_historical_settle(self):
        with self._nx_child('effect') as (proc,lines):
            self._nx_exchange(proc,lines,mod.RESERVE);self.check_target(self.before)
            self._nx_exchange(proc,lines,ISSUE_EFFECT);self.check_target(self.before)
            raw,q=self._nx_exchange(proc,lines,CONSUME_EFFECT)
            result=json.loads(lines.get(timeout=4))
            self.assertEqual(result['status'],'CONSUMPTION_OBSERVED_UNKNOWN');self.assertFalse(result['effectAuthorized'])
            row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['status'],'UNKNOWN')
            # Native slot, NOT the TypeScript status, is the only effect gate.
            with self.sup.lock:
                self.check_target(self.before);self.sup.check(self.scope)
                consumed=self.sup._take_verified_consumption(raw)
                self.assertEqual(consumed,dh(row['effect']));self.assertEqual(result['consumptionSha256'],consumed)
                os.lseek(self.fd,0,os.SEEK_SET);need(os.write(self.fd,self.after)==len(self.after))
                os.ftruncate(self.fd,len(self.after));os.fsync(self.fd)
                self.check_target(self.after);self.sup.check(self.scope)
            proc.stdin.close();self.assertEqual(proc.wait(timeout=8),0,proc.stderr.read())
        with self.assertRaises(Exception):self.sup._take_verified_consumption(raw)
        self.assertEqual(self.effect_signs,2)
        self.custody.shutdown();self.custody.server_close();self.ct.join(3);self.custody=None
        with self._nx_child('status') as (proc,lines):
            status=self._nx_done(proc,lines);self.assertEqual(status['effectState'],'CONSUMED');self.assertEqual(status['effectConsumptionSha256'],consumed);self.assertFalse(status['effectAuthorized'])
        v=self.scope;self.archive=self.env({'domain':TERMINAL,'decision':'ORIGINAL_TERMINAL_EVIDENCE',**self.common(v,'APPLIED'),'evidenceSha256':sha(self.target.read_bytes()),'issuedMs':ms()},self.writerkeys[v['writer']])
        path=self.p/'ts-r9-terminal-signed.json';path.write_bytes(canonical(self.archive));base.base.acl(path);av,af=base.base.identity(path)
        settlement={'reservationSha256':dh(v),'outcome':'APPLIED','terminalEvidenceSha256':dh(self.archive)}
        self.a=mod.ArchiveEnrollment(path.resolve(),av,af,settlement['terminalEvidenceSha256'],self.rr['registrationSha256'],'CONSUMED',consumed)
        with self._nx_child('history',settlement) as (proc,lines):
            raw,q=self._nx_raw(lines,SETTLE);self.start_history(raw)
            self._nx_send(proc,self.sup.submit_exact(self.endpoint,self.client('client'),self.pin,raw))
            result=self._nx_done(proc,lines)
        self.assertEqual(result['status'],'SETTLED');self.assertEqual(result['effectConsumptionSha256'],consumed);self.assertFalse(result['effectAuthorized'])
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],v);self.sup.close()
        print('NX_AI02_R9_TS_SLOT_FIXED_EFFECT_HISTORICAL PASS',flush=True)
    def test_new_ts_reject_inner_grant_after_durable_consume(self):
        with self._nx_child('effect') as (proc,lines):
            self._nx_exchange(proc,lines,mod.RESERVE);self._nx_exchange(proc,lines,ISSUE_EFFECT)
            raw,q=self._nx_exchange(proc,lines,CONSUME_EFFECT,True)
            proc.stdin.close();self.assertNotEqual(proc.wait(timeout=8),0)
            self.assertIn(b'RECOVERY_RUNTIME_SIGNATURE_DENIED',proc.stderr.read());self.assertIsNone(lines.get(timeout=2))
        self.sup.cancel()
        with self.assertRaises(Exception):self.sup._take_verified_consumption(raw)
        row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['status'],'UNKNOWN');self.assertEqual(row['effect']['state'],'CONSUMED');self.check_target(self.before)
        print('NX_AI02_R9_TS_TAMPERED_INNER_GRANT_UNKNOWN PASS',flush=True)
    def test_new_ts_native_loss_after_commit_no_write(self):
        with self._nx_child('effect') as (proc,lines):
            self._nx_exchange(proc,lines,mod.RESERVE);self._nx_exchange(proc,lines,ISSUE_EFFECT)
            raw,q=self._nx_raw(lines,CONSUME_EFFECT);original=self.remote.observe;reached=[]
            def observe(request,principal,command,stage):
                if request['action']==CONSUME_EFFECT and stage=='BEFORE_CONFIRM':
                    reached.append(stage);self.sup.cancel()
                return original(request,principal,command,stage)
            self.remote.observe=observe
            with self.assertRaises(Exception):self.sup.submit_exact(self.endpoint,self.client('client'),self.pin,raw)
            proc.stdin.close();self.assertNotEqual(proc.wait(timeout=8),0)
            self.assertIsNone(lines.get(timeout=2));self.assertEqual(reached,['BEFORE_CONFIRM'])
        row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['status'],'UNKNOWN');self.assertEqual(row['effect']['state'],'CONSUMED')
        self.check_target(self.before);self.assertEqual(self.effect_signs,1)
        print('NX_AI02_R9_TS_NATIVE_LOSS_CONSUMED_NO_WRITE PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(NewCases(n) for n in NewCases.__dict__ if n.startswith('test_new_ts_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
