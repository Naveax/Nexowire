"""New cross-owner integration: exact TS ACK, AI05 enrolled intent, existing
native owner and actual R9 issuer. No prior fixed-write or host tests rerun.
No install or arbitrary product effect; this exercises private slot delivery.
"""
import importlib.util,os,sys,subprocess,threading,queue,unittest,json,time
from pathlib import Path
from provider import canonical,dh,sha,b64,parse
from test_provider import read
REPO=Path(os.environ['NX_REPO']);AI02=Path(os.environ['NX_AI02'])
spec=importlib.util.spec_from_file_location('host_merge_base',REPO/'test/ai01/protected-supervisor-r9-host-relay.py')
host=importlib.util.module_from_spec(spec);sys.modules[spec.name]=host;spec.loader.exec_module(host)
mod=host.mod
spec=importlib.util.spec_from_file_location('exact_ai02_driver',AI02/'test/ai02/r9-effect-client.py')
client=importlib.util.module_from_spec(spec);sys.modules[spec.name]=client;spec.loader.exec_module(client)
class Cases(host.Cases):
    def setUp(self):
        # Use the existing issuer setup and native host, not synthetic pipe peer.
        host.pipe.base.Cases.setUp(self)
        self.node=None;self.exchange_owner=None
    def start_client(self):
        v=self.scope;c=client.NewCases._nx_node_config(self,v)
        b=parse(self.installer.original_binding_bytes)
        original={k:z for k,z in b.items() if k!='releaseSetSha256'}
        original.update(releaseFileSha256=[z for _,z in self.artifacts],head=v['head'])
        c['durableOperations']['ordinaryEffect']={**self.c['ordinaryEffect'],'installerIntent':{'binding':b,'original':original}}
        cfg=self.p/'node-delivery.json'
        cfg.write_text(json.dumps({'action':'effect','config':c,'operation':{k:v[k] for k in ('writer','operationId','operationNonce','intentSha256','head')},'approval':b64(self.approved)}),encoding='utf8')
        self.node=subprocess.Popen(['node',str(AI02/'test/ai02/r9-delivery-client.cjs'),str(cfg)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        rd=os.dup(self.node.stdout.fileno());wr=os.dup(self.node.stdin.fileno())
        self.node.stdout.close();self.node.stdin.close()
        self.rd=rd;self.wr=wr
        self.exchange_owner=mod.PrivateEffectExchange(self.sup,self.endpoint,self.client('client'),self.pin,rd,wr)
        self.exchange_thread=threading.Thread(target=self.exchange_owner.serve,daemon=True);self.exchange_thread.start()
        self.node_lines=queue.Queue()
        def pump():
            for line in self.node.stderr:self.node_lines.put(line)
            self.node_lines.put(None)
        self.node_thread=threading.Thread(target=pump,daemon=True);self.node_thread.start()
    def teardown_client(self):
        if self.node is not None:
            if self.node.poll() is None:self.node.kill()
            self.node.wait(timeout=5)
            self.exchange_owner.cancel();self.exchange_thread.join(6)
            os.close(self.rd);os.close(self.wr);self.node_thread.join(3);self.node.stderr.close()
            self.node=None
    def tearDown(self):
        try:self.teardown_client()
        finally:
            # No extra synthetic pipe from inherited setUp.
            host.pipe.base.Cases.tearDown(self)
            if getattr(self,'host',None):
                if self.host.poll() is None:self.host.kill()
                self.host.wait(timeout=5);self.host.stderr.close()
    def test_exact_ts_delivery_reaches_original_installer_slot(self):
        self.assert_artifacts_held();self.start_client()
        log=[];until=time.monotonic()+15;result=None
        while time.monotonic()<until:
            line=self.node_lines.get(timeout=max(.1,until-time.monotonic()))
            if line is None:break
            log.append(line)
            if line.startswith(b'NX_TS_DELIVERY_STATUS '):
                result=json.loads(line.split(b' ',1)[1]);break
        self.assertIsNotNone(result,b''.join(log))
        self.assertEqual(result['status'],'CONSUMPTION_OBSERVED_UNKNOWN');self.assertIs(result['effectAuthorized'],False)
        self.await_ack();self.assert_artifacts_held()
        row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['status'],'UNKNOWN')
        self.assertEqual(result['consumptionSha256'],dh(row['effect']))
        # Consume the private slot once under the same original held files,
        # NOT by interpreting TypeScript's status as a transferable permit.
        with self.sup.lock:
            raw=self.sup._slot[0];self.sup.check(self.scope)
            self.assertEqual(self.sup._take_verified_consumption(raw),dh(row['effect']))
            self.assert_artifacts_held()
        self.assertIsNone(self.sup._slot);self.check_target(self.before)
        self.teardown_client();self.await_state('UNKNOWN')
        self.assertEqual(read(self.j)[2]['ordinaryWriter'],row)
        print('NX_R9_UNIFIED actual_ts_verified_ack_native_host_original_installer_slot PASS',flush=True)
if __name__=='__main__':
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Cases('test_exact_ts_delivery_reaches_original_installer_slot')])).wasSuccessful())
