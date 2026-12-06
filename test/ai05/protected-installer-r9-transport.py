"""Combined exact AI01 native host + AI02 verified ACK + AI05 signed
inventory test. Reuses the existing R9 and native host LAB harness.
No product action, fake APPLIED, second supervisor, or production signer.
"""
import importlib.util,os,sys,subprocess,json,time,unittest
from pathlib import Path
from provider import canonical,dh,sha,need,b64
from test_provider import read
REPO=Path(os.environ['NX_REPO'])
AI02=Path(os.environ['NX_AI02'])
CANDIDATE=Path(os.environ['NX_INSTALLER_REPO'])
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
host=load('host_relay_existing',REPO/'test/ai01/protected-supervisor-r9-host-relay.py')
client=load('ts_client_existing',AI02/'test/ai02/r9-effect-client.py')
mod=host.mod
class Cases(host.Cases):
    def prepare_lab_target(self):
        # Existing exact native launcher test TU and protected worker image.
        root=self.p/'host-artifacts';root.mkdir();host.pipe.base.base.acl(root)
        self.lab_worker=root/'windows-protected-supervisor-worker.exe'
        self.lab_worker.write_bytes(host.pipe.base.base.WORKER.read_bytes());host.pipe.base.base.acl(self.lab_worker)
        self.original=self.ws()
        raw=subprocess.check_output(['node','--experimental-strip-types',str(CANDIDATE/'test/fixtures/windows-installer-r9-original-intent.mjs'),
            json.dumps(self.original,separators=(',',':'))],env={**os.environ,'TEMP':str(self.p),'TMP':str(self.p)},text=True,timeout=90)
        self.plan=json.loads(raw)
        self.artifacts=[(Path(p),d) for p,d in self.plan['releaseFiles']]
        self.ledgers=[(Path(p),d) for p,d in self.plan['ledgers']]
        self.before=tuple(d for _,d in self.artifacts)
        self.assertEqual(len(self.artifacts),13)
    def make_scope(self):
        self.ledger=self.plan['binding']['ledgerEvidenceSha256'];self.policy=self.plan['binding']['policySha256']
        return {**self.original,**self.plan['operation']}
    def check_target(self,content):
        super().check_target(content)
        for p,d in self.ledgers:self.assertEqual(sha(p.read_bytes()),d)
    def test_installer_signed_inventory_actual_ts_ack_and_take(self):
        self.assertIsInstance(self.sup.native,mod.HostNativeWorker);self.assert_artifacts_held()
        c=client.NewCases._nx_node_config(self,self.scope)
        c['durableOperations']['ordinaryEffect']={**self.c['ordinaryEffect'],
            'installerIntent':{'binding':self.plan['binding'],'original':self.plan['enrolled']}}
        result=self.p/'ts-ack-status.json';cfg=self.p/'ts-ack-config.json'
        cfg.write_text(json.dumps({'action':'effect','config':c,'operation':self.plan['operation'],
            'approval':b64(self.approved),'labResultFile':str(result)}),encoding='utf8')
        proc=subprocess.Popen(['node',str(AI02/'test/ai02/r9-installer-ack-client.cjs'),str(cfg)],
            stdin=self.out_r,stdout=self.in_w,stderr=subprocess.PIPE,close_fds=True)
        self.close_fd('out_r');self.close_fd('in_w')
        try:
            deadline=time.monotonic()+10
            while time.monotonic()<deadline and not(result.exists() and self.sup._pipe_ack):
                if proc.poll() is not None:raise AssertionError(proc.stderr.read().decode())
                time.sleep(.002)
            self.assertTrue(result.exists(),'TS verified consumption status missing')
            self.assertTrue(self.sup._pipe_ack,'actual ACK not accepted')
            with self.sup.lock:
                self.assert_artifacts_held()
                row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['scope'],self.scope)
                self.assertEqual(row['status'],'UNKNOWN');self.assertEqual(row['effect']['state'],'CONSUMED')
                raw=self.sup._slot[0]
                consumed=self.sup._take_verified_consumption(raw)
                self.assertEqual(consumed,dh(row['effect']))
                self.assert_artifacts_held()
            status=json.loads(result.read_bytes())
            self.assertEqual(status,{'status':'CONSUMPTION_OBSERVED_UNKNOWN','reservationSha256':dh(self.scope),'consumptionSha256':consumed,'effectAuthorized':False})
            # No product action: this LAB approval is custody/transport only.
            self.assertEqual(read(self.j)[2]['ordinaryWriter'],row);self.check_target(self.before)
            with self.assertRaises(Exception):self.sup._take_verified_consumption(raw)
            self.await_state('UNKNOWN')
            print('NX_INSTALLER_R9 final_owner_AI02_ACK_native_delivery_13_signed_inventory_inputs_one_use_UNKNOWN PASS',flush=True)
        finally:
            if proc.poll() is None:proc.kill()
            proc.wait(timeout=5);proc.stderr.close()
    def test_installer_actual_lost_response_same_host(self):
        q=self.issued_pipe();self.assert_artifacts_held()
        # Close the real anonymous reply reader before CONSUME. The issuer
        # must commit once; no delivery ACK, no host slot, no action.
        self.close_fd('out_r');self.send(canonical(q))
        self.await_state('UNKNOWN');self.assert_burned_no_action()
        self.assertIsNone(self.sup._slot);self.assertFalse(self.sup._pipe_ack)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],self.scope)
        self.assertEqual(self.host.wait(timeout=5),0)
        print('NX_INSTALLER_R9 final_owner_lost_reply_13_artifacts_original_ledger_UNKNOWN_preserved PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Cases(n) for n in Cases.__dict__ if n.startswith('test_installer_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
