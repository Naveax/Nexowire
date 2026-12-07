"""Acceptance-only adapter: exact AI01 rollback LAB test, AI02 owner runtime.
No replacement host, provider, signer, or transport. Actual disabled SCM
object create/delete is isolated hosted LAB only; no production acceptance.
"""
import importlib.util,json,os,queue,subprocess,sys,threading,unittest
from pathlib import Path
from provider import parse,dh,sha,b64
AI01=Path(os.environ['NX_REPO'])
AI02=Path(os.environ['NX_AI02'])
spec=importlib.util.spec_from_file_location('ai01_exact_rollback_lab',AI01/'test/ai01/protected-supervisor-r9-rollback-native.py')
lab=importlib.util.module_from_spec(spec);sys.modules[spec.name]=lab;spec.loader.exec_module(lab)
class Cases(lab.Cases):
    def start_client(self,rollback=False):
        v=self.scope;c=lab.delivery.client.NewCases._nx_node_config(self,v)
        b=parse(self.installer.original_binding_bytes)
        original={k:z for k,z in b.items() if k!='releaseSetSha256'}
        original.update(releaseFileSha256=[z for _,z in self.artifacts],head=v['head'])
        c['durableOperations']['ordinaryEffect']={**self.c['ordinaryEffect'],'installerIntent':{'binding':b,'original':original}}
        if rollback:
            c['durableOperations']['ordinaryEffect']['installerRollback']={
                'phase':'CONSUME','forwardRecord':self.forward_record,
                'forwardConsumptionSha256':dh(self.forward_record),
                'forwardSessionBinding':self.forward_record['sessionBinding'],
                'forwardTerminalEvidenceSha256':sha(self.forward_archive_path.read_bytes()),
                'currentLedgerEvidenceSha256':sha(self.ledger_path.read_bytes()),
                'heldArtifactsSha256':self.sup.native.held_artifacts_sha256}
        cfg=self.p/'node-ai02-union.json'
        cfg.write_text(json.dumps({'action':'effect','rollback':rollback,'config':c,
            'operation':{k:v[k] for k in ('writer','operationId','operationNonce','intentSha256','head')},
            'approval':b64(self.approved)}),encoding='utf8')
        self.node=subprocess.Popen(['node',str(AI02/'test/ai02/r9-native-owner-union.cjs'),str(cfg)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        self.rd=os.dup(self.node.stdout.fileno());self.wr=os.dup(self.node.stdin.fileno())
        self.node.stdout.close();self.node.stdin.close()
        self.exchange_owner=lab.mod.PrivateEffectExchange(self.sup,self.endpoint,self.client('client'),self.pin,self.rd,self.wr)
        self.exchange_thread=threading.Thread(target=self.exchange_owner.serve,daemon=True);self.exchange_thread.start()
        self.node_lines=queue.Queue()
        def pump():
            for line in self.node.stderr:self.node_lines.put(line)
            self.node_lines.put(None)
        self.node_thread=threading.Thread(target=pump,daemon=True);self.node_thread.start()
if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Cases('test_actual_scm_object_and_distinct_rollback_slot')]))
    if result.wasSuccessful() and result.testsRun==1 and not result.skipped:
        print('NX_AI02_OWNER_UNION exact_ts_phase_and_forward_record_native_distinct_slot PASS',flush=True)
        raise SystemExit(0)
    raise SystemExit(1)
