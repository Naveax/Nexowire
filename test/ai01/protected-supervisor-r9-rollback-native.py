"""New affected integration only. Real SCM service object create/delete in
isolated hosted Windows LAB, same original R9 intent, separate rollback
slot, actual native Job retirement. The service is NEVER started.
Not a Nexowire product installer or signed release acceptance. Independent
test signer/fence policy and scratch source artifacts only.
"""
import contextlib,importlib.util,json,os,queue,ssl,subprocess,sys,threading,time,unittest
from pathlib import Path
from dataclasses import replace
from provider import canonical,dh,sha,b64,unb64,parse,need,ms
from test_provider import read,keypin
from installer_rollback import CONSUME_ROLLBACK,SETTLE_ROLLBACK,PURPOSE,GRANT,NATIVE,FENCE,CONSENT,TERMINAL_ROLLBACK
from historical_writer import TERMINAL
from effect_supervisor_adapter import RemoteEffectBoundary,PATH
from serve import Application
REPO=Path(os.environ['NX_REPO']);AI02=Path(os.environ['NX_AI02'])
spec=importlib.util.spec_from_file_location('merged_delivery_base',REPO/'test/ai01/protected-supervisor-r9-delivery-composition.py')
delivery=importlib.util.module_from_spec(spec);sys.modules[spec.name]=delivery;spec.loader.exec_module(delivery)
mod=delivery.mod;host=delivery.host
class Cases(delivery.Cases):
    def prepare_lab_target(self):
        super().prepare_lab_target()
        self.ledger_path=self.p/'original-attempt-ledger.json'
        self.ledger_path.write_bytes(canonical({'state':'BEFORE','target':'disposable-disabled-service'}))
        self.original_ledger_sha=sha(self.ledger_path.read_bytes())
        host.pipe.base.base.acl(self.ledger_path)
        self.service=None
    def make_scope(self):
        v=self.ws();self.ledger=self.original_ledger_sha;self.policy=sha(b'LAB SCM disabled service policy')
        release=sha(b'nexowire.installer.release-set.v1\0'+b''.join(bytes.fromhex(z) for _,z in self.artifacts))
        self.service='NX-R9-LAB-'+v['operationId']
        # Explicit test policy binds the fixed SCM operation to the original
        # attempt; this is NOT the signed Nexowire product release policy.
        self.policy=dh({'service':self.service,'action':'create-disabled-service','binary':str(self.lab_worker),'startType':'disabled'})
        intent=sha(b'nexowire.installer.original-intent.v1\0'+bytes([2])+v['operationId'].encode('ascii')+
            b''.join(bytes.fromhex(vv) for vv in (v['operationNonce'],v['registrationSha256'],v['fileIdentitySha256'],self.ledger,self.policy,release)))
        return {**v,'intentSha256':intent}
    def scm_command(self,*args,ok=True):
        result=subprocess.run([str(Path(os.environ['SystemRoot'])/'System32/sc.exe'),*args],capture_output=True,text=True,timeout=5)
        if ok:self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        return result
    def service_absent(self):
        r=self.scm_command('query',self.service,ok=False)
        self.assertEqual(r.returncode,1060,r.stdout+r.stderr)
    def service_present(self):
        r=self.scm_command('qc',self.service);self.assertIn('DISABLED',r.stdout);self.assertIn(str(self.lab_worker),r.stdout)
        return r.stdout
    def teardown_client(self):
        super().teardown_client()
    def tearDown(self):
        try:
            if getattr(self,'service',None):self.scm_command('delete',self.service,ok=False)
        finally:super().tearDown()
    def start_client(self,phase=None):
        v=self.scope;c=delivery.client.NewCases._nx_node_config(self,v)
        b=parse(self.installer.original_binding_bytes);original={k:z for k,z in b.items() if k!='releaseSetSha256'}
        original.update(releaseFileSha256=[z for _,z in self.artifacts],head=v['head'])
        c['durableOperations']['ordinaryEffect']={**self.c['ordinaryEffect'],'installerIntent':{'binding':b,'original':original}}
        if phase:
            # Use the same full forward record already verified by the Python owner.
            self.assertEqual(self.sup._rollback_forward,self.forward_record)
            c['durableOperations']['ordinaryEffect']['installerRollback']={'phase':phase,
                'forwardRecord':parse(canonical(self.forward_record)),
                'forwardConsumptionSha256':dh(self.forward_record),'forwardSessionBinding':self.forward_record['sessionBinding'],
                'forwardTerminalEvidenceSha256':sha(self.forward_archive_path.read_bytes()),
                'currentLedgerEvidenceSha256':sha(self.ledger_path.read_bytes()),
                'heldArtifactsSha256':self.sup.native.held_artifacts_sha256}
            if phase=='SETTLE':
                c['durableOperations']['ordinaryEffect']['installerRollback'].update(
                    rollbackConsumptionSha256=dh(self.rollback_record),rollbackSessionBinding=self.rollback_record['sessionBinding'],
                    rollbackOutcome='APPLIED',rollbackTerminalEvidenceSha256=sha(self.rollback_terminal_path.read_bytes()))
        cfg=self.p/'node-rollback.json';cfg.write_text(json.dumps({'action':'effect','phase':phase,'config':c,
            'operation':{k:v[k] for k in ('writer','operationId','operationNonce','intentSha256','head')},
            'approval':b64(self.approved)}),encoding='utf8')
        self.node=subprocess.Popen(['node',str(REPO/'test/ai01/r9-rollback-client.cjs'),str(cfg)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        self.rd=os.dup(self.node.stdout.fileno());self.wr=os.dup(self.node.stdin.fileno())
        self.node.stdout.close();self.node.stdin.close()
        self.exchange_owner=mod.PrivateEffectExchange(self.sup,self.endpoint,self.client('client'),self.pin,self.rd,self.wr)
        self.exchange_thread=threading.Thread(target=self.exchange_owner.serve,daemon=True);self.exchange_thread.start()
        self.node_lines=queue.Queue()
        def pump():
            for line in self.node.stderr:self.node_lines.put(line)
            self.node_lines.put(None)
        self.node_thread=threading.Thread(target=pump,daemon=True);self.node_thread.start()
    def client_status(self,status):
        log=[];until=time.monotonic()+15
        while time.monotonic()<until:
            line=self.node_lines.get(timeout=max(.1,until-time.monotonic()))
            if line is None:break
            log.append(line)
            if line.startswith(b'NX_TS_DELIVERY_STATUS '):
                result=json.loads(line.split(b' ',1)[1]);self.assertEqual(result['status'],status);self.assertFalse(result['effectAuthorized'])
                if status!='SETTLED':self.await_ack()
                return result
        self.fail(b''.join(log))
    def retire(self):
        result=self.sup.retire_native_observation()
        self.assertEqual(result['observation'],'OLD_JOB_EMPTY_STATUS_ONLY')
        self.assertEqual(result['scopeSha256'],dh(self.scope))
        self.teardown_client();self.assertEqual(self.host.wait(timeout=5),0);self.host.stderr.close()
        return result
    def start_rollback(self,phase='CONSUME'):
        e=replace(self.e,worker=self.lab_worker.resolve(),worker_sha256=sha(self.lab_worker.read_bytes()));v=self.scope
        args=[os.environ['NX_HOST_RELAY'],str(e.worker),e.worker_sha256,str(e.descriptor),e.descriptor_sha256,
            dh(v),v['operationNonce'],v['intentSha256'],v['registrationSha256'],v['operationId'],
            v['fileIdentitySha256'],self.ledger,self.policy,str(os.getpid())]
        for p,d in self.artifacts:args.extend((str(p),d))
        args.extend((str(self.ledger_path),sha(self.ledger_path.read_bytes()),str(self.forward_archive_path),
            sha(self.forward_archive_path.read_bytes()),dh(self.forward_record)))
        if phase=='SETTLE':
            args.extend((str(self.rollback_terminal_path),sha(self.rollback_terminal_path.read_bytes()),
                dh(self.rollback_record),self.rollback_record['sessionBinding'],'APPLIED'))
        self.host=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,close_fds=True)
        rd=os.dup(self.host.stdout.fileno());wr=os.dup(self.host.stdin.fileno());self.host.stdout.close();self.host.stdin.close()
        def pin(key):
            p=keypin(key);return mod.SignerPin(p['publicKeyPem'].encode(),p['spkiSha256'])
        rb=mod.RollbackEnrollment(canonical(self.forward_record),self.forward_archive_path.read_bytes(),
            sha(self.ledger_path.read_bytes()),pin(self.writerkeys['MANUAL']),phase,
            canonical(self.rollback_record) if phase=='SETTLE' else None,'APPLIED' if phase=='SETTLE' else None,
            self.rollback_terminal_path.read_bytes() if phase=='SETTLE' else None)
        self.sup=mod.InstallerRollbackSupervisor(e,v,pin(self.consent_key),pin(self.effect_key),
            native_host=mod.NativeHostChannel(rd,wr),installer=self.installer,rollback=rb)
        self.custody.supervisor=self.sup
        self.assert_artifacts_held()
        for f in (self.ledger_path,self.forward_archive_path)+((self.rollback_terminal_path,) if phase=='SETTLE' else ()):
            with self.assertRaises(PermissionError):
                with f.open('r+b'):pass
    def install_rollback_policy(self):
        self.c['installerRollback']=True;self.c['principals'][0]['actions'] += [CONSUME_ROLLBACK,SETTLE_ROLLBACK]
        policy=self.g.upstream.policy;prior=policy.hold;prior_sign=policy.sign_ordinary_effect;outer=self
        @contextlib.contextmanager
        def hold(*args):
            with prior(*args) as ev:
                q=args[5];p=q['payload']
                if q['action'] in (CONSUME_ROLLBACK,SETTLE_ROLLBACK):
                    settling=q['action']==SETTLE_ROLLBACK
                    v=p['scope'];g=outer.effect_guard
                    need(args[4]==outer.fp and v==outer.scope and unb64(p['operatorEvidence'])==outer.approved)
                    if settling:outer.service_absent()
                    else:outer.service_present()
                    outer.assert_artifacts_held()
                    need(outer.forward_observation['scopeSha256']==dh(v) and
                        outer.forward_observation['observation']=='OLD_JOB_EMPTY_STATUS_ONLY' and
                        outer.forward_record==read(outer.j)[2]['ordinaryWriter']['effect'])
                    need(p['currentLedgerEvidenceSha256']==sha(outer.ledger_path.read_bytes()) and
                        p['forwardTerminalEvidenceSha256']==sha(outer.forward_archive_path.read_bytes()))
                    # Actual Windows identity commitment, independently
                    # recomputed from the 13 enrolled files, not request echo.
                    pairs=[]
                    for path,d in outer.artifacts:
                        vol,fid=host.pipe.base.base.identity(path)
                        pairs.append({'sha256':d,'fileIdentitySha256':dh(['nexowire.installer.ntfs-identity.v1',vol,fid])})
                    need(g.held_artifacts_sha256==dh(['nexowire.installer.held-artifacts.v1',pairs]))
                    common={'purpose':PURPOSE,'scopeSha256':dh(v),'reservationSha256':dh(v),'attemptId':v['operationId'],
                        'operationNonce':v['operationNonce'],'intentSha256':v['intentSha256'],'originalBindingSha256':dh(p['originalBinding']),
                        'releaseFileSha256':p['releaseFileSha256'],'rollbackInventorySha256':p['releaseFileSha256'][11],
                        'rollbackArchiveSha256':p['releaseFileSha256'][8],'forwardConsumptionSha256':p['forwardConsumptionSha256'],
                        'forwardTerminalEvidenceSha256':p['forwardTerminalEvidenceSha256'],'currentLedgerEvidenceSha256':p['currentLedgerEvidenceSha256'],
                        'principal':args[4],'registrationSha256':v['registrationSha256'],'fileIdentitySha256':v['fileIdentitySha256'],
                        'sessionBinding':g.session_binding,'liveBinding':g.binding,'heldArtifactsSha256':g.held_artifacts_sha256,
                        'requestSha256':dh(q),'nonce':q['nonce']}
                    if settling:
                        need(outer.rollback_observation['observation']=='OLD_JOB_EMPTY_STATUS_ONLY' and
                             outer.rollback_observation['scopeSha256']==dh(v) and
                             outer.rollback_record==read(outer.j)[2]['ordinaryWriter']['rollback']['consumption'] and
                             p['rollbackTerminalEvidenceSha256']==sha(outer.rollback_terminal_path.read_bytes()))
                        common.update({k:p[k] for k in ('rollbackConsumptionSha256','rollbackOutcome','rollbackTerminalEvidenceSha256')})
                        ev.rollback_terminal=parse(outer.rollback_terminal_path.read_bytes())
                    # Scoped LAB policy only. No production release signatures,
                    # cross-restore permanent fence or HSM claim.
                    now=ms()
                    for attr,key,domain,decision,extra in (
                        ('rollback_native_evidence',outer.writerkeys['MANUAL'],NATIVE,'HELD_INSTALLER_ARTIFACTS_AND_LEDGER',
                            {'originalLedgerVerified':True,'currentLedgerVerified':True,'sameAttemptLedgerVerified':True,'rollbackInventoryVerified':True,'rollbackReleasePolicyVerified':True}),
                        ('rollback_fence',outer.writerkeys['MANUAL'],FENCE,'ROLLBACK_OPERATION_PERMANENTLY_FENCED' if settling else 'FORWARD_OPERATION_PERMANENTLY_FENCED',{'permanentlyFenced':True}),
                        ('rollback_consent',outer.consent_key,CONSENT,'SETTLE_ROLLBACK_ONLY' if settling else 'CONSUME_ROLLBACK_ONCE',{'operatorEvidenceSha256':sha(outer.approved)})):
                        setattr(ev,attr,outer.env({'domain':domain,'decision':decision,**common,**extra,'issuedMs':now,'expiresMs':now+3000},key))
                    ev.rollback_forward_terminal=parse(outer.forward_archive_path.read_bytes())
                yield ev
        policy.hold=hold
        def sign(raw):
            if parse(raw)['domain']==GRANT:
                record=parse(raw)['consumption'];n,d,state=read(outer.j)
                need(state['ordinaryWriter']['rollback']['consumption']==record and state['ordinaryWriter']['effect']==outer.forward_record)
            return prior_sign(raw)
        policy.sign_ordinary_effect=sign
        self.server.app=Application(self.c,self.witnesskey.public_key(),None,self.g)
    def test_phase_union_and_separate_terminal_settlement(self):
        self.service_absent();self.start_client()
        result=self.client_status('CONSUMPTION_OBSERVED_UNKNOWN')
        row=read(self.j)[2]['ordinaryWriter'];self.forward_record=row['effect']
        self.assertEqual(result['consumptionSha256'],dh(self.forward_record))
        with self.sup.lock:
            raw=self.sup._slot[0];self.assertEqual(self.sup._take_verified_consumption(raw),dh(self.forward_record))
            self.scm_command('create',self.service,'binPath=','"'+str(self.lab_worker)+'"','start=','disabled','type=','own')
            observed=self.service_present();self.sup.check(self.scope)
        self.ledger_path.write_bytes(canonical({'state':'FORWARD_APPLIED','attempt':self.scope['operationId'],'service':self.service,'serviceConfigSha256':sha(observed.encode())}))
        self.forward_archive_path=self.p/'forward-applied.json'
        v=self.scope;archive=self.env({'domain':TERMINAL,'decision':'ORIGINAL_TERMINAL_EVIDENCE',**self.common(v,'APPLIED'),
            'evidenceSha256':sha(observed.encode()),'issuedMs':ms()},self.writerkeys['MANUAL'])
        self.forward_archive_path.write_bytes(canonical(archive));host.pipe.base.base.acl(self.forward_archive_path)
        self.forward_observation=self.retire()
        self.install_rollback_policy();self.start_rollback()
        self.start_client('CONSUME');result=self.client_status('ROLLBACK_CONSUMPTION_OBSERVED_UNKNOWN')
        row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['effect'],self.forward_record)
        self.assertEqual(row['status'],'UNKNOWN');self.assertIsNone(row['rollback']['terminal'])
        consumed=dh(row['rollback']['consumption']);self.assertEqual(result['rollbackConsumptionSha256'],consumed)
        with self.sup.lock:
            raw=self.sup._slot[0];self.assertEqual(self.sup._take_verified_rollback(raw),consumed)
            self.scm_command('delete',self.service);self.service_absent();self.sup.check(self.scope)
        self.rollback_record=row['rollback']['consumption']
        self.rollback_observation=self.retire()
        self.assertEqual(read(self.j)[2]['ordinaryWriter'],row);self.check_target(self.before)
        # New phase: current ledger and separately signed rollback terminal,
        # original forward archive immutable. Actual SCM absence readback.
        self.service_absent()
        self.ledger_path.write_bytes(canonical({'state':'ROLLBACK_APPLIED','attempt':v['operationId'],'service':self.service}))
        self.rollback_terminal_path=self.p/'rollback-applied.json'
        terminal={'domain':TERMINAL_ROLLBACK,'decision':'ORIGINAL_ROLLBACK_TERMINAL_EVIDENCE','purpose':PURPOSE,
            'reservationSha256':dh(v),'attemptId':v['operationId'],'scopeSha256':dh(v),'operationNonce':v['operationNonce'],
            'intentSha256':v['intentSha256'],'forwardConsumptionSha256':dh(self.forward_record),
            'rollbackConsumptionSha256':dh(self.rollback_record),'rollbackInventorySha256':self.artifacts[11][1],
            'currentLedgerEvidenceSha256':sha(self.ledger_path.read_bytes()),'outcome':'APPLIED',
            'evidenceSha256':dh({'service':self.service,'actualScmAbsent':True}),'issuedMs':ms()}
        self.rollback_terminal_path.write_bytes(canonical(self.env(terminal,self.writerkeys['MANUAL'])))
        host.pipe.base.base.acl(self.rollback_terminal_path)
        # A real settlement-only native relay must reject consume/TAKE
        # before any provider attempt, without changing the durable row.
        self.start_rollback('SETTLE')
        with self.assertRaises(Exception):
            self.sup.native.command('ROLLBACK_TAKE_DELIVERED '+' '.join(['1'*64]*3))
        self.sup.cancel();self.host.wait(timeout=5);self.host.stderr.close()
        self.assertEqual(read(self.j)[2]['ordinaryWriter'],row)
        print('NX_R9_PHASE settlement_native_rejects_consume_take_before_rpc PASS',flush=True)
        self.start_rollback('SETTLE')
        self.assertNotIn(self.sup.session_binding,(self.forward_record['sessionBinding'],self.rollback_record['sessionBinding']))
        signs=self.effect_signs
        self.start_client('SETTLE');result=self.client_status('SETTLED')
        self.assertEqual(result['rollbackConsumptionSha256'],consumed)
        self.assertEqual(result['rollbackOutcome'],'APPLIED')
        self.assertFalse(self.sup._pipe_ack);self.assertIsNone(self.sup._slot)
        self.assertEqual(self.effect_signs,signs)
        self.assertEqual(self.sup.state,'SETTLED')
        self.sup.close();self.teardown_client();self.assertEqual(self.host.wait(timeout=5),0);self.host.stderr.close()
        final=read(self.j)[2]['ordinaryWriter']
        self.assertEqual(final['effect'],self.forward_record);self.assertEqual(final['rollback']['consumption'],self.rollback_record)
        self.assertEqual(final['status'],'SETTLED');self.assertEqual(final['outcome'],'APPLIED')
        self.assertEqual(final['terminalEvidenceSha256'],sha(self.forward_archive_path.read_bytes()))
        self.assertEqual(final['rollback']['terminal']['terminalEvidenceSha256'],sha(self.rollback_terminal_path.read_bytes()))
        # Final status is the exact owner TS authenticated direct read path,
        # not a settlement pipe or grant readback.
        cfg=delivery.client.NewCases._nx_node_config(self,v)
        cfg['durableOperations'].pop('ordinaryEffect',None)
        path=self.p/'node-status.json'
        path.write_text(json.dumps({'action':'status','config':cfg,'reservationSha256':dh(v),'scope':v}),encoding='utf8')
        checkpoint=read(self.j)
        status=subprocess.run(['node',str(REPO/'test/ai01/r9-rollback-client.cjs'),str(path)],capture_output=True,text=True,timeout=15,check=True)
        line=next(line for line in status.stderr.splitlines() if line.startswith('NX_TS_DELIVERY_STATUS '))
        value=json.loads(line.split(' ',1)[1])
        self.assertEqual(value['rollbackState'],'SETTLED');self.assertEqual(value['rollbackConsumptionSha256'],consumed)
        self.assertEqual(value['rollbackTerminalEvidenceSha256'],sha(self.rollback_terminal_path.read_bytes()))
        self.assertEqual(value['terminalEvidenceSha256'],sha(self.forward_archive_path.read_bytes()))
        self.assertFalse(value['effectAuthorized']);self.assertNotIn('grant',value)
        self.assertEqual(read(self.j),checkpoint)
        print('NX_R9_PHASE exact_owner_distinct_settlement_10_stages_no_ack_no_signer_immutable_status PASS',flush=True)
if __name__=='__main__':
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Cases('test_phase_union_and_separate_terminal_settlement')])).wasSuccessful())
