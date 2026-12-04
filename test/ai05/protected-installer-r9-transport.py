"""Installer-specific R9 integration using exact AI01 provider fixture.
Positive independent consumption + actual 13 retained release handles.
No product effect, no APPLIED archive, no synthetic rollback permission.
The LAB consent intentionally tests the slot without executing an installer."""
import contextlib,importlib.util,os,ssl,sys,threading,unittest,subprocess,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from provider import canonical,dh,sha,need,parse,unb64,b64,ms
from test_provider import read,keypin,h,u
from ordinary_effect import ISSUE_EFFECT,CONSUME_EFFECT,CONSENT,TICKET,terminal_binding
from historical_writer import STATUS,SETTLE,TERMINAL
from effect_supervisor_adapter import RemoteEffectBoundary,PATH
from serve import Application
REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('history_cases',REPO/'test/ai01/protected-supervisor-history-transport.py')
base=importlib.util.module_from_spec(spec);sys.modules[spec.name]=base;spec.loader.exec_module(base)
mod=base.mod

class Cases(base.Cases):
    def setUp(self):
        super().setUp()
        self.effect_key=Ed25519PrivateKey.generate();self.consent_key=Ed25519PrivateKey.generate()
        original=self.ws()
        candidate=Path(os.environ['NX_INSTALLER_REPO'])
        env={**os.environ,'TEMP':str(self.p),'TMP':str(self.p)}
        raw=subprocess.check_output(['node','--experimental-strip-types',str(candidate/'test/fixtures/windows-installer-r9-original-intent.mjs'),json.dumps(original,separators=(',',':'))],
            env=env,text=True,timeout=90)
        plan=json.loads(raw);self.release_files=tuple((Path(p),d) for p,d in plan['releaseFiles'])
        self.ledgers=tuple((Path(p),d) for p,d in plan['ledgers'])
        self.scope={**original,**plan['operation']}
        self.installer=mod.InstallerEnrollment(canonical(plan['binding']),canonical(original['head']),self.release_files)
        self.approved=canonical({'domain':'nexowire.lab.installer.custody-only.v1','intentSha256':self.scope['intentSha256'],
            'attemptId':self.scope['operationId'],'noProductEffect':True})
        self.c['ordinaryEffect']={'consentKey':keypin(self.consent_key),'signerKey':keypin(self.effect_key)}
        self.c['principals'][0]['actions'] += [ISSUE_EFFECT,CONSUME_EFFECT]
        stable={k:z for k,z in self.scope.items() if k not in ('writer','operationId','operationNonce','intentSha256','head')}
        kp=keypin(self.witnesskey);self.e=mod.Enrollment(self.desc.resolve(),self.descsha,self.vol,self.fid,canonical(stable),
            self.fp,self.observerfp,base.WORKER,sha(base.WORKER.read_bytes()),kp['publicKeyPem'].encode(),kp['spkiSha256'])
        def pin(key):
            p=keypin(key);return mod.SignerPin(p['publicKeyPem'].encode(),p['spkiSha256'])
        self.sup=mod.EffectSupervisor(self.e,self.scope,pin(self.consent_key),pin(self.effect_key),installer=self.installer)
        self.pid=self.sup.native.p.pid
        self.check_release()
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'supervisor.pem',self.p/'supervisor.key');ctx.load_verify_locations(self.p/'ca.pem')
        self.custody=mod.CustodyServer(('127.0.0.1',0),ctx,self.sup);self.ct=threading.Thread(target=self.custody.serve_forever,daemon=True);self.ct.start()
        self.remote=RemoteEffectBoundary(f'https://127.0.0.1:{self.custody.server_port}{PATH}',self.client('observer'),self.sup_pin,self.fp,self.nativefile)
        policy=self.g.upstream.policy;original=policy.hold;outer=self
        policy.writer_boundary=self.remote.writer_boundary
        @contextlib.contextmanager
        def effect_boundary(q,principal):
            with outer.remote.effect_boundary(q,principal) as guard:
                outer.effect_guard=guard
                try:yield guard
                finally:outer.effect_guard=None
        policy.effect_boundary=effect_boundary
        @contextlib.contextmanager
        def hold(*args):
            with original(*args) as e:
                q=args[5];act=q['action']
                if act in (ISSUE_EFFECT,CONSUME_EFFECT):
                    p=q['payload'];v=p['scope']
                    need(v==outer.scope and unb64(p['operatorEvidence'])==outer.approved and args[4]==outer.fp)
                    outer.check_release();g=outer.effect_guard;row=read(outer.j)[2]['ordinaryWriter'];record=row['effect']
                    need(row['scope']==v and row['reservationSha256']==dh(v) and record['sessionBinding']==g.session_binding)
                    common={'scopeSha256':dh(v),'reservationSha256':dh(v),'operationNonce':v['operationNonce'],
                        'intentSha256':v['intentSha256'],'principal':args[4],'fileIdentitySha256':v['fileIdentitySha256'],
                        'registrationSha256':v['registrationSha256'],'sessionBinding':g.session_binding,
                        'reservationBinding':record['reservationBinding'],'reservationNonce':record['reservationNonce'],
                        'consentSpkiSha256':keypin(outer.consent_key)['spkiSha256'],'signerSpkiSha256':keypin(outer.effect_key)['spkiSha256']}
                    cv={'domain':CONSENT,'decision':'ISSUE_INTENT_ONLY' if act==ISSUE_EFFECT else 'CONSUME_INTENT_ONCE',
                        **common,'requestSha256':dh(q),'nonce':q['nonce'],'liveBinding':g.binding,
                        'ticketSha256':None if act==ISSUE_EFFECT else dh(parse(unb64(p['ticket']['payload']))),
                        'operatorEvidenceSha256':sha(outer.approved),'issuedMs':ms(),'expiresMs':ms()+4000}
                    e.ordinary_effect_consent=outer.env(cv,outer.consent_key)
                yield e
        policy.hold=hold
        self.effect_signs=0
        def sign(raw):
            v=parse(raw);n,d,row=read(outer.j)
            need(row['ordinaryWriter']['effect']['state']==('ISSUED' if v['domain']==TICKET else 'CONSUMED'))
            with outer.store.txn() as db:
                need(db.execute("SELECT seq,hash,pending_seq FROM checkpoint WHERE role='witness'").fetchone()==(n,d,None))
                need(db.execute('SELECT confirmed FROM authority').fetchone()==(1,))
            outer.sup.check(outer.scope);outer.check_release();outer.effect_signs+=1
            return outer.effect_key.sign(raw)
        policy.sign_ordinary_effect=sign
        self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g);self.server.app=self.app0
    def check_release(self):
        # Actual sharing denial on all 13 files, same worker PID and original
        # ledger bytes through reserve, ISSUE, CONSUME and live slot.
        need(self.sup.native.p.pid==self.pid and self.sup.native.p.poll() is None)
        for p,d in self.release_files:
            need(sha(p.read_bytes())==d)
            try:
                with p.open('r+b'):pass
            except PermissionError:pass
            else:raise AssertionError('release handle not held')
        self.check_preserved()
    def check_preserved(self):
        for p,d in (*self.release_files,*self.ledgers):need(sha(p.read_bytes())==d)
    def request(self,act,p):
        return {'domain':mod.DOMAIN,'action':act,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p}
    def submit(self,q):
        raw=self.sup.submit_exact(self.endpoint,self.client('client'),self.pin,canonical(q))
        return parse(unb64(parse(raw)['payload']))['result']
    def issued(self):
        v=self.scope
        r=self.submit(self.request(mod.RESERVE,{'scope':v}));self.assertIs(r['effectAuthorized'],False)
        p={'scope':v,'reservationSha256':dh(v),'operatorEvidence':b64(self.approved)}
        r=self.submit(self.request(ISSUE_EFFECT,p));self.assertIs(r['effectAuthorized'],False)
        self.check_release()
        return self.request(CONSUME_EFFECT,{**p,'ticket':r['ticket']})
    def test_installer_exact_original_live_consumption(self):
        q=self.issued();raw=canonical(q);r=self.submit(q)
        self.assertIs(r['effectAuthorized'],True);self.assertEqual(r['status'],'CONSUMED_ONCE_UNKNOWN')
        row=read(self.j)[2]['ordinaryWriter']
        self.assertEqual(row['scope'],self.scope);self.assertEqual(row['status'],'UNKNOWN')
        self.assertEqual(row['effect']['state'],'CONSUMED')
        with self.sup.lock:
            self.check_release();self.sup.check(self.scope)
            consumed=self.sup._take_verified_consumption(raw)
            self.assertEqual(consumed,dh(row['effect']))
            self.check_release();self.sup.check(self.scope)
        # No product effect is permitted by this fixture's independent
        # consent. Never fabricate APPLIED or settle from absence of a write.
        with self.assertRaises(Exception):self.sup._take_verified_consumption(raw)
        self.assertIsNotNone(self.sup.native.p.poll());self.assertEqual(self.effect_signs,2)
        self.check_preserved()
        self.assertEqual(read(self.j)[2]['ordinaryWriter'],row)
        print('NX_INSTALLER_R9 same_worker_13_handles_exact_original_intent_real_issue_consume_take UNKNOWN_PRESERVED no_product_effect PASS',flush=True)
    def test_installer_cancel_after_commit_keeps_original_unknown(self):
        q=self.issued();original=self.remote.observe;reached=[]
        def observe(request,principal,command,stage):
            if request['action']==CONSUME_EFFECT and stage=='BEFORE_CONFIRM':
                reached.append(stage);self.check_release();self.sup.cancel()
            return original(request,principal,command,stage)
        self.remote.observe=observe
        with self.assertRaises(Exception):self.submit(q)
        self.assertEqual(reached,['BEFORE_CONFIRM']);self.assertEqual(self.effect_signs,1)
        row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['scope'],self.scope);self.assertEqual(row['status'],'UNKNOWN')
        self.assertEqual(row['effect']['state'],'CONSUMED');self.check_preserved()
        self.assertEqual(self.sup.state,'UNKNOWN')
        with self.assertRaises(Exception):self.sup._take_verified_consumption(canonical(q))
        print('NX_INSTALLER_R9 after_commit_native_cancel_original_intent_inventory_ledger_preserved PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Cases(n) for n in Cases.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
