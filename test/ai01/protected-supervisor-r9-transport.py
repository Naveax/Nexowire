"""Windows R9 acceptance: real issuer, actual NTFS custody and two-hop mTLS.
The ONLY effect is fixed bytes to a disposable enrolled LAB file. Independent
consent, effect keys and terminal/fence proof are LAB only; no product effect."""
import contextlib,importlib.util,os,ssl,sys,threading,unittest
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
        self.prepare_lab_target()
        self.approved=b'Independent LAB fixed disposable file write approval'
        self.scope=self.make_scope()
        self.c['ordinaryEffect']={'consentKey':keypin(self.consent_key),'signerKey':keypin(self.effect_key)}
        self.c['principals'][0]['actions'] += [ISSUE_EFFECT,CONSUME_EFFECT]
        stable={k:z for k,z in self.scope.items() if k not in ('writer','operationId','operationNonce','intentSha256','head')}
        kp=keypin(self.witnesskey);self.e=mod.Enrollment(self.desc.resolve(),self.descsha,self.vol,self.fid,canonical(stable),
            self.fp,self.observerfp,base.WORKER,sha(base.WORKER.read_bytes()),kp['publicKeyPem'].encode(),kp['spkiSha256'])
        def pin(key):
            p=keypin(key);return mod.SignerPin(p['publicKeyPem'].encode(),p['spkiSha256'])
        self.sup=self.make_supervisor(self.e,self.scope,pin(self.consent_key),pin(self.effect_key))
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
                    outer.check_target(outer.before);g=outer.effect_guard;row=read(outer.j)[2]['ordinaryWriter'];record=row['effect']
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
            outer.sup.check(outer.scope);outer.check_target(outer.before);outer.effect_signs+=1
            return outer.effect_key.sign(raw)
        policy.sign_ordinary_effect=sign
        self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g);self.server.app=self.app0
    def prepare_lab_target(self):
        self.target=self.p/'fixed-disposable-r9-effect.bin';self.before=b'ORIGINAL';self.after=b'AUTHORIZED LAB EFFECT\\n'
        self.target.write_bytes(self.before);base.acl(self.target);vol,fid=base.identity(self.target)
        self.fd=os.open(self.target,os.O_RDWR|os.O_BINARY);st=os.fstat(self.fd);self.target_id=(st.st_dev,st.st_ino)
        self.intent=dh({'domain':'nexowire.lab.fixed-file-write.v1','volume':vol,'fileId':fid,
            'beforeSha256':sha(self.before),'afterSha256':sha(self.after)})
    def make_scope(self):return {**self.ws(),'intentSha256':self.intent}
    def make_supervisor(self,e,scope,consent,signer):return mod.EffectSupervisor(e,scope,consent,signer)
    def tearDown(self):
        if getattr(self,'fd',None) is not None:os.close(self.fd);self.fd=None
        super().tearDown()
    def check_target(self,content):
        a=os.fstat(self.fd);b=os.stat(self.target,follow_symlinks=False)
        need((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino)==self.target_id and self.target.read_bytes()==content)
    def common(self,v,outcome):
        row=read(self.j)[2].get('ordinaryWriter')
        return {**super().common(v,outcome),**(terminal_binding(row,outcome) if row and row['scope']==v else {})}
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
        self.check_target(self.before)
        return self.request(CONSUME_EFFECT,{**p,'ticket':r['ticket']})
    def test_r9_real_grant_fixed_effect_and_historical_terminal(self):
        q=self.issued();raw=canonical(q);r=self.submit(q)
        self.assertIs(r['effectAuthorized'],True);self.assertEqual(r['status'],'CONSUMED_ONCE_UNKNOWN')
        row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['status'],'UNKNOWN')
        # Only this fixed LAB action, under the SAME native session and
        # authenticated one-use slot. No generic action/production callback.
        with self.sup.lock:
            self.check_target(self.before);self.sup.check(self.scope)
            consumed=self.sup._take_verified_consumption(raw)
            self.assertEqual(consumed,dh(row['effect']))
            os.lseek(self.fd,0,os.SEEK_SET);need(os.write(self.fd,self.after)==len(self.after))
            os.ftruncate(self.fd,len(self.after));os.fsync(self.fd)
            self.check_target(self.after);self.sup.check(self.scope)
        with self.assertRaises(Exception):self.sup._take_verified_consumption(raw)
        self.assertIsNotNone(self.sup.native.p.poll());self.assertEqual(self.effect_signs,2)
        self.custody.shutdown();self.custody.server_close();self.ct.join(3);self.custody=None
        v=self.scope;self.archive=self.env({'domain':TERMINAL,'decision':'ORIGINAL_TERMINAL_EVIDENCE',
            **self.common(v,'APPLIED'),'evidenceSha256':sha(self.target.read_bytes()),'issuedMs':ms()},self.writerkeys[v['writer']])
        path=self.p/'r9-terminal-signed.json';path.write_bytes(canonical(self.archive));base.acl(path);av,af=base.identity(path)
        p={'scope':v,'reservationSha256':dh(v),'outcome':'APPLIED','terminalEvidenceSha256':dh(self.archive),
            'currentRegistrationSha256':self.rr['registrationSha256'],'operatorEvidence':b64(b'LAB independent explicit terminal settlement approval')}
        self.a=mod.ArchiveEnrollment(path.resolve(),av,af,p['terminalEvidenceSha256'],p['currentRegistrationSha256'],'CONSUMED',consumed)
        raw=canonical(self.request(SETTLE,p));self.start_history(raw)
        result=parse(unb64(parse(self.sup.submit_exact(self.endpoint,self.client('client'),self.pin,raw))['payload']))['result']
        self.assertEqual(result['status'],'SETTLED');self.assertEqual(result['outcome'],'APPLIED')
        self.assertEqual(result['effectConsumptionSha256'],consumed);self.assertIs(result['effectAuthorized'],False)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],v);self.sup.close()
        print('NX_R9_WINDOWS actual_independent_grant_native_slot_fixed_file_fsync_and_historical_terminal PASS',flush=True)
    def test_r9_native_loss_after_commit_burns_without_effect(self):
        q=self.issued();original=self.remote.observe;reached=[]
        def observe(request,principal,command,stage):
            if request['action']==CONSUME_EFFECT and stage=='BEFORE_CONFIRM':
                reached.append(stage);self.sup.cancel()
            return original(request,principal,command,stage)
        self.remote.observe=observe
        with self.assertRaises(Exception):self.submit(q)
        self.assertEqual(reached,['BEFORE_CONFIRM']);self.assertEqual(self.effect_signs,1)
        row=read(self.j)[2]['ordinaryWriter'];self.assertEqual(row['status'],'UNKNOWN')
        self.assertEqual(row['effect']['state'],'CONSUMED');self.check_target(self.before)
        self.assertEqual(self.sup.state,'UNKNOWN')
        with self.assertRaises(Exception):self.sup._take_verified_consumption(canonical(q))
        print('NX_R9_WINDOWS actual_native_loss_after_commit_burned_no_write PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Cases(n) for n in Cases.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
