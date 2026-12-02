"""Runtime wire tests, real TLS1.3 + persisted directory/witness + external CAS.
All independent consent/native/response keys are generated lab credentials.
No real device, grant, or effect authority.
"""
import contextlib,copy,http.client,ssl,threading,unittest
from cryptography.hazmat.primitives.asymmetric import ed25519,ec
from provider import *
from binding import *
from runtime_routes import ADMISSION,PROOF,CONSENT,NATIVE,CHALLENGE,ACK,WRITERS
from checkpoint_adapter import CustodyAdapter
from test_external_checkpoint import Cases,Policy
from test_provider import u,h,keypin,read
from serve import Application,Server,tls_context

class RuntimeTests(Cases):
    def setUp(self):
        super().setUp();self.issuer=ed25519.Ed25519PrivateKey.generate();self.dirkey=ed25519.Ed25519PrivateKey.generate();self.ackkey=ed25519.Ed25519PrivateKey.generate();self.writerkey=ed25519.Ed25519PrivateKey.generate();self.operator=ed25519.Ed25519PrivateKey.generate();self.consentkey=ed25519.Ed25519PrivateKey.generate();self.nativekey=ed25519.Ed25519PrivateKey.generate()
        self.ack={'ackSpkiSha256':keypin(self.ackkey)['spkiSha256'],'ackServiceIdentity':'lab-signer','ackRegistrationReceiptSha256':h('ack registration'),'ackCustodyReceiptSha256':h('ack custody')}
        # Explicitly install one real signed registration through the existing
        # directory Journal.change, using the isolated test custody only.
        auth=keypin(ec.generate_private_key(ec.SECP256R1()));reg={**{k:self.s[k] for k in INSTANCE_FIELDS},**self.owner,**{k:u() for k in ('directoryId','restoreEpoch','installationId','enrollmentId')},'generation':'1','grantGeneration':1,'revokeEpoch':0,'issuerPublicKeyPem':keypin(self.issuer)['publicKeyPem'],'issuerSpkiSha256':keypin(self.issuer)['spkiSha256'],'authenticatorPublicKeyPem':auth['publicKeyPem'],'authenticatorSpkiSha256':auth['spkiSha256'],'rpId':'core.fixture.invalid','credentialId':'AA','windowsUserSid':'S-1-5-21-100-200-300-1001','previousRegistrationSha256':'0'*64,'issuedMs':ms(),'expiresMs':ms()+20000}
        raw=canonical(reg);self.op={'payload':b64(raw),'signature':b64(self.operator.sign(REG.encode()+b'\0'+raw))};q={'authorityId':self.j.a,'storeId':self.j.s,'domain':REG,'action':'REGISTER','nonce':h(u()),'decision':self.op};Directory(self.dj,self.operator.public_key()).run(q,'lab',self.gate());n,d,_=read(self.dj);self.dircp={'sequence':str(n),'hash':d}
        # Anchor a positive witness head for the canonical proof challenge
        # without manufacturing a CONSUME: isolated pre-existing genesis head.
        q={'authorityId':self.j.a,'storeId':self.j.s,'domain':READ,'action':'READBACK','nonce':h(u())}
        def init(old,custody):return {**old,'head':{'sequence':'1','hash':h('lab preexisting anchor')}},None
        self.j.change('READBACK',q,'lab',self.gate(),init);self.old=self.checkpoint()
        n,d,w=read(self.j)
        with contextlib.closing(self.j.connect()) as db:prev=db.execute('SELECT previous FROM journal WHERE seq=?',(n,)).fetchone()[0]
        self.wrow={'sequence':str(n),'previous':prev,'digest':d,'state':w};self.whead=w['head']
        self.sc={**{k:self.s[k] for k in INSTANCE_FIELDS},**self.owner,**{k:u() for k in ('resourceId','bootId','sessionEpoch','authorizationId','attemptId','requestId')},**{k:h(k+u()) for k in ('transactionSha256','challenge','requestSha256','bindingSha256')},'generation':'1','purpose':'rollback','deadlineMs':ms()+28000,'signerSpkiSha256':keypin(self.issuer)['spkiSha256']};self.raw=canonical(self.env({'domain':ORIGINAL,'scope':self.sc},self.issuer));self.sc['envelopeSha256']=sha(self.raw)
        self.rr={**{k:self.sc[k] for k in REGISTERED},**{k:reg[k] for k in ('directoryId','restoreEpoch','installationId','enrollmentId')},'grantOwnerId':u(),'deviceEpoch':u(),'directoryGeneration':'1','registrationSha256':dh(reg)}
        self.cons_override=None;self.native_override=None;self.row_override=None;self.no_consent=False;self.writer_keys={w:(self.writerkey if w=='CORE_WRITER' else self.dirkey if w=='OWNER_DIRECTORY' else ed25519.Ed25519PrivateKey.generate()) for w in WRITERS};self.native_keys={w:(self.nativekey if w=='CORE_WRITER' else ed25519.Ed25519PrivateKey.generate()) for w in WRITERS}
    def env(self,v,key):
        raw=canonical(v);return {'payload':b64(raw),'signature':b64(key.sign(raw))}
    def cons(self):
        v={'domain':CONSENT,'decision':'ORIGINAL_CONSENT_VERIFIED','tenantId':self.s['tenantId'],'scopeSha256':dh(self.sc),'envelopeSha256':self.sc['envelopeSha256'],'bindingSha256':self.sc['bindingSha256'],'registrationSha256':self.rr['registrationSha256'],'registrationProvenanceSha256':dh(self.op),'ownerConsentSha256':h('lab archived owner consent'),**self.ack,'issuedMs':ms(),'expiresMs':min(ms()+4500,self.sc['deadlineMs'])}
        return self.env({**v,**(self.cons_override or {})},self.consentkey)
    def observation(self,p):
        c=p['challenge'];v={'domain':NATIVE,'requestSha256':dh(c),'nonce':c['nonce'],'authorityId':self.j.a,'storeId':self.j.s,'scopeSha256':dh(self.sc),'tenantId':self.s['tenantId'],'writer':p['writer'],'head':c['head'],'directoryHead':self.sc['directoryHead'],**{k:self.sc[k] for k in ('resourceId','deviceId','installationLineageId','bootId','sessionEpoch','generation')},'state':'FENCED','nativeFenceSha256':h('lab held native fence'),'evidenceSha256':h('lab evidence'),'issuedMs':ms(),'expiresMs':min(ms()+4500,self.sc['deadlineMs'])}
        return self.env({**v,**(self.native_override or {})},self.native_keys[p['writer']])
    @contextlib.contextmanager
    def app(self,mode='directory',writer=None):
        k=self.writer_keys[writer] if mode=='writer' else {'directory':self.dirkey,'ack':self.ackkey}[mode];native=self.native_keys[writer if mode=='writer' else 'OWNER_DIRECTORY'];outer=self
        class P(Policy):
            def preflight(self,*args):pass
            @contextlib.contextmanager
            def hold(self,*args):
                class E:pass
                e=E();e.tenant_id=outer.s['tenantId'];e.owner=outer.owner;e.runtime_registration=outer.rr;e.original_authorization=outer.raw;e.witness_journal_row=outer.row_override or outer.wrow;e.original_consent=None if outer.no_consent else outer.cons()
                if args[5]['action']=='READ_V3_WRITER_PROOF':e.native_observation=outer.observation(args[5]['payload'])
                yield e
            def sign(self,raw):return k.sign(raw)
        c={'role':'directory','authorityId':self.j.a,'storeId':self.j.s,'databasePath':str(self.dj.path),'instanceScope':{k:self.s[k] for k in INSTANCE_FIELDS},'originalAuthorizationSigner':keypin(self.issuer),'signer':keypin(k),'registrationOperator':keypin(self.operator),'tls':{'serverSpkiSha256':self.pin,'certificateFile':str(self.p/'server.pem'),'keyFile':str(self.p/'server.key'),'clientCaFile':str(self.p/'ca.pem')},'runtime':{'mode':mode,'writer':'OWNER_DIRECTORY' if mode=='directory' else writer,'consentKey':keypin(self.consentkey),'nativeEvidenceKey':keypin(native),'directoryKey':keypin(self.dirkey),'ackIdentity':self.ack},'principals':[{'certificateSha256':self.fp,'notBeforeMs':ms()-100,'expiresMs':ms()+30000,'actions':['VERIFY_ORIGINAL_AUTHORIZATION','READ_V3_DIRECTORY_PROOF','READ_V3_WRITER_PROOF','ATTEST_SIGNER_CUSTODY']} ]}
        g=BoundGate(CustodyAdapter(self.r,self.s,P(self.s['tenantId'],self.owner)),c['instanceScope'],c['originalAuthorizationSigner']);app=Application(c,k.public_key(),self.operator.public_key(),g)
        srv=Server(('127.0.0.1',0),app,tls_context(c));t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
        try:yield srv.server_port,k
        finally:srv.shutdown();srv.server_close();t.join(3)
    def rpc(self,app,act,p,expected=200):
        port,k=app;domain=ADMISSION if act in ('VERIFY_ORIGINAL_AUTHORIZATION','ATTEST_SIGNER_CUSTODY') else PROOF;path='/v1/lifecycle/'+('ack' if act=='ATTEST_SIGNER_CUSTODY' else 'writer-evidence' if act=='READ_V3_WRITER_PROOF' else 'owner-directory');q={'domain':domain,'action':act,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p};raw=canonical(q);ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(self.p/'client.pem'),str(self.p/'client.key'))
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=3)) as con:
            con.request('POST',path,body=raw,headers={'Content-Type':'application/json'});res=con.getresponse();data=res.read();self.assertEqual(res.status,expected)
        if expected!=200:return None
        env=parse(data);payload=unb64(env['payload']);k.public_key().verify(unb64(env['signature']),payload);v=parse(payload);self.assertEqual(v['requestSha256'],sha(raw));self.assertEqual(v['nonce'],q['nonce']);return env,v
    def auth(self):return {'authorization':b64(self.raw),'scope':self.sc}
    def proof(self,writer=None):
        p={'challenge':{'domain':CHALLENGE,'authorityId':self.j.a,'storeId':self.j.s,'scopeSha256':dh(self.sc),'head':self.whead,'nonce':h(u())},'scope':self.sc,'authorizationEvidence':b64(self.raw)}
        if writer:p['writer']=writer
        return p
    def test_runtime_directory_consent_and_proof(self):
        before=read(self.dj)
        with self.app() as app:
            _,v=self.rpc(app,'VERIFY_ORIGINAL_AUTHORIZATION',self.auth());self.assertEqual(v['result']['decision'],'ADMISSION_EVIDENCE_ONLY')
            _,v=self.rpc(app,'READ_V3_DIRECTORY_PROOF',self.proof());raw=unb64(v['result']['payload']);self.dirkey.public_key().verify(unb64(v['result']['signature']),raw);self.assertEqual(parse(raw)['state'],'ACTIVE')
        self.assertEqual(read(self.dj),before)
    def test_runtime_no_consent_and_foreign_binding_denied_no_hold(self):
        with self.app() as app:
            self.no_consent=True;self.rpc(app,'VERIFY_ORIGINAL_AUTHORIZATION',self.auth(),503);self.no_consent=False
            self.cons_override={'tenantId':u()};self.rpc(app,'VERIFY_ORIGINAL_AUTHORIZATION',self.auth(),503);self.cons_override=None
            self.rpc(app,'VERIFY_ORIGINAL_AUTHORIZATION',self.auth());self.assertTrue(self.call('ACQUIRE'))
    def test_runtime_stale_peer_rejected_no_hold(self):
        self.row_override={**self.wrow,'state':{**self.wrow['state'],'head':{'sequence':'2','hash':h('wrong')}}};
        with self.app() as app:self.rpc(app,'VERIFY_ORIGINAL_AUTHORIZATION',self.auth(),503)
        self.assertTrue(self.call('ACQUIRE'))
    def test_runtime_writer_exact_pin_and_native_evidence(self):
        with self.app('writer','CORE_WRITER') as app:
            _,v=self.rpc(app,'READ_V3_WRITER_PROOF',self.proof('CORE_WRITER'));raw=unb64(v['result']['payload']);self.writerkey.public_key().verify(unb64(v['result']['signature']),raw);self.assertEqual(parse(raw)['writer'],'CORE_WRITER')
            self.rpc(app,'READ_V3_WRITER_PROOF',self.proof('MANUAL'),503)
            self.native_override={'deviceId':u()};self.rpc(app,'READ_V3_WRITER_PROOF',self.proof('CORE_WRITER'),503)
    def test_runtime_all13_distinct_writer_signers_parallel(self):
        from concurrent.futures import ThreadPoolExecutor
        with contextlib.ExitStack() as stack:
            apps={w:stack.enter_context(self.app('directory' if w=='OWNER_DIRECTORY' else 'writer',None if w=='OWNER_DIRECTORY' else w)) for w in WRITERS}
            self.assertEqual(len({keypin(k)['spkiSha256'] for _,k in apps.values()}),13)
            def run(w):
                _,v=self.rpc(apps[w],'READ_V3_WRITER_PROOF',self.proof(w));raw=unb64(v['result']['payload']);apps[w][1].public_key().verify(unb64(v['result']['signature']),raw);return parse(raw)['writer']
            with ThreadPoolExecutor(max_workers=13) as ex:got=list(ex.map(run,WRITERS))
            self.assertEqual(got,list(WRITERS))
    def test_runtime_ack_attestation_receipt_binding_and_expiry(self):
        # Keep both TLS listeners live to avoid consuming the admission TTL.
        with self.app() as directory,self.app('ack') as ack:
            receipt,v=self.rpc(directory,'VERIFY_ORIGINAL_AUTHORIZATION',self.auth());e=v['result']['expiresMs'];p={'scopeSha256':dh(self.sc),'head':self.whead,'admissionReceipt':receipt,'admissionReceiptSha256':dh(receipt),'admissionExpiresMs':e,**self.ack}
            _,att=self.rpc(ack,'ATTEST_SIGNER_CUSTODY',p);self.assertEqual(att['result']['decision'],'CUSTODY_ATTESTATION_ONLY');self.assertLessEqual(att['result']['expiresMs'],e)
            self.rpc(ack,'ATTEST_SIGNER_CUSTODY',{**p,'admissionExpiresMs':e+1},503)
            self.rpc(ack,'ATTEST_SIGNER_CUSTODY',{**p,'admissionReceipt':{**receipt,'signature':b64(b'x'*64)}},503)
if __name__=='__main__':
    suite=unittest.TestSuite(RuntimeTests(n) for n in dir(RuntimeTests) if n.startswith('test_runtime_'));result=unittest.TextTestRunner(verbosity=2).run(suite);raise SystemExit(not result.wasSuccessful())
