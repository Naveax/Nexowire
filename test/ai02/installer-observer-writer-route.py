"""New exact AI03 measured observer -> existing outer Application.handle -> AI02 TS.
LAB registration/keys and actual POSIX held files + SQLite, not production.
Only new tests are selected; original AI03 tests are never discovered/run.
"""
import os,sys,unittest,subprocess,ssl,threading,types,contextlib,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from provider import canonical,parse,sha,ms,need
from test_installer_correspondence_observer import Tests, u,h,pin,pem
from serve import Application,Server,RUNTIME_ACTIONS
from installer_observer_writer_route import read_installer_correspondence,ACTION,PATH

ROOT=Path(__file__).resolve().parents[2]
WRITERS=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY']
class Cases(Tests):
    def start_writer(self):
        self.outer=ed25519.Ed25519PrivateKey.generate();self.scope_live=dict(self.scope);self.outer_signs=0;self.requests=[]
        outer=self
        class Route:
            cfg={'mode':'writer'}
            def run(self,q,path,principal,finalize):
                outer.requests.append(q)
                return read_installer_correspondence(q,path,principal,outer.obs,current_scope=lambda:outer.scope_live,cancelled=lambda:outer.cancel,finalize=finalize)
        class ExistingSigner:
            def sign(self,payload):
                outer.outer_signs+=1
                return outer.outer.sign(payload)
        # Actual existing Application.handle and Server/Handler; install only
        # the new route in a disposable LAB object, no production registration
        # or journal initialization. Real owner must add its action in config.
        app=Application.__new__(Application);app.c={'principals':[{'certificateSha256':self.peer,'notBeforeMs':ms()-1000,'expiresMs':self.expiry,'actions':[ACTION]}]}
        app.key=self.outer.public_key();app.adapter=ExistingSigner();app.j=types.SimpleNamespace(a=self.a,s=self.s,role='directory')
        app.registry=None;app.pending_jobs=None;app.runtime=Route()
        RUNTIME_ACTIONS['writer'].add(ACTION);self.addCleanup(RUNTIME_ACTIONS['writer'].discard,ACTION)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.certs/'server.pem',self.certs/'server.key');ctx.load_verify_locations(self.certs/'ca.pem')
        self.server=Server(('127.0.0.1',0),app,ctx);self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        def key():return ed25519.Ed25519PrivateKey.generate()
        def kp(k):return {'publicKeyPem':pem(k.public_key()),'spkiSha256':pin(k.public_key())}
        directory,original,ack,restore,consent,effect=[key() for _ in range(6)]
        keys={w:directory if w=='OWNER_DIRECTORY' else self.outer if w=='MANUAL' else key() for w in WRITERS}
        origin=f'https://localhost:{self.server.server_port}'
        def ep(k,path):
            return {**kp(k),'endpoint':origin+path,'caPem':(self.certs/'ca.pem').read_text(),'clientCertificatePem':(self.certs/'client.pem').read_text(),'clientKeyPem':(self.certs/'client.key').read_text(),'serverSpkiSha256':pin(self.server_cert.public_key())}
        r={k:v for k,v in self.scope.items() if k not in ('tenantId','fileIdentitySha256','writer','operationId','operationNonce','intentSha256','head')}
        r.update({k:u() for k in ('installationId','enrollmentId','grantOwnerId','deviceEpoch')})
        w={**ep(restore,'/v1/lifecycle/readback'),'authorityId':self.a,'storeId':self.s,'witnessPublicKeyPem':kp(restore)['publicKeyPem'],'witnessSpkiSha256':kp(restore)['spkiSha256'],'recoveryAckSpkiSha256':kp(ack)['spkiSha256']}
        original_binding={k:v for k,v in self.binding.items() if k!='releaseSetSha256'}
        original_binding.update(releaseFileSha256=self.hashes,head=self.scope['head'])
        approved={'runtime':{'manifestSha256':self.prep['rollbackRuntimeManifestSha256'],'sourceCommit':'a'*40,'releaseSequence':8,'reader':'sqlite-only','schemaVersion':1},'helperPin':{'sha256':h('helper'),'signerSha256':h('helper signer')},'approvedStateSha256':self.approved,'sqliteTreeSha256':self.approved,'sqliteRecords':self.records}
        config={'registration':r,'evidence':{'authorityId':self.a,'storeId':self.s,'directory':kp(directory),'directoryId':r['directoryId'],'installationId':r['installationId'],'enrollmentId':r['enrollmentId'],'participants':{k:kp(v) for k,v in keys.items()},'originalAuthorizationSignerSpkiSha256':kp(original)['spkiSha256'],'restoreWitnessSpkiSha256':kp(restore)['spkiSha256'],'recoveryAckSpkiSha256':kp(ack)['spkiSha256']},'originalSigner':kp(original),'directory':ep(directory,'/v1/lifecycle/owner-directory'),'participants':{k:ep(v,PATH) for k,v in keys.items()},'ack':ep(ack,'/v1/lifecycle/ack'),'ackRegistration':{'serviceIdentity':'lab-ack','registrationReceiptSha256':h('ack reg'),'custodyReceiptSha256':h('ack custody')},'durableOperations':{'tenantId':self.scope['tenantId'],'fileIdentitySha256':self.file,'writer':ep(restore,'/v1/lifecycle/ordinary-writer'),'issuance':ep(restore,'/v1/lifecycle/ack-issuance'),'ordinaryEffect':{'consentKey':kp(consent),'signerKey':kp(effect),'installerIntent':{'binding':self.binding,'original':original_binding}}},'installerObserver':{'observer':kp(self.observerkey),'approved':approved}}
        self.node_config={'config':config,'witness':w,'input':{'binding':self.binding,'original':original_binding,'operation':self.q()['operation'],'preparation':self.prep}}
    def invoke(self,ok=True):
        p=subprocess.run(['node','--import','tsx',str(ROOT/'test/ai02/installer-observer-writer-route.mjs')],input=canonical(self.node_config),capture_output=True,timeout=12,cwd=ROOT)
        if ok:
            self.assertEqual(p.returncode,0,p.stderr.decode());return json.loads(p.stdout)
        self.assertNotEqual(p.returncode,0,p.stdout.decode());self.assertIn(b'DENIED',p.stderr)
    def test_exact_measured_handler_existing_outer_and_ts_product(self):
        self.start_writer();v=self.invoke()
        self.assertEqual(v['ledgerEvidenceSha256'],self.ledger_hash);self.assertEqual(v['sqliteBaselineSha256'],self.approved)
        self.assertNotEqual(self.ledger_hash,self.approved);self.assertEqual(self.signs,1);self.assertEqual(self.measures,1);self.assertEqual(self.outer_signs,1)
        self.assertEqual(self.requests[0]['payload']['scope'],self.scope);self.assertIs(v['effectAuthorized'],False)
        # Independent live registration mismatch denies before native read.
        self.scope_live={**self.scope,'generation':'2'};self.invoke(False)
        self.assertEqual(self.signs,1);self.assertEqual(self.measures,1);self.assertEqual(self.outer_signs,1)
    def test_real_measurement_drift_and_cancel_no_outer_receipt(self):
        self.start_writer();self.ledger.write_bytes(b'changed original ledger');self.invoke(False)
        self.assertEqual(self.signs,0);self.assertEqual(self.outer_signs,0)
        self.cancel=True;self.invoke(False);self.assertEqual(self.signs,0);self.assertEqual(self.outer_signs,0)
if __name__=='__main__':
    suite=unittest.TestSuite(Cases(n) for n in ('test_exact_measured_handler_existing_outer_and_ts_product','test_real_measurement_drift_and_cancel_no_outer_receipt'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
