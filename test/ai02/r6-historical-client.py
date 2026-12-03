"""New AI02 TypeScript client tests against exact AI03 R6 historical service.
Actual mTLS / SQLite / external CAS. Original/current native evidence is LAB."""
import json, subprocess, unittest, sys
from pathlib import Path
from test_r6_historical_writer import HistoricalTests
from test_provider import keypin, read, h
from durable_operations import WRITERS
from provider import unb64

class ClientTests(HistoricalTests):
    def node(self,action,v,status,p):
        origin=f'https://127.0.0.1:{self.server.server_port}'
        def ep(key,path):
            return {**keypin(key),'endpoint':origin+path,'caPem':(self.p/'ca.pem').read_text(),'clientCertificatePem':(self.p/'client.pem').read_text(),'clientKeyPem':(self.p/'client.key').read_text(),'serverSpkiSha256':self.pin,'timeoutMs':2500}
        w=ep(self.witnesskey,'/v1/lifecycle/readback')
        witness={k:w[k] for k in ('endpoint','caPem','clientCertificatePem','clientKeyPem','serverSpkiSha256')}
        witness.update(authorityId=self.j.a,storeId=self.j.s,witnessPublicKeyPem=w['publicKeyPem'],witnessSpkiSha256=w['spkiSha256'],recoveryAckSpkiSha256=keypin(self.ackkey)['spkiSha256'])
        writers={k:ep(self.writer_keys[k],'/v1/lifecycle/writer-evidence') for k in WRITERS}
        config={'registration':self.rr,'witness':witness,'evidence':{'authorityId':self.j.a,'storeId':self.j.s,'directory':keypin(self.dirkey),'directoryId':self.rr['directoryId'],'installationId':self.rr['installationId'],'enrollmentId':self.rr['enrollmentId'],'participants':{k:keypin(self.writer_keys[k]) for k in WRITERS},'originalAuthorizationSignerSpkiSha256':keypin(self.issuer)['spkiSha256'],'restoreWitnessSpkiSha256':w['spkiSha256'],'recoveryAckSpkiSha256':keypin(self.ackkey)['spkiSha256']},'originalSigner':keypin(self.issuer),'directory':ep(self.dirkey,'/v1/lifecycle/owner-directory'),'participants':writers,'ack':ep(self.ackkey,'/v1/lifecycle/ack'),'ackRegistration':{'serviceIdentity':self.ack['ackServiceIdentity'],'registrationReceiptSha256':self.ack['ackRegistrationReceiptSha256'],'custodyReceiptSha256':self.ack['ackCustodyReceiptSha256']},'durableOperations':{'tenantId':self.s['tenantId'],'fileIdentitySha256':self.nativefile,'writer':ep(self.witnesskey,'/v1/lifecycle/ordinary-writer'),'issuance':ep(self.witnesskey,'/v1/lifecycle/ack-issuance')}}
        data={'config':config,'scope':v,'status':status,'settlement':{k:p[k] for k in ('reservationSha256','outcome','terminalEvidenceSha256')},'operatorEvidence':p['operatorEvidence'],'action':action}
        r=subprocess.run(['node',str(Path(__file__).with_name('r6-historical-client.cjs'))],input=json.dumps(data),text=True,capture_output=True,timeout=8)
        self.assertEqual(r.returncode,0,r.stderr)
        return json.loads(r.stdout)
    def test_client_status_settle_and_replay(self):
        v,s,p=self.prepare_old();before=read(self.j)
        r=self.node('read',v,s,p);self.assertEqual(r['originalScope'],v);self.assertEqual(r['status'],'PENDING');self.assertFalse(r['effectAuthorized']);self.assertEqual(read(self.j),before)
        self.assertTrue(self.node('bad_scope',v,s,p)['denied']);self.assertTrue(self.node('cancelled',v,s,p)['denied']);self.assertEqual(read(self.j),before)
        r=self.node('settle',v,s,p);self.assertEqual(r['status'],'SETTLED');self.assertEqual(r['originalScope'],v);self.assertFalse(r['effectAuthorized']);self.assertEqual(r['terminalEvidenceSha256'],p['terminalEvidenceSha256'])
        self.assertEqual(self.node('read',v,s,p),r);self.assertTrue(self.node('denied',v,s,p)['denied'])
    def test_client_missing_consent_and_foreign_nonce(self):
        v,s,p=self.prepare_old();before=read(self.j);self.history_missing='consent';self.assertTrue(self.node('denied',v,s,p)['denied']);self.assertTrue(self.node('status_denied',v,{**s,'operationNonce':h('foreign')},p)['denied']);self.assertEqual(read(self.j),before)
    def test_client_lost_confirm_is_not_auto_settlement(self):
        v,s,p=self.prepare_old();self.history_fail='BEFORE_CONFIRM';self.assertTrue(self.node('denied',v,s,p)['denied']);self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'SETTLED')
        self.assertTrue(self.node('status_denied',v,s,p)['denied']);self.recover();self.history_fail=None
        self.assertEqual(self.node('read',v,s,p)['status'],'SETTLED');self.assertTrue(self.node('denied',v,s,p)['denied'])

if __name__=='__main__':
    suite=unittest.TestSuite(ClientTests(n) for n in dir(ClientTests) if n.startswith('test_client_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
