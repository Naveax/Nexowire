"""Real exact R9 rollback provider + TS authenticated status only.
Existing AI03 disposable POSIX custody setup, not Windows native rollback.
No owner test suite rerun and no alternative runtime effect transport.
"""
import json,subprocess,unittest
from pathlib import Path
from provider import dh,sha,parse,unb64
from test_provider import keypin,read
from durable_operations import WRITERS
from installer_rollback import SETTLE_ROLLBACK
from test_r9_installer_rollback import RollbackTests
class Cases(RollbackTests):
    def _nx_node_config(self,v):
        origin=f'https://127.0.0.1:{self.server.server_port}'
        def ep(k,path):
            return {**keypin(k),'endpoint':origin+path,'caPem':(self.p/'ca.pem').read_text(),'clientCertificatePem':(self.p/'client.pem').read_text(),'clientKeyPem':(self.p/'client.key').read_text(),'serverSpkiSha256':self.pin,'timeoutMs':2500}
        w=ep(self.witnesskey,'/v1/lifecycle/readback')
        witness={k:w[k] for k in ('endpoint','caPem','clientCertificatePem','clientKeyPem','serverSpkiSha256')}
        witness.update(authorityId=self.j.a,storeId=self.j.s,witnessPublicKeyPem=w['publicKeyPem'],witnessSpkiSha256=w['spkiSha256'],recoveryAckSpkiSha256=keypin(self.ackkey)['spkiSha256'])
        keys={k:self.dirkey if k=='OWNER_DIRECTORY' else self.writerkeys[k] for k in WRITERS}
        rr=self.rr
        return {'registration':rr,'witness':witness,'evidence':{'authorityId':self.j.a,'storeId':self.j.s,'directory':keypin(self.dirkey),'directoryId':rr['directoryId'],'installationId':rr['installationId'],'enrollmentId':rr['enrollmentId'],'participants':{k:keypin(keys[k]) for k in WRITERS},'originalAuthorizationSignerSpkiSha256':keypin(self.issuer)['spkiSha256'],'restoreWitnessSpkiSha256':w['spkiSha256'],'recoveryAckSpkiSha256':keypin(self.ackkey)['spkiSha256']},'originalSigner':keypin(self.issuer),'directory':ep(self.dirkey,'/v1/lifecycle/owner-directory'),'participants':{k:ep(keys[k],'/v1/lifecycle/writer-evidence') for k in WRITERS},'ack':ep(self.ackkey,'/v1/lifecycle/ack'),'ackRegistration':{'serviceIdentity':self.ack['ackServiceIdentity'],'registrationReceiptSha256':self.ack['ackRegistrationReceiptSha256'],'custodyReceiptSha256':self.ack['ackCustodyReceiptSha256']},'durableOperations':{'tenantId':v['tenantId'],'fileIdentitySha256':v['fileIdentitySha256'],'writer':ep(self.witnesskey,'/v1/lifecycle/ordinary-writer'),'issuance':ep(self.witnesskey,'/v1/lifecycle/ack-issuance')}}
    def ts_status(self,v):
        config=self._nx_node_config(v);p=self.p/'ts-status.json'
        p.write_text(json.dumps({'config':config,'reservationSha256':dh(v),'operationNonce':v['operationNonce']}),encoding='utf8')
        r=subprocess.run(['node',str(Path(__file__).with_suffix('.cjs')),str(p)],capture_output=True,timeout=15)
        self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        return json.loads(r.stdout)
    def test_ts_new_rollback_status(self):
        p=self.forward();v=p['scope'];forward=self.ts_status(v)
        self.assertEqual(forward['status'],'UNKNOWN');self.assertNotIn('rollbackState',forward);self.assertFalse(forward['effectAuthorized'])
        q,r=self.consume();original=read(self.j);g=parse(unb64(r['grant']['payload']))
        rb=self.ts_status(v)
        self.assertEqual(rb['status'],'UNKNOWN');self.assertEqual(rb['rollbackState'],'CONSUMED_UNKNOWN')
        self.assertEqual(rb['rollbackConsumptionSha256'],g['rollbackConsumptionSha256'])
        self.assertEqual(rb['effectConsumptionSha256'],forward['effectConsumptionSha256'])
        self.assertIsNone(rb['rollbackOutcome']);self.assertIsNone(rb['rollbackTerminalEvidenceSha256'])
        self.assertEqual(read(self.j),original)
        # Provider-owned LAB setup applies its fixed disposable action.
        # The TS client does not execute or consume this grant.
        self.execute(q,r);sp=self.settlement_payload(g);self.call_effect(self.request(SETTLE_ROLLBACK,sp))
        terminal=read(self.j);settled=self.ts_status(v)
        self.assertEqual(settled['status'],'SETTLED');self.assertEqual(settled['outcome'],'APPLIED')
        self.assertEqual(settled['terminalEvidenceSha256'],p['forwardTerminalEvidenceSha256'])
        self.assertEqual(settled['rollbackState'],'SETTLED');self.assertEqual(settled['rollbackOutcome'],'APPLIED')
        self.assertEqual(settled['rollbackTerminalEvidenceSha256'],sp['rollbackTerminalEvidenceSha256'])
        self.assertEqual(settled['rollbackConsumptionSha256'],rb['rollbackConsumptionSha256'])
        self.assertEqual(settled['effectConsumptionSha256'],forward['effectConsumptionSha256'])
        self.assertEqual(settled['originalScope'],v);self.assertFalse(settled['effectAuthorized']);self.assertEqual(read(self.j),terminal)
        print('NX_AI02_ROLLBACK_REAL_PROVIDER_STATUS_FORWARD_CONSUMED_TERMINAL PASS',flush=True)
if __name__=='__main__':
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Cases('test_ts_new_rollback_status')])).wasSuccessful())
