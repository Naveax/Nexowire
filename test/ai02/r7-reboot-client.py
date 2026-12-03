"""New exact R7 TypeScript admin + historical client lane.
Uses actual provider/mTLS/SQLite/external CAS. Boot/native consent is LAB.
No previous provider test methods executed.
"""
import json,subprocess,unittest
from pathlib import Path
from provider import canonical,dh,b64,parse,unb64
from test_provider import keypin,read,h
from test_r7_reboot_registration import RebootTests,REBOOT_DOMAIN,REGISTER_REBOOT
from durable_operations import WRITERS
class Client(RebootTests):
    def env_decision(self,v):
        raw=canonical(v)
        return {'payload':b64(raw),'signature':b64(self.operator.sign(REBOOT_DOMAIN.encode()+b'\0'+raw))}
    def client_endpoint(self,fp,key,port,path):
        n=self.certs_by_fp[fp]
        return {**keypin(key),'endpoint':f'https://127.0.0.1:{port}'+path,'caPem':(self.p/'ca.pem').read_text(),'clientCertificatePem':(self.p/(n+'.pem')).read_text(),'clientKeyPem':(self.p/(n+'.key')).read_text(),'serverSpkiSha256':self.pin,'timeoutMs':2500}
    def config(self,fp):
        rr,_,_,_,file=self.routes[fp]
        w=self.client_endpoint(fp,self.witnesskey,self.wp,'/v1/lifecycle/readback')
        witness={k:w[k] for k in ('endpoint','caPem','clientCertificatePem','clientKeyPem','serverSpkiSha256')}
        witness.update(authorityId=self.j.a,storeId=self.j.s,witnessPublicKeyPem=w['publicKeyPem'],witnessSpkiSha256=w['spkiSha256'],recoveryAckSpkiSha256=keypin(self.ackkey)['spkiSha256'])
        writer_pins={k:(self.dirkey if k=='OWNER_DIRECTORY' else self.writerkeys[k]) for k in WRITERS}
        writers={k:self.client_endpoint(fp,writer_pins[k],self.wp,'/v1/lifecycle/writer-evidence') for k in WRITERS}
        return {'registration':rr,'witness':witness,'evidence':{'authorityId':self.j.a,'storeId':self.j.s,'directory':keypin(self.dirkey),'directoryId':rr['directoryId'],'installationId':rr['installationId'],'enrollmentId':rr['enrollmentId'],'participants':{k:keypin(writer_pins[k]) for k in WRITERS},'originalAuthorizationSignerSpkiSha256':keypin(self.issuer)['spkiSha256'],'restoreWitnessSpkiSha256':w['spkiSha256'],'recoveryAckSpkiSha256':keypin(self.ackkey)['spkiSha256']},'originalSigner':keypin(self.issuer),'directory':self.client_endpoint(fp,self.dirkey,self.dp,'/v1/lifecycle/owner-directory'),'participants':writers,'ack':self.client_endpoint(fp,self.ackkey,self.wp,'/v1/lifecycle/ack'),'ackRegistration':{'serviceIdentity':self.ack['ackServiceIdentity'],'registrationReceiptSha256':self.ack['ackRegistrationReceiptSha256'],'custodyReceiptSha256':self.ack['ackCustodyReceiptSha256']},'durableOperations':{'tenantId':self.s['tenantId'],'fileIdentitySha256':file,'writer':self.client_endpoint(fp,self.witnesskey,self.wp,'/v1/lifecycle/ordinary-writer'),'issuance':self.client_endpoint(fp,self.witnesskey,self.wp,'/v1/lifecycle/ack-issuance')}}
    def node(self,action,v,d,fp=None,admin=None,prior=None):
        fp=self.fp2 if fp is None else fp
        base=next(x['runtimeRegistration'] for x in self.entries if fp in x['principals'])
        original={'reservationSha256':dh(v),'operationNonce':v['operationNonce'],'originalScopeSha256':dh(v)}
        data={'action':action,'original':original,'decision':self.env_decision(d),
              'admin':{'endpoint':self.client_endpoint(self.admin if admin is None else admin,self.dirkey,self.dp,'/v1/directory/devices'),'registryOperator':keypin(self.operator),'baseRegistration':base,'tenantId':self.s['tenantId'],'deviceSetSha256':dh(self.setrec)},
              'config':self.config(fp),'scope':v,'settlement':{'reservationSha256':dh(v),'outcome':'NO_EFFECT','terminalEvidenceSha256':dh(self.archive)},'operatorEvidence':b64(b'LAB separate current historical consent')}
        if prior is not None:data['previous']=self.env_decision(prior)
        r=subprocess.run(['node',str(Path(__file__).with_suffix('.cjs'))],input=json.dumps(data),text=True,capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr)
        return json.loads(r.stdout)
    def test_new_client_reboot_historical(self):
        v=self.reserve(self.fp2);d=self.decision(v,self.fp2);before=read(self.j);old=read(self.dj)
        self.assertTrue(self.node('cancel',v,d)['denied']);self.assertEqual(read(self.dj),old)
        self.assertTrue(self.node('register_denied',v,d,admin=self.fp2)['denied']);self.assertEqual(read(self.dj),old)
        rec=self.node('register',v,d);rr=rec['currentRegistration']
        self.assertEqual(rr['registrationSha256'],dh(d));self.assertFalse(rec['authorityGranted']);self.assertFalse(rec['settlementAuthorized']);self.assertFalse(rec['effectAuthorized'])
        self.assertEqual(read(self.j),before);self.assertEqual(self.node('read',v,d),rec)
        self.activate_lab(self.fp2,rr)
        got=self.node('history_read',v,d);self.assertEqual(got['originalScope'],v);self.assertEqual(got['status'],'PENDING');self.assertEqual(read(self.j),before)
        self.history_missing='consent';self.assertTrue(self.node('history_denied',v,d)['denied']);self.assertEqual(read(self.j),before)
        self.history_missing=None;got=self.node('history_settle',v,d)
        self.assertEqual(got['originalScope'],v);self.assertEqual(got['status'],'SETTLED');self.assertFalse(got['effectAuthorized'])
        self.assertTrue(self.node('history_denied',v,d)['denied'])
        print('R7_CLIENT_ADMIN_AND_HISTORICAL PASS',flush=True)
    def test_new_client_lost_reply_and_reboot_chain(self):
        v=self.reserve(self.fp2);d=self.decision(v,self.fp2);original=self.dapp.handle;before=read(self.j)
        def drop(path,raw,cert):
            out=original(path,raw,cert)
            if parse(raw)['action']==REGISTER_REBOOT:raise OSError('LAB response discarded after commit')
            return out
        self.dapp.handle=drop
        self.assertTrue(self.node('register_denied',v,d)['denied'])
        self.dapp.handle=original
        rec=self.node('read',v,d);rr=rec['currentRegistration'];self.activate_lab(self.fp2,rr)
        old=read(self.dj);self.assertTrue(self.node('register_denied',v,d)['denied']);self.assertEqual(read(self.dj),old)
        d2=self.decision(v,self.fp2,rr);self.assertTrue(self.node('register_denied',v,d2)['denied']);self.assertEqual(read(self.dj),old)
        new=self.node('register',v,d2,prior=d);self.activate_lab(self.fp2,new['currentRegistration'])
        self.assertTrue(self.node('read_denied',v,d)['denied']);self.assertEqual(self.node('read',v,d2),new)
        self.assertEqual(self.node('history_read',v,d2)['originalScope'],v);self.assertEqual(read(self.j),before)
        print('R7_CLIENT_LOST_REPLY_AND_CHAIN PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Client(n) for n in dir(Client) if n.startswith('test_new_client_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
