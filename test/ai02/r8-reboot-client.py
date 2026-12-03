"""New exact R7 TypeScript admin + historical client lane.
Uses actual provider/mTLS/SQLite/external CAS. Boot/native consent is LAB.
No previous provider test methods executed.
"""
import json,subprocess,unittest
from pathlib import Path
from provider import canonical,dh,b64,parse,unb64
from test_provider import keypin,read,h
from test_r8_recovery import RecoveryTests,ENROLL_DOMAIN,ms
from test_r7_reboot_registration import REBOOT_DOMAIN,REGISTER_REBOOT
from durable_operations import WRITERS
class Client(RecoveryTests):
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
    def node(self,action,v,d,fp=None,admin=None,prior=None,enroll=False,override=None,wrong_key=False):
        fp=self.fp2 if fp is None else fp
        entry=next(x for x in self.entries if x['runtimeRegistration']['deviceId']==v['deviceId']);base=entry['runtimeRegistration']
        original={'reservationSha256':dh(v),'operationNonce':v['operationNonce'],'originalScopeSha256':dh(v)}
        data={'action':action,'original':original,'decision':self.env_decision(d),
              'admin':{'endpoint':self.client_endpoint(self.admin if admin is None else admin,self.dirkey,self.dp,'/v1/directory/devices'),'registryOperator':keypin(self.operator),'baseRegistration':base,'tenantId':self.s['tenantId'],'deviceSetSha256':dh(self.setrec)},
              'config':self.config(fp),'scope':v,'settlement':{'reservationSha256':dh(v),'outcome':'NO_EFFECT','terminalEvidenceSha256':dh(self.archive)},'operatorEvidence':b64(b'LAB separate current historical consent')}
        if prior is not None:data['previous']=self.env_decision(prior)
        if hasattr(self,'enrollkey'):
            data['admin']['recoveryEnrollment']={'signer':keypin(self.enrollkey),'fileIdentitySha256':entry['fileIdentitySha256'],'basePrincipals':entry['principals']}
        if enroll:
            e={'domain':ENROLL_DOMAIN,'decision':'RECOVERY_CERTIFICATE_REPLACEMENT_ONLY','tenantId':d['tenantId'],'authorityId':d['authorityId'],'storeId':d['storeId'],'deviceId':v['deviceId'],'installationLineageId':v['installationLineageId'],'reservationSha256':dh(v),'originalScopeSha256':dh(v),'fileIdentitySha256':entry['fileIdentitySha256'],'recordSha256':dh(d),'nonce':h('enrollment challenge '+str(ms())),'previousPrincipals':[prior['recoveryPrincipalSha256']] if prior and 'recoveryPrincipalSha256' in prior else entry['principals'],'newPrincipalSha256':d['recoveryPrincipalSha256'],'oldPrincipalsRevoked':True,'possessionVerified':True,'issuedMs':ms(),'expiresMs':ms()+4000}
            if override:e.update(override)
            raw=canonical(e);data['enrollment']={'payload':b64(raw),'signature':b64((self.operator if wrong_key else self.enrollkey).sign(ENROLL_DOMAIN.encode()+b'\0'+raw))}
        r=subprocess.run(['node',str(Path(__file__).with_suffix('.cjs'))],input=json.dumps(data),text=True,capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr)
        return json.loads(r.stdout)

    def test_r8_settled_second_reboot_and_certificate(self):
        fp=self.setup_enrollment();v=self.reserve(self.fp2);d=self.decision(v,self.fp2)
        d['recoveryPrincipalSha256']=fp;old=read(self.dj);before=read(self.j)
        self.assertTrue(self.node('register_denied',v,d)['denied'])
        for kwargs in ({'wrong_key':True},{'override':{'possessionVerified':False}},{'override':{'oldPrincipalsRevoked':False}},{'override':{'fileIdentitySha256':h('wrong file')}}):
            self.assertTrue(self.node('enroll_denied',v,d,enroll=True,**kwargs)['denied'])
        self.assertEqual(read(self.dj),old);self.assertEqual(read(self.j),before)
        rr=self.node('enroll',v,d,enroll=True)['currentRegistration'];self.activate_lab(fp,rr);self.activate_lab(self.fp2,rr)
        self.assertTrue(self.node('history_client_denied',v,d,fp=self.fp2)['denied'])
        self.assertEqual(self.node('history_read',v,d,fp=fp)['originalScope'],v)
        self.assertEqual(self.node('history_settle',v,d,fp=fp)['status'],'SETTLED');settled=read(self.j)
        d2=self.decision(v,self.fp2,rr);d2['recoveryPrincipalSha256']=fp
        rr2=self.node('register',v,d2,prior=d)['currentRegistration'];self.activate_lab(fp,rr2);self.activate_lab(self.fp2,rr2)
        self.assertEqual(self.node('history_read',v,d2,fp=fp)['status'],'SETTLED')
        self.assertTrue(self.node('history_denied',v,d2,fp=fp)['denied']);self.assertEqual(read(self.j),settled)
        print('R8_CLIENT_SETTLED_REBOOT_REPLACEMENT PASS',flush=True)
    def test_r8_same_boot_certificate_only(self):
        fp=self.setup_enrollment();v=self.reserve(self.fp2);d=self.decision(v,self.fp2)
        rr=self.node('register',v,d)['currentRegistration'];self.activate_lab(self.fp2,rr)
        d2=self.decision(v,self.fp2,rr);d2['runtimeRegistration'].update({k:rr[k] for k in ('bootId','sessionEpoch','deviceEpoch')});d2['recoveryPrincipalSha256']=fp
        old=read(self.dj);self.assertTrue(self.node('register_denied',v,d2,prior=d)['denied']);self.assertEqual(read(self.dj),old)
        rr2=self.node('enroll',v,d2,prior=d,enroll=True)['currentRegistration'];self.activate_lab(fp,rr2)
        self.assertEqual(self.node('history_read',v,d2,fp=fp)['status'],'PENDING')
        self.assertFalse(self.node('read',v,d2)['effectAuthorized'])
        print('R8_CLIENT_SAME_BOOT_REPLACEMENT PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Client(n) for n in Client.__dict__ if n.startswith('test_r8_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
