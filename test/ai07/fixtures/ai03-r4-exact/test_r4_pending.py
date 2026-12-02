"""Read-only exact AI07 ancestry wire tests, real journal + external mTLS CAS.
Two-device mapping and original terminal observations are lab-only receipts.
"""
import unittest
from cryptography.hazmat.primitives.asymmetric import ed25519
from provider import *
from test_provider import u,h,keypin,read,req,leg,make_t
from test_r4_durable import DurableTests
from pending_job_readback import DOMAIN,MAPPING
from serve import Application

class PendingTests(DurableTests):
    def setUp(self):
        super().setUp();self.legacykeys={n:ed25519.Ed25519PrivateKey.generate() for n in ('directory','CORE_WRITER','HELPER_RUNTIME','HELPER_DEPLOYMENT','TRANSFER_SOURCE','TRANSFER_TARGET')};self.c['legacyProofKeys']={n:keypin(k) for n,k in self.legacykeys.items()};self.c['pendingJobReadback']=True;self.c['principals'][0]['actions']+=['READ_FROZEN_PENDING_JOB_STATE','READ_PENDING_TERMINAL_CLAIM'];self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g);self.w.legacy_keys={n:k.public_key() for n,k in self.legacykeys.items()}
        self.devices=[self.s['deviceId'],u()];self.mapping_overrides={};self.mapping_missing=False
    def pending_mapping(self,ch):
        if self.mapping_missing:return None
        root={**{k:self.s[k] for k in ('tenantId','authorityId','storeId','deviceId','installationLineageId')},**{k:self.rr[k] for k in ('installationId','enrollmentId','registrationSha256')}};other={**root,'deviceId':self.devices[1],'installationLineageId':u(),'installationId':u(),'enrollmentId':u(),'registrationSha256':h('LAB foreign device enrolled')};v={'domain':MAPPING,'decision':'EXACT_DEVICE_MAPPING_ONLY','tenantId':self.s['tenantId'],'authorityId':self.j.a,'storeId':self.j.s,'challengeSha256':dh(ch),'registrationSha256':self.rr['registrationSha256'],**self.owner,'devices':[root,other],'issuedMs':ms(),'expiresMs':ms()+4000};return self.env({**v,**self.mapping_overrides},self.legacykeys['directory'])
    def frozen(self):
        t=self.consume();term=make_t(self.j.a,self.j.s,read(self.j)[2],self.owner,kind='TERMINAL',active=t);self.w.run(req(self.j,'PREPARE_PENDING',term),'lab',self.g);self.w.run(req(self.j,'COMPARE_APPEND',term),'lab',self.g);self.w.run(req(self.j,'FREEZE_UNKNOWN',term),'lab',self.g)
    def terminal(self,kind='TRANSFER_CLAIM',append=True):
        old=read(self.j)[2];lt={'authorityId':self.j.a,'storeId':self.j.s,'kind':kind,'rowId':u(),'originalSha256':h(u()),'jobSha256':h(u()) if kind=='TRANSFER_CLAIM' else '0'*64,'originalState':'UNKNOWN' if kind=='TRANSFER_CLAIM' else 'COMMITTED','previousSequence':old['head']['sequence'],'previousHash':old['head']['hash'],'outcome':'NO_EFFECT','evidenceSha256':h('placeholder'),**self.owner,'frozenWitnessSha256':old['transitionSha256']}
        ch={**{k:lt[k] for k in ('authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256')},'domain':'nexowire.lifecycle.legacy-terminal.mutation.v1','head':old['head'],'devices':self.devices if kind=='TRANSFER_CLAIM' else self.devices[:1],'nonce':h(u())};op=b64(b'x'*64)
        def env(name,action,payload,result):
            n=h(u());now=ms();q={'domain':LEG,'action':action,'authorityId':self.j.a,'storeId':self.j.s,'nonce':n,'payload':payload};return self.env({'domain':LEG,'action':action,'authorityId':self.j.a,'storeId':self.j.s,'nonce':n,'requestSha256':dh(q),'issuedMs':now,'expiresMs':now+4500,'result':{**result,'expiresMs':now+4000}},self.legacykeys[name])
        d=env('directory','VERIFY_TERMINAL_MUTATION',{'challenge':ch,'operatorEvidence':op},{'decision':'TERMINAL_MUTATION_ONLY','challengeSha256':dh(ch),'devices':ch['devices'],**{k:self.rr[k] for k in ('directoryId','directoryGeneration','restoreEpoch','registrationSha256','ownerAccountId','ownerEpoch','directoryHead')}});obs=[]
        for name,dev in zip(TERMINAL_WRITERS[kind],ch['devices'],strict=True):obs.append(env(name,'READ_ORIGINAL_FENCE',{'challenge':ch,'writer':name,'deviceId':dev},{'challengeSha256':dh(ch),'writer':name,'deviceId':dev,'permanentlyFenced':True,'outcome':'NO_EFFECT','evidenceSha256':h(name)}))
        proofs={'directory':d,'observations':obs};lt['evidenceSha256']=dh(proofs);lt['nextHash']=sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[lt[k] for k in LEG_BOUND]+[str(int(lt['previousSequence'])+1)]+[lt[k] for k in LEG_TAIL]).encode());legacy_run(self.w,leg(self.j,'PREPARE_FROZEN_TERMINAL',{'transition':lt,'challenge':ch,'proofs':proofs,'operatorEvidence':op}),'lab',self.g)
        if append:legacy_run(self.w,leg(self.j,'APPEND_FROZEN_TERMINAL',{'transition':lt}),'lab',self.g)
        return lt
    def ch(self,t):
        old=read(self.j)[2];job=u();return {'domain':'nexowire.lifecycle.transfer-pending-job.mutation.v1','authorityId':self.j.a,'storeId':self.j.s,'jobId':job,'requestId':t['rowId'],'jobSha256':t['jobSha256'],'claimSha256':h('LAB terminal raw claim'),'terminalHead':t['nextHash'],'terminalSha256':legacy_transition(t,self.j.a,self.j.s)[0],'head':old['head'],'devices':self.devices,'binding':{'id':job,'sourceDeviceId':self.devices[0],'targetDeviceId':self.devices[1]},'intent':{'requestId':t['rowId']},'claimId':u(),'claimEpoch':1,'claimLeaseHash':h('claim lease'),'intentSha256':h('intent'),'jobEpoch':1,'jobLeaseHash':h('job lease'),'outcome':t['outcome'],'confirmedOffset':0,'stageCreated':False,'jobState':'ACTIVE',**self.owner,'frozenWitnessSha256':old['transitionSha256'],'nonce':h(u()),'operatorEvidenceSha256':h('lab operator evidence')}
    def pending(self,act,p):
        q={'domain':DOMAIN,'action':act,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p};env=parse(self.app0.handle('/v1/lifecycle/transition',canonical(q),b'lab principal'));raw=unb64(env['payload']);self.witnesskey.public_key().verify(unb64(env['signature']),raw);return parse(raw)['result']
    def test_pending_current_and_ancestor_exact(self):
        self.frozen();t=self.terminal();self.terminal('CORE_CLAIM');before=read(self.j);s=self.pending('READ_FROZEN_PENDING_JOB_STATE',{});self.assertEqual(s['head'],before[2]['head']);ch=self.ch(t);out=self.pending('READ_PENDING_TERMINAL_CLAIM',{'challenge':ch});self.assertEqual(out['terminal'],t);self.assertNotEqual(out['receipt']['head'],out['currentHead']);self.assertEqual(read(self.j),before)
    def test_pending_reject_missing_foreign_or_fake(self):
        self.frozen();t=self.terminal();ch=self.ch(t);before=read(self.j)
        self.mapping_missing=True
        with self.assertRaises(Denied):self.pending('READ_PENDING_TERMINAL_CLAIM',{'challenge':ch})
        self.mapping_missing=False
        for k,v in [('jobState','CANCELLED'),('terminalSha256',h('fake')),('terminalHead',h('fake')),('jobSha256',h('fake')),('devices',[u(),u()])]:
            with self.assertRaises(Denied):self.pending('READ_PENDING_TERMINAL_CLAIM',{'challenge':{**ch,k:v}})
        self.mapping_overrides={'tenantId':u()}
        with self.assertRaises(Denied):self.pending('READ_PENDING_TERMINAL_CLAIM',{'challenge':ch})
        self.mapping_overrides={};self.assertEqual(self.pending('READ_PENDING_TERMINAL_CLAIM',{'challenge':ch})['terminal'],t);self.assertEqual(read(self.j),before)
    def test_pending_unresolved_legacy_denied(self):
        self.frozen();self.terminal(append=False)
        with self.assertRaises(Denied):self.pending('READ_FROZEN_PENDING_JOB_STATE',{})
    def test_pending_mutation_not_enabled(self):
        self.frozen();self.c['principals'][0]['actions'].append('PREPARE_FROZEN_PENDING_JOB')
        before=read(self.j)
        with self.assertRaises(Denied):self.pending('PREPARE_FROZEN_PENDING_JOB',{})
        self.assertEqual(read(self.j),before)
if __name__=='__main__':
    suite=unittest.TestSuite(PendingTests(n) for n in dir(PendingTests) if n.startswith('test_pending_'));result=unittest.TextTestRunner(verbosity=2).run(suite);raise SystemExit(not result.wasSuccessful())
