"""Two-device same-authority registration, routing, held-writer and signer tests.
Real SQLite/mTLS, separate checkpoint process; LAB native/PG custody only.
"""
import contextlib,ssl,http.client,threading,unittest,subprocess,copy
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from provider import *
from binding import *
from runtime_routes import CONSENT,ADMISSION
from durable_operations import WRITER,ISSUE,WRITER_EVIDENCE,ACK_EVIDENCE
from multi_device import DOMAIN as DEVICE_DOMAIN,MultiDeviceGate
from checkpoint_adapter import CustodyAdapter
from ack_custody import AckSignerApplication,RemoteBurn,serve_signer
from test_r5_signer import SignerTests
from test_external_checkpoint import Policy
from test_provider import keypin,u,h,read,req,make_t
from serve import Application,Server,tls_context

class MultiTests(SignerTests):
    def setUp(self):
        super().setUp();self.services=[];self.certs_by_fp={};self.routes={};self.live_writer=False;self.fail_writer=None
        def cert(name):
            def run(*args):subprocess.run(['openssl',*args],cwd=self.p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            run('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name);run('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',name+'.pem','-days','1','-extfile',str(Path(self.certs.name)/'client.ext'));fp=sha(x509.load_pem_x509_certificate((self.p/(name+'.pem')).read_bytes()).public_bytes(serialization.Encoding.DER));self.certs_by_fp[fp]=name;return fp
        self.fp1=cert('device1');self.fp2=cert('device2');self.admin=cert('admin');root=read(self.dj)[2]['registration'];r2={**root,'deviceId':u(),'installationLineageId':u(),'installationId':u(),'enrollmentId':u(),'credentialId':b64(b'lab credential 2'),'windowsUserSid':'S-1-5-21-100-200-300-1002','issuedMs':ms(),'expiresMs':ms()+20000};auth=keypin(ec.generate_private_key(ec.SECP256R1()));r2.update(authenticatorPublicKeyPem=auth['publicKeyPem'],authenticatorSpkiSha256=auth['spkiSha256']);raw=canonical(r2);op2={'payload':b64(raw),'signature':b64(self.operator.sign(REG.encode()+b'\0'+raw))};rr2={**self.rr,**{k:r2[k] for k in ('deviceId','installationLineageId','installationId','enrollmentId')},**{k:u() for k in ('resourceId','bootId','sessionEpoch','grantOwnerId','deviceEpoch')},'registrationSha256':dh(r2)};sc2={**{k:v for k,v in self.sc.items() if k!='envelopeSha256'},**{k:rr2[k] for k in REGISTERED},**{k:u() for k in ('authorizationId','attemptId','requestId')},**{k:h(u()) for k in ('transactionSha256','challenge','requestSha256','bindingSha256')},'deadlineMs':ms()+29000};raw2=canonical(self.env({'domain':ORIGINAL,'scope':sc2},self.issuer));sc2['envelopeSha256']=sha(raw2)
        self.routes={self.fp1:(self.rr,self.sc,self.raw,self.op,self.nativefile),self.fp2:(rr2,sc2,raw2,op2,h('LAB device2 file'))};self.entries=[{'registrationDecision':v[3],'runtimeRegistration':v[0],'principals':[fp],'fileIdentitySha256':v[4]} for fp,v in self.routes.items()];self.entries.sort(key=lambda e:e['runtimeRegistration']['deviceId']);self.multi={'registryOperator':keypin(self.operator),'adminPrincipals':[self.admin]};self.multisigner={**self.multi,'originalAuthorizationSigner':keypin(self.issuer)}
        self.c['multiDevice']=self.multi;self.c['tls'].update(certificateFile=str(self.p/'server.pem'),keyFile=str(self.p/'server.key'),clientCaFile=str(self.p/'ca.pem'));self.c['principals']=[{'certificateSha256':fp,'notBeforeMs':ms()-100,'expiresMs':ms()+60000,'actions':['READBACK','PREPARE_PENDING','COMPARE_APPEND','FREEZE_UNKNOWN','READ_FROZEN','RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER','ISSUE_COMMITTED_ACK']} for fp in self.routes]
        self.dc={k:v for k,v in self.c.items() if k not in ('durableOperations','legacyProofKeys','principals')};self.dc.update(role='directory',databasePath=str(self.dj.path),signer=keypin(self.dirkey),registrationOperator=keypin(self.operator),runtime={'mode':'directory','writer':'OWNER_DIRECTORY','consentKey':keypin(self.consentkey),'nativeEvidenceKey':keypin(self.nativekey),'directoryKey':keypin(self.dirkey),'ackIdentity':self.ack},principals=[{'certificateSha256':fp,'notBeforeMs':ms()-100,'expiresMs':ms()+60000,'actions':['CURRENT_REGISTRATION','VERIFY_ORIGINAL_AUTHORIZATION']} for fp in self.routes]+[{'certificateSha256':self.admin,'notBeforeMs':ms()-100,'expiresMs':ms()+60000,'actions':['REGISTER_DEVICE_SET','READ_DEVICE_SET','REGISTER']}])
        self.stop_signer();self.stop();self.signer_regs[self.signerfp]['multiDevice']=self.multisigner;self.start_checkpoint();self.start_multi_signer();self.wapp=Application(self.c,self.witnesskey.public_key(),None,self.multi_gate(self.c,self.witnesskey));self.dapp=Application(self.dc,self.dirkey.public_key(),self.operator.public_key(),self.multi_gate(self.dc,self.dirkey));self.wp=self.serve_app(self.wapp,self.c);self.dp=self.serve_app(self.dapp,self.dc);self.setrec=self.make_set(self.entries);self.register_set(self.setrec)
    def tearDown(self):
        for srv,th in getattr(self,'services',[]):srv.shutdown();srv.server_close();th.join(2)
        super().tearDown()
    def start_multi_signer(self):
        outer=self
        class P:
            @contextlib.contextmanager
            def live_boundary(self,r,q):
                class G:
                    binding=outer.live_binding
                    def assert_held(self,*args):need(outer.live)
                need(outer.live);yield G()
            def sign(self,raw):outer.calls+=1;return outer.ackkey.sign(raw)
        app=AckSignerApplication(self.s,self.fp,keypin(self.witnesskey),keypin(self.ackevkey),keypin(self.ackkey),RemoteBurn(self.remote('foreign')),P(),self.multisigner);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'ackserver.pem',self.p/'ackserver.key');ctx.load_verify_locations(cafile=self.p/'ca.pem');self.ackserver=serve_signer(('127.0.0.1',0),app,ctx);self.ackthread=threading.Thread(target=self.ackserver.serve_forever,daemon=True);self.ackthread.start();self.c['durableOperations']['ackSigner']['endpoint']=f'https://127.0.0.1:{self.ackserver.server_port}/v1/lifecycle/sign-reserved-ack'
    def serve_app(self,app,cfg):
        srv=Server(('127.0.0.1',0),app,tls_context(cfg));t=threading.Thread(target=srv.serve_forever,daemon=True);t.start();self.services.append((srv,t));return srv.server_port
    def multi_gate(self,cfg,k):
        outer=self
        class P(Policy):
            @contextlib.contextmanager
            def hold(self,*args):
                class E:pass
                e=E();e.tenant_id=outer.s['tenantId'];e.owner=outer.owner;principal=args[4];q=args[5];act=q['action'];rr,sc,raw,op,file=outer.routes.get(principal,outer.routes[outer.fp1]);e.runtime_registration=rr;e.original_authorization=raw;e.enrolled_file_identity_sha256=file
                for j in (outer.j,outer.dj):
                    with contextlib.closing(j.connect()) as db:n,d,w=j.latest(db);prev=db.execute('SELECT previous FROM journal WHERE seq=?',(n,)).fetchone()[0]
                    setattr(e,j.role+'_journal_row',{'sequence':str(n),'previous':prev,'digest':d,'state':w})
                if act=='VERIFY_ORIGINAL_AUTHORIZATION':e.original_consent=outer.env({'domain':CONSENT,'decision':'ORIGINAL_CONSENT_VERIFIED','tenantId':outer.s['tenantId'],'scopeSha256':dh(sc),'envelopeSha256':sc['envelopeSha256'],'bindingSha256':sc['bindingSha256'],'registrationSha256':rr['registrationSha256'],'registrationProvenanceSha256':dh(op),'ownerConsentSha256':h('lab consent'),**outer.ack,'issuedMs':ms(),'expiresMs':ms()+4000},outer.consentkey)
                if act in ('RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER'):
                    p=q['payload'];v=p['scope'];base={'domain':WRITER_EVIDENCE,'decision':'RESERVE_HELD_WRITER' if act=='RESERVE_ORDINARY_WRITER' else 'SETTLE_HELD_WRITER','scopeSha256':dh(v),'nonce':q['nonce'],'requestSha256':dh(q),'issuedMs':ms(),'expiresMs':ms()+4000}
                    if act=='SETTLE_ORDINARY_WRITER':base.update(reservationSha256=p['reservationSha256'],outcome=p['outcome'],terminalEvidenceSha256=p['terminalEvidenceSha256'])
                    e.ordinary_writer_evidence=outer.env(base,outer.writerkeys[v['writer']])
                if act=='ISSUE_COMMITTED_ACK':
                    p=q['payload'];base={'domain':ACK_EVIDENCE,'decision':'EXACT_CONSUME_COMMITTED_AND_FENCE_HELD','tenantId':outer.s['tenantId'],'consumeSha256':transition(p['transition'],outer.j.a,outer.j.s),'ackSha256':dh(p['ack']),'nonce':q['nonce'],'requestSha256':dh(q),'registrationSha256':rr['registrationSha256'],'pgCommitSha256':h('lab PG'),'nativeFenceSha256':h('lab fence'),'originalConsentSha256':h('lab consent'),'issuedMs':ms(),'expiresMs':ms()+4000};e.ack_commit_evidence=outer.env(base,outer.ackevkey)
                yield e
            def sign(self,raw):return k.sign(raw)
            @contextlib.contextmanager
            def ack_boundary(self,q,principal):
                need(not outer.live);outer.live=True
                class Guard:
                    binding=outer.live_binding
                    def assert_held(self,*args):need(outer.live)
                try:yield Guard()
                finally:outer.live=False
            @contextlib.contextmanager
            def writer_boundary(self,q,principal):
                need(not outer.live_writer);outer.live_writer=True;file=outer.routes[principal][4]
                class Guard:
                    binding=h(u());file_identity_sha256=file
                    def assert_held(self,stage,*args):need(outer.live_writer and stage!=outer.fail_writer)
                try:yield Guard()
                finally:outer.live_writer=False
        return MultiDeviceGate(CustodyAdapter(self.r,self.s,P(self.s['tenantId'],self.owner),shared_authority=True),cfg)
    def q(self,domain,action,**kw):return {'domain':domain,'action':action,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),**kw}
    def rpc_multi(self,port,path,q,fp,status=200):
        side=self.certs_by_fp[fp];ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(self.p/(side+'.pem'),self.p/(side+'.key'));raw=canonical(q)
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=3)) as con:con.request('POST',path,body=raw,headers={'Content-Type':'application/json'});res=con.getresponse();data=res.read();self.assertEqual(res.status,status)
        if status!=200:return None
        env=parse(data);payload=unb64(env['payload']);(self.witnesskey if port==self.wp else self.dirkey).public_key().verify(unb64(env['signature']),payload);v=parse(payload);self.assertEqual(v['requestSha256'],dh(q));return v.get('result',v)
    def make_set(self,entries,version='1',prev='0'*64):
        root=read(self.dj)[2]['registration'];return {'domain':DEVICE_DOMAIN,'tenantId':self.s['tenantId'],'authorityId':self.j.a,'storeId':self.j.s,'rootRegistrationSha256':dh(root),'directoryId':root['directoryId'],'directoryGeneration':root['generation'],'restoreEpoch':root['restoreEpoch'],**self.owner,'version':version,'previousSetSha256':prev,'entries':entries,'issuedMs':ms(),'expiresMs':ms()+20000}
    def register_set(self,r,status=200):
        raw=canonical(r);env={'payload':b64(raw),'signature':b64(self.operator.sign(DEVICE_DOMAIN.encode()+b'\0'+raw))};return self.rpc_multi(self.dp,'/v1/directory/devices',self.q(DEVICE_DOMAIN,'REGISTER_DEVICE_SET',decision=env),self.admin,status)
    def writer_scope(self,fp):
        rr,_,_,_,file=self.routes[fp];return {**{k:rr[k] for k in ('authorityId','storeId','ownerAccountId','ownerEpoch','directoryHead','directoryId','directoryGeneration','restoreEpoch','registrationSha256','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','generation')},'tenantId':self.s['tenantId'],'fileIdentitySha256':file,'writer':'CORE_WRITER','operationId':u(),'operationNonce':h(u()),'intentSha256':h(u()),'head':read(self.j)[2]['head']}
    def writer_rpc(self,fp,act,p,status=200):return self.rpc_multi(self.wp,'/v1/lifecycle/ordinary-writer',self.q(WRITER,act,payload=p),fp,status)
    def consume_device(self,fp):
        sc=self.routes[fp][1];prev=read(self.j)[2]['head'];t={'kind':'CONSUME','scope':sc,'leaseId':u(),'previous':prev};n=str(int(prev['sequence'])+1);t['next']={'sequence':n,'hash':dh(['nexowire.lifecycle.transition.v1',prev['sequence'],prev['hash'],n,['CONSUME',sc,t['leaseId']]])};return t
    def v3(self,fp,act,t,status=200):return self.rpc_multi(self.wp,'/v1/lifecycle/transition',self.q(MUT,act,transition=t,transitionSha256=transition(t,self.j.a,self.j.s)),fp,status)
    def test_r5_multi_registration_routing(self):
        for fp in self.routes:
            rr,sc,raw,_,_=self.routes[fp];v=self.rpc_multi(self.dp,'/v1/directory/registration',self.q(REG,'CURRENT_REGISTRATION'),fp);self.assertEqual(v['registration']['deviceId'],rr['deviceId']);v=self.rpc_multi(self.dp,'/v1/lifecycle/owner-directory',self.q(ADMISSION,'VERIFY_ORIGINAL_AUTHORIZATION',payload={'authorization':b64(raw),'scope':sc}),fp);self.assertEqual(v['registrationSha256'],rr['registrationSha256'])
        _,sc,raw,_,_=self.routes[self.fp2];self.rpc_multi(self.dp,'/v1/lifecycle/owner-directory',self.q(ADMISSION,'VERIFY_ORIGINAL_AUTHORIZATION',payload={'authorization':b64(raw),'scope':sc}),self.fp1,503);self.rpc_multi(self.dp,'/v1/directory/devices',self.q(DEVICE_DOMAIN,'READ_DEVICE_SET'),self.fp1,503)
    def test_r5_multi_single_witness_and_writer_boundary(self):
        v=self.writer_scope(self.fp2);r=self.writer_rpc(self.fp2,'RESERVE_ORDINARY_WRITER',{'scope':v});self.assertEqual(r['status'],'PENDING');self.assertFalse(r['effectAuthorized']);self.writer_rpc(self.fp1,'RESERVE_ORDINARY_WRITER',{'scope':self.writer_scope(self.fp1)},503);self.writer_rpc(self.fp1,'SETTLE_ORDINARY_WRITER',{'scope':v,'reservationSha256':r['reservationSha256'],'outcome':'NO_EFFECT','terminalEvidenceSha256':h('lab evidence')},503);self.register_set(self.make_set(self.entries,'2',dh(self.setrec)),503);self.assertEqual(self.writer_rpc(self.fp2,'SETTLE_ORDINARY_WRITER',{'scope':v,'reservationSha256':r['reservationSha256'],'outcome':'NO_EFFECT','terminalEvidenceSha256':h('lab evidence')})['status'],'SETTLED');self.assertEqual(self.writer_rpc(self.fp1,'RESERVE_ORDINARY_WRITER',{'scope':self.writer_scope(self.fp1)})['status'],'PENDING')
        with self.store.txn() as db:self.assertEqual(db.execute("SELECT COUNT(*) FROM checkpoint WHERE role='witness'").fetchone(),(1,))
    def test_r5_multi_second_device_ack(self):
        t=self.consume_device(self.fp2);self.v3(self.fp1,'PREPARE_PENDING',t,503);self.v3(self.fp2,'PREPARE_PENDING',t);self.v3(self.fp2,'COMPARE_APPEND',t);ack=self.make_ack(t);p={'transition':t,'ack':ack};self.rpc_multi(self.wp,'/v1/lifecycle/ack-issuance',self.q(ISSUE,'ISSUE_COMMITTED_ACK',payload=p),self.fp1,503);r=self.rpc_multi(self.wp,'/v1/lifecycle/ack-issuance',self.q(ISSUE,'ISSUE_COMMITTED_ACK',payload=p),self.fp2);self.assertEqual(r['status'],'ACK_ISSUED_ONCE');self.assertEqual((self.calls,self.burn_count()),(1,1))
    def test_r5_multi_registry_replay_and_principal_reassignment(self):
        before=read(self.dj);self.register_set(self.setrec,503);e=copy.deepcopy(self.entries);e[0]['principals'],e[1]['principals']=e[1]['principals'],e[0]['principals'];self.register_set(self.make_set(e,'2',dh(self.setrec)),503);self.assertEqual(read(self.dj),before);r=self.make_set(self.entries,'2',dh(self.setrec));self.assertEqual(self.register_set(r)['version'],'2')
    def test_r5_multi_writer_live_loss(self):
        v=self.writer_scope(self.fp2);self.fail_writer='BEFORE_RESERVATION';self.writer_rpc(self.fp2,'RESERVE_ORDINARY_WRITER',{'scope':v},503);self.assertIsNone(read(self.j)[2].get('ordinaryWriter'));self.fail_writer='AFTER_CONFIRM';self.writer_rpc(self.fp2,'RESERVE_ORDINARY_WRITER',{'scope':v},503);self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING');self.recover();self.fail_writer=None;self.writer_rpc(self.fp2,'RESERVE_ORDINARY_WRITER',{'scope':v},503)
if __name__=='__main__':
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(MultiTests(n) for n in dir(MultiTests) if n.startswith('test_r5_multi_')));raise SystemExit(not r.wasSuccessful())
