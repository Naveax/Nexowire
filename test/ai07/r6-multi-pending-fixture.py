"""AI07 acceptance fixture; original R6 code unmodified. Lab proof issuers only."""
import contextlib, json, sys, subprocess, threading, unittest
from pathlib import Path
# Hosted: exact R5 fixture on PYTHONPATH. Local: adjacent exact directory.
sys.path.insert(0,str(Path(__file__).parent/'exact'))
from provider import *
from binding import *
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_r5_pending import PendingServiceTests
from test_provider import u,h,keypin,read,leg
from test_external_checkpoint import Policy
from multi_device import DOMAIN as DEVICE_DOMAIN,MultiDeviceGate
from pending_job_service import *
from pending_job_boundary import DOMAIN as LIVE_DOMAIN
import psycopg
from checkpoint_adapter import CustodyAdapter
from serve import Application,Server,tls_context

class MultiPendingLab(PendingServiceTests):
    def setUp(self):
        super().setUp()
        self.routes={};self.certs_by_fp={};self.boundary_calls=[];self.guard_observer=None;self.traces=[];self.request_lock=threading.Lock()
        def cert(name):
            def run(*args):subprocess.run(['openssl',*args],cwd=self.p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            run('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name)
            run('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',name+'.pem','-days','1','-extfile',str(Path(self.certs.name)/'client.ext'))
            fp=sha(x509.load_pem_x509_certificate((self.p/(name+'.pem')).read_bytes()).public_bytes(serialization.Encoding.DER));self.certs_by_fp[fp]=name;return fp
        self.fp1=cert('device1');self.fp2=cert('device2');self.admin=cert('admin')
        root=read(self.dj)[2]['registration'];r2={**root,'deviceId':self.devices[1],'installationLineageId':u(),'installationId':u(),'enrollmentId':u(),'credentialId':b64(b'lab credential 2'),'windowsUserSid':'S-1-5-21-100-200-300-1002','issuedMs':ms(),'expiresMs':ms()+20000}
        auth=keypin(ec.generate_private_key(ec.SECP256R1()));r2.update(authenticatorPublicKeyPem=auth['publicKeyPem'],authenticatorSpkiSha256=auth['spkiSha256']);raw=canonical(r2);op2={'payload':b64(raw),'signature':b64(self.operator.sign(REG.encode()+b'\0'+raw))}
        rr2={**self.rr,**{k:r2[k] for k in ('deviceId','installationLineageId','installationId','enrollmentId')},**{k:u() for k in ('resourceId','bootId','sessionEpoch','deviceEpoch')},'registrationSha256':dh(r2)}
        self.routes={self.fp1:(self.rr,self.op,self.nativefile),self.fp2:(rr2,op2,h('LAB device2 file'))}
        self.entries=[{'registrationDecision':v[1],'runtimeRegistration':v[0],'principals':[fp],'fileIdentitySha256':v[2]} for fp,v in self.routes.items()];self.entries.sort(key=lambda e:e['runtimeRegistration']['deviceId'])
        self.multi={'registryOperator':keypin(self.operator),'adminPrincipals':[self.admin]}
        dc=self.make_config('directory');app=Application(dc,self.keys['directoryKey'].public_key(),self.operator.public_key(),self.multi_gate(dc,self.keys['directoryKey']));regsrv=self.serve_actual(app,dc)
        rec={'domain':DEVICE_DOMAIN,'tenantId':self.s['tenantId'],'authorityId':self.j.a,'storeId':self.j.s,'rootRegistrationSha256':dh(root),'directoryId':root['directoryId'],'directoryGeneration':root['generation'],'restoreEpoch':root['restoreEpoch'],**self.owner,'version':'1','previousSetSha256':'0'*64,'entries':self.entries,'issuedMs':ms(),'expiresMs':ms()+20000}
        raw=canonical(rec);env={'payload':b64(raw),'signature':b64(self.operator.sign(DEVICE_DOMAIN.encode()+b'\0'+raw))};q={'domain':DEVICE_DOMAIN,'action':'REGISTER_DEVICE_SET','authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'decision':env}
        self.raw_rpc(regsrv,'/v1/directory/devices',q,self.admin)
        dstate=read(self.dj)[2];self.assertEqual(dstate['deviceSet'],rec);self.assertEqual(dstate['deviceSetSha256'],dh(rec));self.assertEqual(len(dstate['deviceSet']['entries']),2)
        # Fixture-only bootstrap, uses original frozen transition before
        # switching witness routing to the persisted multi-device registry.
        self.frozen()
        self.c=self.make_config('witness');self.g=self.multi_gate(self.c,self.witnesskey);self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g)
        self.w.legacy_keys={n:k.public_key() for n,k in self.legacykeys.items()}
    def make_config(self,mode):
        c={**self.c,'multiDevice':self.multi,'pendingJob':self.pcfg}
        def principals(actions,admin=False):
            ps=[{'certificateSha256':fp,'notBeforeMs':ms()-100,'expiresMs':ms()+120000,'actions':list(actions)} for fp in self.routes]
            return ps+([{'certificateSha256':self.admin,'notBeforeMs':ms()-100,'expiresMs':ms()+120000,'actions':['REGISTER_DEVICE_SET','READ_DEVICE_SET','REGISTER']}] if admin else [])
        if mode=='witness':
            c['pendingJob']={**self.pcfg,'liveObserverKey':keypin(self.pg_observer)};c['principals']=principals(WITNESS_ACTIONS|{'PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL'});return c
        c={k:v for k,v in c.items() if k not in ('durableOperations','pendingJobReadback','legacyProofKeys')}
        k=self.keys['directoryKey' if mode=='directory' else 'sourceKey' if mode==SIDES[0] else 'targetKey']
        c.update(role='directory',databasePath=str(self.dj.path),signer=keypin(k),registrationOperator=keypin(self.operator),runtime={'mode':'directory' if mode=='directory' else 'writer','writer':'OWNER_DIRECTORY' if mode=='directory' else mode,'consentKey':keypin(self.consentkey),'nativeEvidenceKey':keypin(self.nativekey),'directoryKey':keypin(self.keys['directoryKey']),'ackIdentity':self.ack},principals=principals(DIR_ACTIONS|{'CURRENT_REGISTRATION'} if mode=='directory' else WRITER_ACTIONS,mode=='directory'))
        return c
    def multi_gate(self,cfg,k):
        outer=self
        class P(Policy):
            @contextlib.contextmanager
            def hold(self,*args):
                class E:pass
                e=E();e.tenant_id=outer.s['tenantId'];e.owner=outer.owner;principal=args[4];q=args[5];rr,_,file=outer.routes.get(principal,outer.routes[outer.fp1]);e.runtime_registration=rr;e.original_authorization=outer.raw;e.enrolled_file_identity_sha256=file
                for journal in (outer.j,outer.dj):
                    with contextlib.closing(journal.connect()) as db:
                        n,d,w=journal.latest(db);prev=db.execute('SELECT previous FROM journal WHERE seq=?',(n,)).fetchone()[0]
                    setattr(e,journal.role+'_journal_row',{'sequence':str(n),'previous':prev,'digest':d,'state':w})
                e.directory_registration=rr
                outer.evidence(e,q);yield e
            def sign(self,raw):return k.sign(raw)
            @contextlib.contextmanager
            def pending_job_boundary(self,q,principal):
                need(principal==outer.fp1 and q['action'] in ('PREPARE_FROZEN_PENDING_JOB','APPEND_FROZEN_PENDING_JOB'))
                t=q['payload']['transition'];td=ptransition(t,outer.j.a,outer.j.s)[0];staged=q['action']=='APPEND_FROZEN_PENDING_JOB'
                class Observer:
                    def observe(self,request):
                        need(exact(request,'domain tenantId authorityId storeId principalSha256 action requestSha256 transitionSha256 stage nonce'))
                        need(all(request[k]==v for k,v in {'domain':LIVE_DOMAIN,'tenantId':outer.s['tenantId'],'authorityId':outer.j.a,'storeId':outer.j.s,'principalSha256':principal,'action':q['action'],'requestSha256':dh(q),'transitionSha256':td}.items()))
                        need(digest(request['nonce']))
                        with psycopg.connect(**outer.pg_reader,autocommit=True,connect_timeout=1) as db:
                            db.execute("SET statement_timeout='250ms'");db.execute("SET lock_timeout='100ms'")
                            arg=json.dumps(t)
                            o=db.execute('SELECT helper_selection.observe_pending_job_lock_review(%s::jsonb)',(arg,)).fetchone()[0]
                            need(o['observation']=='ORIGINAL_COMMITTED_MVCC_ONLY' and o['effectAuthorized'] is False)
                            tx={k:o[k] for k in ('pid','xid','vxid','database','serverStartedUs')};orig={k:o[k] for k in ('jobId','requestId','jobSha256','claimSha256')};orig['head']=o['committedHead']
                            binding=dh([LIVE_DOMAIN,'transaction',outer.s['tenantId'],principal,td,orig,tx]);nxt={'sequence':str(int(t['previousSequence'])+1),'hash':t['nextHash']};receipt=dh([LIVE_DOMAIN,'stage-result',binding,nxt,t['planSha256']])
                            if outer.loss_mode=='loss-stage' and staged and request['stage']=='BEFORE_JOURNAL':
                                with psycopg.connect(**{**outer.pg_reader,'user':'nx_fixture_admin'},autocommit=True,connect_timeout=1) as kill:
                                    need(kill.execute('SELECT pg_terminate_backend(%s,1000)',(int(tx['pid']),)).fetchone()[0] is True)
                                outer.boundary_calls.append({'action':q['action'],'stage':request['stage'],'binding':binding,'lost':True})
                            need(db.execute('SELECT helper_selection.observe_pending_job_stage_review(%s::jsonb,%s,%s)',(arg,receipt,staged)).fetchone()[0]==o)
                        outer.boundary_calls.append({'action':q['action'],'stage':request['stage'],'binding':binding,'lost':False})
                        v={'domain':LIVE_DOMAIN,'challengeSha256':dh(request),'transaction':tx,'committedOriginal':orig,'locks':{'anchor':'EXACT_TRANSACTION','job':'EXACT_TRANSACTION','claim':'EXACT_TRANSACTION','transaction':'EXCLUSIVE_LIVE'},'markerSha256':binding,'stageHead':nxt if staged else None,'stageReceiptSha256':receipt if staged else None,'issuedMs':ms(),'expiresMs':ms()+800}
                        return outer.env(v,outer.pg_observer)
                yield Observer()
        return MultiDeviceGate(CustodyAdapter(self.r,self.s,P(self.s['tenantId'],self.owner),shared_authority=True),cfg)
    def evidence(self,e,q):
        if q['domain']!=DOMAIN:return
        act=q['action'];p=q['payload'];old=read(self.j)[2];existing=old.get('pendingJob');ch=p.get('challenge') or (existing['challenge'] if existing else None)
        rr=e.runtime_registration
        if ch:
            maps=[]
            for d in ch['devices']:
                record=next((x[0] for x in self.routes.values() if x[0]['deviceId']==d),None)
                if record is None:return
                maps.append({**{k:record[k] for k in ('authorityId','storeId','deviceId','installationLineageId','installationId','enrollmentId','registrationSha256')},'tenantId':self.s['tenantId']})
            v={'domain':MAPPING,'decision':'EXACT_DEVICE_MAPPING_ONLY','tenantId':self.s['tenantId'],'authorityId':self.j.a,'storeId':self.j.s,'challengeSha256':dh(ch),'registrationSha256':rr['registrationSha256'],**self.owner,'devices':maps,'issuedMs':ms(),'expiresMs':ms()+4000};e.pending_job_mapping=self.env(v,self.keys['directoryKey'])
        if act in DIR_ACTIONS:
            v={'decision':'PENDING_JOB_MUTATION_ONLY' if act=='VERIFY_PENDING_JOB_MUTATION' else 'PENDING_JOB_RECONSTRUCTION_ONLY','challengeSha256':dh(ch),**{k:rr[k] for k in REG_FIELDS},'devices':ch['devices'],'originalNativeSpkiSha256':self.pcfg['originalNativeKey']['spkiSha256'],'originalTransferAuthoritySpkiSha256':self.pcfg['originalTransferAuthorityKey']['spkiSha256'],'expiresMs':ms()+4000};e.pending_job_consent=self.attest(q,v,'consentKey')
        elif act=='READ_PENDING_JOB_FENCE':
            w=p['writer'];plan,native,archive,before,after=self.artifacts(ch);full={'plan':plan,'nativeReceipt':native,'archivedCommit':archive};v={'challengeSha256':dh(ch),'writer':w,'deviceId':p['deviceId'],'permanentlyFenced':True,'intentSha256':ch['intentSha256'],**{k:ch['intent'][k] for k in ('offset','length','sha256')},'beforeSha256':before,'afterSha256':after,'noWriteOrPublication':ch['outcome']=='NO_EFFECT',**{k+'Sha256':dh(x) for k,x in full.items()},'evidence':None if w==SIDES[0] else full,'expiresMs':ms()+4000};e.pending_job_original_artifacts=full;e.pending_job_fence=self.attest(q,v,'sourceEvidenceKey' if w==SIDES[0] else 'targetEvidenceKey')
        elif act in ('PREPARE_FROZEN_PENDING_JOB','APPEND_FROZEN_PENDING_JOB'):
            v={'domain':REVALIDATE,'tenantId':self.s['tenantId'],'action':act,'requestSha256':dh(q),'nonce':q['nonce'],'transitionSha256':ptransition(p['transition'],self.j.a,self.j.s)[0],'proofsSha256':dh(p['proofs'] if 'proofs' in p else existing['proofs']),'decision':'PERMANENT_FENCES_AND_CURRENT_CONSENT_REVALIDATED','issuedMs':ms(),'expiresMs':ms()+4000};e.pending_job_revalidation=self.env(v,self.keys['consentKey'])
        elif act=='READ_FROZEN_PENDING_JOB_HISTORY':e.pending_job_history_access=self.attest(q,{'decision':'EXACT_HISTORY_STATUS_ONLY','transitionSha256':ptransition(existing['transition'],self.j.a,self.j.s)[0],'local':p['local']},'consentKey')
    def seed_terminal(self,job,claim,outcome):
        old=read(self.j)[2];j=json.loads(job);c=json.loads(claim);self.commit_id=u();self.archive_nonce=h(u())
        assert j['pending_id']==c['request_id'] and [j['source_device_id'],j['target_device_id']]==self.devices and c['state']=='UNKNOWN'
        t={'authorityId':self.j.a,'storeId':self.j.s,'kind':'TRANSFER_CLAIM','rowId':c['request_id'],'originalSha256':sha(claim.encode()),'jobSha256':sha(job.encode()),'originalState':c['state'],'previousSequence':old['head']['sequence'],'previousHash':old['head']['hash'],'outcome':outcome,'evidenceSha256':h('fixture'),**self.owner,'frozenWitnessSha256':old['transitionSha256']}
        ch={**{k:t[k] for k in ('authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256')},'domain':'nexowire.lifecycle.legacy-terminal.mutation.v1','head':old['head'],'devices':self.devices,'nonce':h(u())};op=b64(b'x'*64)
        def env(name,action,payload,result):
            now=ms();nonce=h(u());q={'domain':LEG,'action':action,'authorityId':self.j.a,'storeId':self.j.s,'nonce':nonce,'payload':payload};return self.env({'domain':LEG,'action':action,'authorityId':self.j.a,'storeId':self.j.s,'nonce':nonce,'requestSha256':dh(q),'issuedMs':now,'expiresMs':now+4500,'result':{**result,'expiresMs':now+4000}},self.legacykeys[name])
        d=env('directory','VERIFY_TERMINAL_MUTATION',{'challenge':ch,'operatorEvidence':op},{'decision':'TERMINAL_MUTATION_ONLY','challengeSha256':dh(ch),'devices':ch['devices'],**{k:self.rr[k] for k in REG_FIELDS}})
        obs=[env(name,'READ_ORIGINAL_FENCE',{'challenge':ch,'writer':name,'deviceId':dev},{'challengeSha256':dh(ch),'writer':name,'deviceId':dev,'permanentlyFenced':True,'outcome':outcome,'evidenceSha256':h(name)}) for name,dev in zip(SIDES,self.devices,strict=True)]
        proofs={'directory':d,'observations':obs};t['evidenceSha256']=dh(proofs);t['nextHash']=sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[t[k] for k in LEG_BOUND]+[str(int(t['previousSequence'])+1)]+[t[k] for k in LEG_TAIL]).encode())
        legacy_run(self.w,leg(self.j,'PREPARE_FROZEN_TERMINAL',{'transition':t,'challenge':ch,'proofs':proofs,'operatorEvidence':op}),self.fp1,self.g)
        legacy_run(self.w,leg(self.j,'APPEND_FROZEN_TERMINAL',{'transition':t}),self.fp1,self.g)
        assert read(self.j)[2]['legacyDeviceBindings']==self.devices
        return t
    def serve_actual(self,app,cfg):
        outer=self;original=app.handle
        def traced(path,raw,cert):
            q=json.loads(raw);v={'action':q.get('action'),'ok':False,'principal':sha(cert)}
            try:
                out=original(path,raw,cert);v['ok']=True;return out
            finally:
                with outer.request_lock:outer.traces.append(v)
        app.handle=traced
        srv=Server(('127.0.0.1',0),app,tls_context(cfg));th=threading.Thread(target=srv.serve_forever,daemon=True);th.start();self.services.append((srv,th));return srv.server_port
    def raw_rpc(self,port,path,q,fp,expected=200):
        import ssl,http.client
        side=self.certs_by_fp[fp];ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(self.p/(side+'.pem'),self.p/(side+'.key'))
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=3)) as c:
            c.request('POST',path,body=canonical(q),headers={'Content-Type':'application/json'});r=c.getresponse();b=r.read();self.assertEqual(r.status,expected,b)
        return parse(b) if expected==200 else None
    def endpoints(self):
        out={}
        for mode in ('witness','directory',*SIDES):
            cfg=self.make_config(mode);k=self.keys['witnessKey' if mode=='witness' else 'directoryKey' if mode=='directory' else 'sourceKey' if mode==SIDES[0] else 'targetKey'];app=Application(cfg,k.public_key(),None if mode=='witness' else self.operator.public_key(),self.multi_gate(cfg,k));port=self.serve_actual(app,cfg);out[mode]=(port,k)
        return out
    def client_cfg(self,ep,route,fp):
        port,k=ep;pin=keypin(k);name=self.certs_by_fp[fp];return {'endpoint':f'https://127.0.0.1:{port}{route}','caFile':str(self.p/'ca.pem'),'certificateFile':str(self.p/(name+'.pem')),'keyFile':str(self.p/(name+'.key')),'serverSpkiSha256':self.pin,'publicKeyPem':pin['publicKeyPem'],'signerSpkiSha256':pin['spkiSha256']}
    def config(self,eps):
        native=self.pcfg['originalNativeKey'];transfer=self.pcfg['originalTransferAuthorityKey'];return {'pendingJobLiveCustody':{'tenantId':self.s['tenantId']},**{k:self.rr[k] for k in ('directoryId','directoryGeneration','restoreEpoch','registrationSha256')},'authorityId':self.j.a,'storeId':self.j.s,'originalSignerSpkiSha256':keypin(self.issuer)['spkiSha256'],'recoveryAckSpkiSha256':keypin(self.ackkey)['spkiSha256'],'originalNativeSpkiSha256':native['spkiSha256'],'originalNativePublicKeyPem':native['publicKeyPem'],'originalTransferAuthoritySpkiSha256':transfer['spkiSha256'],'originalTransferAuthorityPublicKeyPem':transfer['publicKeyPem'],'witness':self.client_cfg(eps['witness'],'/v1/lifecycle/transition',self.fp1),'directory':self.client_cfg(eps['directory'],'/v1/lifecycle/owner-directory',self.fp1),'participants':{SIDES[0]:self.client_cfg(eps[SIDES[0]],'/v1/lifecycle/writer-evidence',self.fp1),SIDES[1]:self.client_cfg(eps[SIDES[1]],'/v1/lifecycle/writer-evidence',self.fp2)}}

def send(v):print(json.dumps(v,separators=(',',':')),flush=True)
def receive():
    raw=sys.stdin.readline()
    if not raw:raise EOFError('fixture input closed')
    return json.loads(raw)
def main():
    MultiPendingLab.setUpClass();f=MultiPendingLab('runTest');f.setUp()
    try:
        send({'authorityId':f.j.a,'storeId':f.j.s,'devices':f.devices,'owner':f.owner,'head':read(f.j)[2]['head'],'registrations':[v[0] for v in f.routes.values()]})
        seed=receive();need(seed['socket'].startswith('/tmp/nx07-r6-real-pg-') and seed['port']==55499 and Path(seed['socket']).is_dir());f.pg_reader={'host':seed['socket'],'port':seed['port'],'dbname':'postgres','user':'nx_fixture_pending_reader'};f.loss_mode=seed['mode'];t=f.seed_terminal(seed['job'],seed['claim'],seed['outcome']);eps=f.endpoints();send({'transition':t,'config':f.config(eps)})
        cmd=receive();assert cmd=={'finish':True};state=read(f.j);dstate=read(f.dj);withhold=None
        with f.store.txn() as db:
            withhold=db.execute('SELECT token FROM authority').fetchone()[0]
            checkpoint=db.execute("SELECT seq,hash,pending_seq FROM checkpoint WHERE role='witness'").fetchone()
            assert checkpoint==(state[0],state[1],None)
        send({'traces':f.traces,'boundaryCalls':f.boundary_calls,'pendingJob':state[2].get('pendingJob'),'head':state[2]['head'],'deviceSetCount':len(dstate[2]['deviceSet']['entries']),'checkpointExact':True,'holdRetained':withhold is not None})
    finally:f.tearDown();MultiPendingLab.tearDownClass()
if __name__=='__main__':main()
