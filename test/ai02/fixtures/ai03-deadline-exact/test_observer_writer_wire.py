"""Only NEW MANUAL wire cases. Existing accepted fixtures reused as setup,
never run their old test methods. LAB credentials/linkage are not production.
"""
import contextlib, http.client, ssl, threading, unittest, time, subprocess, fcntl, struct, os
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from provider import *
from binding import BoundGate, INSTANCE_FIELDS
from checkpoint_adapter import CustodyAdapter
from serve import Application, Server, tls_context
from runtime_routes import validate_config
from installer_observer_route import ACTION, DOMAIN, PATH, REG_FIELDS
from installer_correspondence_observer import InstallerCorrespondenceObserver
from test_r4_runtime import RuntimeTests
from test_external_checkpoint import Policy
from test_provider import read, keypin, h, u
from test_installer_correspondence_observer import Tests as MeasurementFixture, envelope, pin, pem, verify_envelope

def enroll_fixture(f,a,s,rr,tenant,head,peer,file=None):
    # Same independently enrolled registration, witness head and actual
    # measured ledger bytes. The linkage format below is LAB ONLY.
    f.a,f.s,f.d=a,s,rr['deviceId'];f.reg=rr['registrationSha256'];f.peer=peer
    f.file=file or f.file;f.scope['fileIdentitySha256']=f.file;f.binding['fileIdentitySha256']=f.file;f.link['fileIdentitySha256']=f.file;f.scope.update({k:rr[k] for k in REG_FIELDS});f.scope.update(tenantId=tenant,head=head)
    f.link.update(authorityId=f.a,storeId=f.s,deviceId=f.d,registrationSha256=f.reg)
    f.ledger.write_bytes(envelope(f.ledgerkey,f.link));f.ledger_hash=sha(f.ledger.read_bytes());f.binding.update(registrationSha256=f.reg,ledgerEvidenceSha256=f.ledger_hash)
    f.scope['intentSha256']=sha(b'nexowire.installer.original-intent.v1\0\x02'+f.attempt.encode()+b''.join(bytes.fromhex(f.binding[k]) for k in ('operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256')))
    f.prep=f.calculate_preparation(f.approved);f.enrolled.update(scope=f.scope,originalBinding=f.binding,preparation=f.prep)
    # Only LAB: independently measure real held files with AI01's published
    # held-inventory digest format. Actual Windows owner and manifest
    # verifier are not executed here. Reuse previous held fixture, not its tests.
    @contextlib.contextmanager
    def held(rq,nonce,deadline):
        with f.hold(rq,nonce,deadline) as original:
            def runtime():
                entries=[]
                for path,fd in f.fds[3:16]:
                    raw=os.pread(fd,os.fstat(fd).st_size,0);entries.append((path.name,len(raw),sha(raw)))
                raw=b'nexowire.core.runtime.held-inventory.v1\0'+struct.pack('<I',len(entries))
                for name,size,d in sorted(entries,key=lambda x:x[0].lower()):
                    name=name.encode('ascii');raw+=struct.pack('<I',len(name))+name+struct.pack('<Q',size)+bytes.fromhex(d)
                return {'manifestSha256':sha(os.pread(f.fds[9][1],os.fstat(f.fds[9][1]).st_size,0)),
                    'signatureFileSha256':sha(os.pread(f.fds[10][1],os.fstat(f.fds[10][1]).st_size,0)),
                    'inventorySha256':sha(raw),'files':len(entries),'payloadBytes':sum(x[1] for x in entries)}
            stages=[];first=None
            def actual_files():
                result=[]
                for path,fd in f.fds:
                    a=os.fstat(fd);b=path.stat();need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns))
                    test=os.open(path,os.O_RDONLY)
                    try:
                        try:fcntl.flock(test,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        except BlockingIOError:pass
                        else:raise Denied('LAB_LOCK_LOST_ON_FINISH')
                    finally:os.close(test)
                    result.append((a.st_dev,a.st_ino,a.st_size,sha(os.pread(fd,a.st_size,0))))
                return result
            class Held:
                ledger_fd=original.ledger_fd
                def observe(self,stage,n,r):
                    nonlocal first
                    need(stage==['BEFORE_MEASUREMENT','AFTER_MEASUREMENT','BEFORE_SIGN','AFTER_SIGN','AFTER_OUTER_SIGN'][len(stages)]);v=original.observe(stage,n,r);stages.append(stage)
                    if first is None:first=actual_files()
                    return {**v,'acceptedRuntimeMeasurement':runtime(),'ledgerRawSha256':sha(os.pread(self.ledger_fd,os.fstat(self.ledger_fd).st_size,0))}
                def finish_observation(self):
                    need(len(stages)==5 and time.monotonic_ns()<deadline and actual_files()==first)
                    return True
                def verify_ledger_evidence(self,raw):return {**verify_envelope(f.ledgerkey.public_key(),raw),'ledgerEvidenceSha256':sha(raw)}
                def measure(self,deadline):return {**original.measure(deadline),'acceptedRuntimeMeasurement':runtime()}
            yield Held()
    f.obs=InstallerCorrespondenceObserver(enrolled=f.enrolled,observer_public_key_pem=pem(f.observerkey.public_key()),observer_spki_sha256=pin(f.observerkey.public_key()),peer_certificate_sha256=peer,held_state=held,sign_existing=f.sign)

class WireTests(RuntimeTests):
    def setUp(self):
        super().setUp();f=MeasurementFixture();f.certs=Path(self.certs.name);f.setUp();self.f=f
        enroll_fixture(f,self.j.a,self.j.s,self.rr,self.s['tenantId'],self.whead,self.fp)
        self.outer_signs=0;self.outer_hook=None;self.no_observer=False;self.before=read(self.dj);self.wbefore=read(self.j)
    def tearDown(self):
        try:self.f.tearDown()
        finally:super().tearDown()
    @contextlib.contextmanager
    def wire(self,**changes):
        t=self;f=self.f;k=self.writer_keys['MANUAL'];c={'role':'directory','authorityId':self.j.a,'storeId':self.j.s,'databasePath':str(self.dj.path),'instanceScope':{k:self.s[k] for k in INSTANCE_FIELDS},'originalAuthorizationSigner':keypin(self.issuer),'signer':keypin(k),'registrationOperator':keypin(self.operator),'tls':{'serverSpkiSha256':self.pin,'certificateFile':str(self.p/'server.pem'),'keyFile':str(self.p/'server.key'),'clientCaFile':str(self.p/'ca.pem')},'runtime':{'mode':'writer','writer':'MANUAL','consentKey':keypin(self.consentkey),'nativeEvidenceKey':keypin(self.native_keys['MANUAL']),'directoryKey':keypin(self.dirkey),'ackIdentity':self.ack,'installerObserver':{**keypin(f.observerkey),'forbiddenSpkiSha256':[keypin(x)['spkiSha256'] for x in self.writer_keys.values()]}},'principals':[{'certificateSha256':self.fp,'notBeforeMs':ms()-100,'expiresMs':ms()+30000,'actions':[ACTION]}]}
        class P(Policy):
            @contextlib.contextmanager
            def hold(self,*args):
                class E:pass
                e=E();e.tenant_id=t.s['tenantId'];e.owner=t.owner;e.runtime_registration=t.rr;e.witness_journal_row=t.wrow;e.enrolled_file_identity_sha256=f.file
                if not t.no_observer:e.installer_correspondence_observer=f.obs
                yield e
            def sign(self,raw):
                t.outer_signs+=1
                if t.outer_hook:t.outer_hook()
                return k.sign(raw)
        c['runtime'].update(changes);g=BoundGate(CustodyAdapter(self.r,self.s,P(self.s['tenantId'],self.owner)),c['instanceScope'],c['originalAuthorizationSigner']);app=Application(c,k.public_key(),self.operator.public_key(),g)
        srv=Server(('127.0.0.1',0),app,tls_context(c));th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
        try:yield srv.server_port,k,app
        finally:srv.shutdown();srv.server_close();th.join(3)
    def request(self):return {'domain':DOMAIN,'action':ACTION,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':{'writer':'MANUAL','scope':self.f.scope.copy(),'challenge':self.f.q(),'observerSpkiSha256':pin(self.f.observerkey.public_key())}}
    def rpc_wire(self,app,q,path=PATH,cert='client',expected=200):
        port,k,_=app;raw=canonical(q);ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(self.p/(cert+'.pem')),str(self.p/(cert+'.key')))
        start=time.monotonic();
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=3)) as con:
            con.request('POST',path,body=raw,headers={'Content-Type':'application/json'});res=con.getresponse();data=res.read();self.assertEqual(res.status,expected,data)
        if expected!=200:return None
        env=parse(data);payload=unb64(env['payload']);k.public_key().verify(unb64(env['signature']),payload);v=parse(payload);self.assertEqual(v['requestSha256'],sha(raw));self.assertEqual(v['nonce'],q['nonce']);self.assertEqual(v['action'],ACTION)
        inner=v['result'];r=parse(inner['payload'].encode('ascii'));self.f.observerkey.public_key().verify(unb64(inner['proof']),inner['payload'].encode('ascii'));self.assertEqual(r['requestSha256'],dh(q['payload']['challenge']));self.assertLessEqual(r['expiresMs'],v['expiresMs']);self.assertIs(r['effectAuthorized'],False);self.assertNotEqual(r['observedLedgerEvidenceSha256'],r['observedSqliteBaselineSha256']);print('WIRE_MS',round((time.monotonic()-start)*1000,3),flush=True);return r
    def unchanged(self):self.assertEqual(read(self.dj),self.before);self.assertEqual(read(self.j),self.wbefore)
    def test_new_wire_real_server_two_signatures(self):
        with self.wire() as app:
            q=self.request();r=self.rpc_wire(app,q);self.assertEqual(r['observedLedgerEvidenceSha256'],self.f.ledger_hash);self.assertEqual(r['observedSqliteBaselineSha256'],self.f.approved);self.assertEqual((self.f.signs,self.outer_signs),(1,1));self.unchanged()
    def test_new_wire_scope_route_acl_and_no_provisioning(self):
        with self.wire() as app:
            self.rpc_wire(app,self.request(),path='/v1/observer/installer-correspondence',expected=503);self.rpc_wire(app,self.request(),cert='foreign',expected=503)
            q=self.request();q['payload']['scope']['registrationSha256']=h('foreign');self.rpc_wire(app,q,expected=503)
            self.no_observer=True;self.rpc_wire(app,self.request(),expected=503);self.assertEqual((self.f.signs,self.outer_signs),(0,0));self.unchanged()
    def test_new_wire_replay_and_independent_measurement(self):
        with self.wire() as app:
            q=self.request();self.rpc_wire(app,q);old=q['nonce'];q['nonce']=h(u());self.rpc_wire(app,q,expected=503);q=self.request();q['nonce']=old;self.rpc_wire(app,q,expected=503);self.assertEqual((self.f.signs,self.outer_signs),(1,1))
            self.f.ledger.write_bytes(b'changed');self.rpc_wire(app,self.request(),expected=503);self.assertEqual((self.f.signs,self.outer_signs),(1,1));self.unchanged()
    def test_new_wire_loss_after_outer_sign(self):
        with self.wire() as app:
            self.outer_hook=lambda:fcntl.flock(self.f.fds[0][1],fcntl.LOCK_UN);self.rpc_wire(app,self.request(),expected=503);self.assertEqual((self.f.signs,self.outer_signs),(1,1));self.unchanged()
    def test_new_wire_cancellation_before_signature(self):
        with self.wire() as app:
            self.f.hook=lambda stage:setattr(self.f,'cancel',True) if stage=='AFTER_MEASUREMENT' else None
            # Direct actual Application with explicit cancellation hook (not a network disconnect claim).
            cert=x509.load_pem_x509_certificate((self.p/'client.pem').read_bytes()).public_bytes(serialization.Encoding.DER)
            with self.assertRaises(Denied):app[2].handle(PATH,canonical(self.request()),cert,lambda:self.f.cancel)
            self.assertEqual((self.f.signs,self.outer_signs),(0,0));self.unchanged()
    def test_new_wire_observer_pin_separation(self):
        with self.assertRaises(Denied):
            with self.wire(installerObserver={**keypin(self.writer_keys['MANUAL']),'forbiddenSpkiSha256':[self.pin]}):pass
        self.unchanged()
    def node_config(self,app):
        f=self.f;q=self.request();p=q['payload']['challenge'];keys={w:keypin(k) for w,k in self.writer_keys.items()};newkey=lambda:keypin(ed25519.Ed25519PrivateKey.generate());ack=keypin(self.ackkey)
        return {'endpoint':f'https://127.0.0.1:{app[0]}{PATH}','request':q,'tls':{'caPem':(self.p/'ca.pem').read_text(),'clientCertificatePem':(self.p/'client.pem').read_text(),'clientKeyPem':(self.p/'client.key').read_text(),'serverSpkiSha256':self.pin},'registration':self.rr,'participants':keys,'observer':keypin(f.observerkey),'originalSigner':keypin(self.issuer),'restore':newkey(),'ack':ack,'ackRegistration':{'serviceIdentity':self.ack['ackServiceIdentity'],'registrationReceiptSha256':self.ack['ackRegistrationReceiptSha256'],'custodyReceiptSha256':self.ack['ackCustodyReceiptSha256']},'consent':newkey(),'effect':newkey(),'approved':{'runtime':{'manifestSha256':f.prep['rollbackRuntimeManifestSha256'],'sourceCommit':'a'*40,'releaseSequence':f.prep['acceptedReleaseSequence'],'reader':'sqlite-only','schemaVersion':1},'helperPin':{'sha256':h('LAB helper'),'signerSha256':h('LAB helper signer')},'approvedStateSha256':f.approved,'sqliteTreeSha256':f.approved,'sqliteRecords':f.records},'input':{'binding':f.binding,'original':{**{k:v for k,v in f.binding.items() if k!='releaseSetSha256'},'releaseFileSha256':f.hashes,'head':self.whead},'operation':p['operation'],'preparation':f.prep}}
    def test_new_wire_node_actual_server(self):
        with self.wire() as app:
            config=self.node_config(app);root=os.environ.get('NX_EXACT_CHECKOUT');args=['node'];cwd=None
            if root:
                root=str(Path(root).resolve());cwd=root;args+=['--import','tsx']
                def git(*args):return subprocess.check_output(['git','-C',root,*args],text=True).strip()
                self.assertEqual(git('rev-parse','HEAD'),'e0f2384da3a9345cec02105d1259efa8e1cdba39');self.assertEqual(git('status','--porcelain','--untracked-files=no'),'')
                for path,blob in [('src/security/recovery-provider-runtime-admission.ts','9e7c69f8476b6e13c5f8df37e580570a2c54e0a7'),('src/security/installer-observer-correspondence.ts','8f8d761eb663d6c1255cb568ceedcf28b83d1387'),('src/security/recovery-r5-runtime-composition.ts','a07736aa7baede5e928213bd3a038ce08f8536d5')]:self.assertEqual(git('hash-object',path),blob)
                # Resolve tsx from the exact checkout; test carrier is not installed product code.
                args=['node','--import',str(Path(root)/'node_modules/tsx/dist/loader.mjs')]
            args.append(str(Path(__file__).with_name('test-observer-writer-client.mjs').resolve()))
            result=subprocess.run(args,input=canonical(config),capture_output=True,cwd=cwd,timeout=15,env={**os.environ,**({'NX_EXACT_CHECKOUT':root} if root else {})});self.assertEqual(result.returncode,0,result.stderr.decode());print(result.stdout.decode().strip(),flush=True);self.assertEqual((self.f.signs,self.outer_signs),(1,1));self.unchanged()
    def test_new_wire_real_disconnect_before_sign(self):
        entered=threading.Event();resume=threading.Event();done=threading.Event()
        def hook(stage):
            if stage=='AFTER_MEASUREMENT':entered.set();need(resume.wait(1.0))
        self.f.hook=hook
        with self.wire() as app:
            ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(self.p/'client.pem'),str(self.p/'client.key'))
            con=http.client.HTTPSConnection('127.0.0.1',app[0],context=ctx,timeout=3);con.request('POST',PATH,body=canonical(self.request()),headers={'Content-Type':'application/json'});self.assertTrue(entered.wait(1));con.sock.shutdown(2);con.close();resume.set()
            # Wait for actual hold release, not an arbitrary retry of the RPC.
            until=time.monotonic()+1
            while self.f.fds and time.monotonic()<until:time.sleep(.005)
            self.assertFalse(self.f.fds);self.assertEqual((self.f.signs,self.outer_signs),(0,0));self.unchanged()
    def test_new_wire_deadline_denial(self):
        self.f.hook=lambda stage:time.sleep(2.25) if stage=='BEFORE_MEASUREMENT' else None
        with self.wire() as app:
            start=time.monotonic();self.rpc_wire(app,self.request(),expected=503);self.assertGreaterEqual(time.monotonic()-start,2.2);self.assertEqual((self.f.signs,self.outer_signs),(0,0));self.unchanged()
    def test_new_wire_config_load_existing_acl(self):
        from serve import config_load
        import copy
        with self.wire() as app:
            c=copy.deepcopy(app[2].c);c.update(canonical=CANONICAL,bind='127.0.0.1',port=15441,legacyProofKeys=None,adapterModule='checkpoint_adapter')
            for p in c['principals']:p.update(authorityId=self.j.a,storeId=self.j.s)
            path=self.root_config=self.p/'writer-observer-config.json';path.write_bytes(canonical(c));loaded,_,_=config_load(path);self.assertEqual(loaded['runtime']['installerObserver']['spkiSha256'],pin(self.f.observerkey.public_key()))
            missing=copy.deepcopy(c);del missing['runtime']['installerObserver'];path.write_bytes(canonical(missing))
            with self.assertRaises(Denied):config_load(path)
            foreign=copy.deepcopy(c);foreign['runtime']['writer']='CORE_WRITER';path.write_bytes(canonical(foreign))
            with self.assertRaises(Denied):config_load(path)
            self.assertEqual((self.f.signs,self.outer_signs),(0,0));self.unchanged()
if __name__=='__main__':
    import sys
    names=sys.argv[1:] or [n for n in dir(WireTests) if n.startswith('test_new_wire_')];need(all(n.startswith('test_new_wire_') for n in names));suite=unittest.TestSuite(WireTests(n) for n in names);result=unittest.TextTestRunner(verbosity=2).run(suite);raise SystemExit(not result.wasSuccessful())
