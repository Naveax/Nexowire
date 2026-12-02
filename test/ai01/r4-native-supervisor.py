"""Acceptance only: real Windows lock + exact R4 SQLite/checkpoint/mTLS.
Lab observer keys are never production authorization. NO_EFFECT only.
"""
import contextlib,http.client,os,queue,socket,ssl,subprocess,threading,time,unittest
from pathlib import Path
from provider import canonical,parse,sha,dh,ms,need,Denied,unb64
from checkpoint_adapter import CustodyAdapter
from binding import BoundGate
from durable_operations import WRITER,WRITER_EVIDENCE
from test_external_checkpoint import Policy
from test_r4_durable import DurableTests
from test_provider import h,u,read
from serve import Application,Server,Handler,tls_context

EXE=Path(os.environ['NX_NATIVE_FENCE_FIXTURE']).resolve()
ROLES=('PRELOGIN_AGENT','SYSTEM_HUB','NATIVE_AGENT','SCHEDULER_FORWARD','SCHEDULER_RELEASE','MANUAL')

class Native:
    def __init__(self,case,v):
        self.case=case;self.v=dict(v);self.key=(dh(v),v['operationNonce'],v['intentSha256'])
        self.p=subprocess.Popen([str(EXE),'--hold',str(case.file),case.file_sha,case.vol,case.fid,*self.key],
             stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding='ascii',close_fds=True,bufsize=1)
        self.q=queue.Queue()
        self.reader=threading.Thread(target=lambda:[self.q.put(x.rstrip('\r\n')) for x in self.p.stdout],daemon=True);self.reader.start()
        if self.q.get(timeout=5)!='HELD':raise AssertionError('native acquisition failed')
        self.phase='HELD'
    def command(self,op,terminal=None):
        fields=self.key if terminal is None else (*self.key,terminal['outcome'],terminal['terminalEvidenceSha256'])
        self.p.stdin.write(op+' '+' '.join(fields)+'\n');self.p.stdin.flush()
        assert self.q.get(timeout=4)=='MATCHED_STATUS_ONLY',op
    def check(self,v):
        need(self.p.poll() is None and self.v==v and self.key==(dh(v),v['operationNonce'],v['intentSha256']))
        self.command('CHECK')
    def close(self,expected):
        try:
            self.p.stdin.write('CLOSE\n');self.p.stdin.flush()
            assert self.q.get(timeout=5)==expected
            assert self.p.wait(timeout=5)==0
        finally:self.cleanup()
    def cleanup(self):
        if self.p.poll() is None:self.p.kill();self.p.wait(timeout=5)
        self.p.stdin.close();self.reader.join(3);self.p.stdout.close()

class NativeR4(DurableTests):
    def setUp(self):
        super().setUp()
        self.file=self.p/'descriptor.bin';self.file.write_bytes(b'isolated native writer test descriptor only')
        self.file_sha=sha(self.file.read_bytes())
        self.vol,self.fid=subprocess.check_output([str(EXE),'--identity',str(self.file),self.file_sha],text=True,timeout=5).strip().split()
        # Proposal for lab identity codec only, not deployed enrollment.
        self.nativefile=dh({'domain':'nexowire.lab.ntfs-descriptor.v1','volumeSerialHex':self.vol,'fileIdHex':self.fid,'descriptorSha256':self.file_sha})
        self.native=None;self.terminal=None;self.drop=False;self.dropped=threading.Event();self.signed=0;self.receipts=[]
        self.pause_reply=False;self.reply_committed=threading.Event();self.reply_continue=threading.Event();self.reply_finished=threading.Event()
        self.c['principals']=[{'certificateSha256':self.fp,'notBeforeMs':ms()-100,'expiresMs':ms()+120000,'actions':['RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER']}]
        self.c['tls']={'certificateFile':str(self.p/'server.pem'),'keyFile':str(self.p/'server.key'),'clientCaFile':str(self.p/'ca.pem'),'serverSpkiSha256':self.pin}
        outer=self
        class NativePolicy(Policy):
            @contextlib.contextmanager
            def hold(self,*args):
                q=args[5];p=q['payload'];v=p['scope'];act=q['action']
                need(outer.native is not None and v['fileIdentitySha256']==outer.nativefile)
                outer.native.check(v)
                need(outer.native.phase==('RESERVE_SENT' if act=='RESERVE_ORDINARY_WRITER' else 'SETTLE_SENT'))
                class E:pass
                e=E();e.tenant_id=outer.s['tenantId'];e.owner=outer.owner;e.runtime_registration=outer.rr;e.enrolled_file_identity_sha256=outer.nativefile
                with contextlib.closing(outer.dj.connect()) as db:
                    n,d,x=outer.dj.latest(db);prev=db.execute('SELECT previous FROM journal WHERE seq=?',(n,)).fetchone()[0]
                e.directory_journal_row={'sequence':str(n),'previous':prev,'digest':d,'state':x}
                base={'domain':WRITER_EVIDENCE,'decision':'RESERVE_HELD_WRITER' if act=='RESERVE_ORDINARY_WRITER' else 'SETTLE_HELD_WRITER','scopeSha256':dh(v),'nonce':q['nonce'],'requestSha256':dh(q),'issuedMs':ms(),'expiresMs':ms()+4500}
                if act=='SETTLE_ORDINARY_WRITER':
                    # No fixture effect entrypoint exists. Independently compare
                    # exact terminal observation bytes, not caller-supplied hash.
                    need(outer.terminal is not None and outer.terminal['scopeSha256']==dh(v) and p['outcome']=='NO_EFFECT' and p['reservationSha256']==dh(v) and p['terminalEvidenceSha256']==dh(outer.terminal))
                    outer.native.command('CHECK_TERMINAL',p)
                    base.update(reservationSha256=p['reservationSha256'],outcome=p['outcome'],terminalEvidenceSha256=p['terminalEvidenceSha256'])
                e.ordinary_writer_evidence=outer.env(base,outer.writerkeys[v['writer']])
                self.active=v;self.terminal_packet=p if act=='SETTLE_ORDINARY_WRITER' else None
                try:yield e
                finally:self.active=None;self.terminal_packet=None
            def sign(self,raw):
                need(self.active is not None)
                outer.native.check(self.active)
                if self.terminal_packet is not None:outer.native.command('CHECK_TERMINAL',self.terminal_packet)
                # Independent process verifies the actual exclusive byte lock
                # remains held when R4 signs its post-commit reply.
                need(outer.compete()==2)
                outer.signed+=1
                return outer.witnesskey.sign(raw)
        self.g=BoundGate(CustodyAdapter(self.r,self.s,NativePolicy(self.s['tenantId'],self.owner)),self.c['instanceScope'],self.c['originalAuthorizationSigner'])
        self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g)
        class LossHandler(Handler):
            def do_POST(self):
                if outer.pause_reply:
                    # Test the real client cancellation/timeout after R4
                    # committed but before the signed response was received.
                    outer.pause_reply=False;self.close_connection=True
                    try:
                        n=int(self.headers['Content-Length']);raw=self.rfile.read(n)
                        out=outer.app0.handle(self.path,raw,self.connection.getpeercert(binary_form=True))
                        outer.reply_committed.set()
                        if not outer.reply_continue.wait(2):return
                        self.send_response(200);self.send_header('Content-Type','application/json')
                        self.send_header('Content-Length',str(len(out)));self.send_header('Connection','close');self.end_headers();self.wfile.write(out)
                    except OSError:pass
                    finally:outer.reply_finished.set()
                    return
                if not outer.drop:return super().do_POST()
                outer.drop=False;self.close_connection=True
                n=int(self.headers['Content-Length']);raw=self.rfile.read(n)
                outer.app0.handle(self.path,raw,self.connection.getpeercert(binary_form=True))
                outer.dropped.set()
                with contextlib.suppress(OSError):self.connection.shutdown(socket.SHUT_RDWR)
        self.server=Server(('127.0.0.1',0),self.app0,tls_context(self.c))
        self.server.RequestHandlerClass=LossHandler
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):
        if getattr(self,'server',None):self.server.shutdown();self.server.server_close();self.thread.join(3)
        if getattr(self,'native',None):self.native.cleanup();self.native=None
        super().tearDown()
    def compete(self):
        return subprocess.run([str(EXE),'--compete',str(self.file)],timeout=5).returncode
    def scope(self,role):
        return {**self.ws(),'writer':role}
    def open_native(self,v):
        self.native=Native(self,v);self.assertEqual(self.compete(),2)
    def close_native(self,expected):
        self.native.close(expected);self.native=None;self.assertEqual(self.compete(),0)
    def rpc(self,act,p,expect=200,lose=False):
        q={'domain':WRITER,'action':act,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p};raw=canonical(q)
        ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(self.p/'client.pem'),str(self.p/'client.key'))
        start=time.monotonic();self.drop=lose;self.dropped.clear()
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',self.server.server_port,context=ctx,timeout=3)) as con:
            con.connect()
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            cert=x509.load_der_x509_certificate(con.sock.getpeercert(binary_form=True))
            self.assertEqual(sha(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)),self.pin)
            con.request('POST','/v1/lifecycle/ordinary-writer',body=raw,headers={'Content-Type':'application/json','Connection':'close'})
            if lose:
                with self.assertRaises((OSError,http.client.HTTPException)):con.getresponse()
                self.assertTrue(self.dropped.wait(3));return None
            res=con.getresponse();data=res.read();self.assertEqual(res.status,expect,data)
        if expect!=200:return None
        env=parse(data);body=unb64(env['payload']);self.witnesskey.public_key().verify(unb64(env['signature']),body);v=parse(body)
        self.assertEqual(set(v),set('domain action authorityId storeId nonce requestSha256 issuedMs expiresMs result'.split()))
        self.assertEqual({k:v[k] for k in ('domain','action','authorityId','storeId','nonce')},{k:q[k] for k in ('domain','action','authorityId','storeId','nonce')})
        self.assertEqual(v['requestSha256'],sha(raw));self.assertLess(time.monotonic()-start,3)
        self.assertTrue(v['issuedMs']<=ms()<v['expiresMs'] and v['expiresMs']-v['issuedMs']<=2000)
        result=v['result'];self.assertEqual(result,{'status':'PENDING' if act=='RESERVE_ORDINARY_WRITER' else 'SETTLED','reservationSha256':dh(p['scope']),'effectAuthorized':False})
        self.receipts.append(v);return result
    def reserve(self,v,lose=False,expect=200):
        self.native.command('RESERVE_SENT');self.native.phase='RESERVE_SENT'
        r=self.rpc('RESERVE_ORDINARY_WRITER',{'scope':v},expect,lose)
        if r is not None:self.native.command('RESERVE_STATUS');self.native.phase='PENDING'
        return r
    def terminal_request(self,v):
        self.native.check(v)
        # Fixture has no application or effect entrypoint. Only exact
        # NO_EFFECT observations may be signed; no positive production grant.
        self.terminal={'domain':'nexowire.lab.native-no-effect.v1','scopeSha256':dh(v),'operationNonce':v['operationNonce'],'intentSha256':v['intentSha256'],'fileIdentitySha256':v['fileIdentitySha256'],'outcome':'NO_EFFECT','effectAuthorized':False}
        packet={'scope':v,'reservationSha256':dh(v),'outcome':'NO_EFFECT','terminalEvidenceSha256':dh(self.terminal)}
        self.native.command('SETTLE_SENT',packet);self.native.phase='SETTLE_SENT'
        return packet
    def settle(self,p,lose=False):
        r=self.rpc('SETTLE_ORDINARY_WRITER',p,lose=lose)
        if r is not None:self.native.command('SETTLE_STATUS',p);self.native.phase='SETTLED'
        return r
    def test_native_all_six_writer_reserve_settle(self):
        for role in ROLES:
            v=self.scope(role);self.open_native(v);self.reserve(v)
            self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
            self.settle(self.terminal_request(v))
            self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'SETTLED')
            self.close_native('OS_CLOSED_SETTLED_STATUS_ONLY')
        self.assertEqual(self.signed,12)
        print('NX_R4_CASE all_six_roles_held_reserve_no_effect_settle PASS',flush=True)
    def test_native_lost_reservation_crash_and_reboot_denial(self):
        v=self.scope('PRELOGIN_AGENT');self.open_native(v);self.reserve(v,lose=True)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
        self.native.cleanup();self.native=None
        self.assertEqual(self.compete(),0) # kernel released, authority did not
        self.stop();self.start()
        # Recreate adapter against restarted exact external checkpoint; same
        # original durable provider record and no automatic clearing.
        self.g.upstream.remote=self.r
        other=self.scope('SYSTEM_HUB');self.open_native(other)
        self.reserve(other,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        reboot={**v,'bootId':u()};self.open_native(reboot)
        self.reserve(reboot,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],v)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
        print('NX_R4_CASE lost_reserve_crash_restart_reboot_pending PASS',flush=True)
    def test_native_lost_settlement_no_replay(self):
        v=self.scope('MANUAL');self.open_native(v);self.reserve(v)
        p=self.terminal_request(v);self.settle(p,lose=True)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'SETTLED')
        self.close_native('OS_CLOSED_UNKNOWN')
        self.open_native(v);self.reserve(v,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        self.assertEqual(self.signed,2)
        print('NX_R4_CASE lost_settlement_local_unknown_no_replay PASS',flush=True)
    def negative_terminal(self,field):
        v=self.scope('NATIVE_AGENT');self.open_native(v);self.reserve(v)
        p=self.terminal_request(v)
        changes={'foreign_terminal':{'terminalEvidenceSha256':h('foreign')},'applied_without_effect':{'outcome':'APPLIED'},'foreign_nonce':{'scope':{**v,'operationNonce':h('foreign')}},'foreign_intent':{'scope':{**v,'intentSha256':h('other')}}}
        self.rpc('SETTLE_ORDINARY_WRITER',{**p,**changes[field]},expect=503)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
        # An HTTP error is ambiguous to the caller. Do not retry even though
        # this isolated observer can inspect the unchanged lab journal.
        self.close_native('OS_CLOSED_UNKNOWN')
        print('NX_R4_CASE '+field+'_denied_pending_preserved PASS',flush=True)
    def test_native_foreign_terminal(self):self.negative_terminal('foreign_terminal')
    def test_native_applied_without_effect(self):self.negative_terminal('applied_without_effect')
    def test_native_foreign_nonce(self):self.negative_terminal('foreign_nonce')
    def test_native_foreign_intent(self):self.negative_terminal('foreign_intent')

    def test_native_terminal_digest_cannot_change_in_held_session(self):
        v=self.scope('MANUAL');self.open_native(v);self.reserve(v)
        packet=self.terminal_request(v)
        # Send a conflicting terminal digest to the same actual held context.
        # No provider settlement request is sent after the local denial.
        line='CHECK_TERMINAL '+' '.join((*self.native.key,packet['outcome'],h('substitute terminal')))+'\n'
        self.native.p.stdin.write(line);self.native.p.stdin.flush()
        self.assertEqual(self.native.q.get(timeout=4),'DENIED_UNKNOWN')
        self.assertEqual(self.native.p.wait(timeout=5),10)
        self.native.cleanup();self.native=None
        self.assertEqual(self.compete(),0)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],v)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
        self.assertEqual(self.signed,1)
        print('NX_R4_CASE held_terminal_digest_substitution_denied PASS',flush=True)

    def cancelled_or_timed_out_after_commit(self,cancel):
        v=self.scope('SCHEDULER_FORWARD');self.open_native(v)
        self.native.command('RESERVE_SENT');self.native.phase='RESERVE_SENT'
        q={'domain':WRITER,'action':'RESERVE_ORDINARY_WRITER','authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':{'scope':v}}
        ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(self.p/'client.pem'),str(self.p/'client.key'))
        self.pause_reply=True
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',self.server.server_port,context=ctx,timeout=3)) as con:
            con.connect()
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            cert=x509.load_der_x509_certificate(con.sock.getpeercert(binary_form=True))
            self.assertEqual(sha(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)),self.pin)
            raw=canonical(q);con.request('POST','/v1/lifecycle/ordinary-writer',body=raw,headers={'Content-Type':'application/json','Connection':'close'})
            try:
                self.assertTrue(self.reply_committed.wait(3),'R4 commit not observed')
                self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
                self.assertEqual(self.compete(),2)
                if cancel:
                    con.sock.shutdown(socket.SHUT_RDWR);con.close()
                else:
                    con.sock.settimeout(.1)
                    with self.assertRaises(TimeoutError):con.getresponse()
                    con.close()
                # No status transition/settlement after a timeout or cancellation.
                self.close_native('OS_CLOSED_UNKNOWN')
            finally:self.reply_continue.set()
        self.assertTrue(self.reply_finished.wait(3))
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['scope'],v)
        self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
        self.assertEqual(self.signed,1)
        print('NX_R4_CASE '+('client_cancel' if cancel else 'client_timeout')+'_after_commit_pending_preserved PASS',flush=True)
    def test_freshness_client_cancel_after_commit(self):self.cancelled_or_timed_out_after_commit(True)
    def test_freshness_client_timeout_after_commit(self):self.cancelled_or_timed_out_after_commit(False)
    def test_freshness_pre_cancel_no_rpc(self):
        v=self.scope('SCHEDULER_RELEASE');before=read(self.j);self.open_native(v)
        # The caller is cancelled before any network submission; never
        # fabricate settlement or send reserve after cancellation.
        self.close_native('OS_CLOSED_UNKNOWN')
        self.assertEqual(read(self.j),before);self.assertEqual(self.signed,0)
        print('NX_R4_CASE pre_cancel_no_reservation_or_settlement PASS',flush=True)

    def node_call(self,v,settlement=None,pre_cancel=False):
        import json
        from test_provider import keypin
        def ep(k,path):
            return {**keypin(k),'endpoint':f'https://127.0.0.1:{self.server.server_port}{path}','caPem':(self.p/'ca.pem').read_text(),'clientCertificatePem':(self.p/'client.pem').read_text(),'clientKeyPem':(self.p/'client.key').read_text(),'serverSpkiSha256':self.pin,'timeoutMs':2500}
        wp=ep(self.witnesskey,'/v1/lifecycle/readback')
        ack=ep(self.ackkey,'/v1/lifecycle/ack')
        config={'authorityId':self.j.a,'storeId':self.j.s,**{k:x for k,x in wp.items() if k not in ('publicKeyPem','spkiSha256')},'witnessPublicKeyPem':wp['publicKeyPem'],'witnessSpkiSha256':wp['spkiSha256'],'recoveryAckSpkiSha256':ack['spkiSha256']}
        # Directory/ACK/participant configuration is constructor-only in this
        # ordinary writer test; no requests to those endpoint paths are made.
        data={'witness':config,'registration':self.rr,'issuer':keypin(self.issuer),'directory':ep(self.dirkey,'/v1/lifecycle/owner-directory'),'ack':ack,'participants':{k:ep(self.dirkey if k=='OWNER_DIRECTORY' else key,'/v1/lifecycle/writer-evidence') for k,key in self.writerkeys.items()},'ackRegistration':{'serviceIdentity':self.ack['ackServiceIdentity'],'registrationReceiptSha256':self.ack['ackRegistrationReceiptSha256'],'custodyReceiptSha256':self.ack['ackCustodyReceiptSha256']},'durableOperations':{'tenantId':self.s['tenantId'],'fileIdentitySha256':self.nativefile,'writer':ep(self.witnesskey,'/v1/lifecycle/ordinary-writer'),'issuance':ep(self.witnesskey,'/v1/lifecycle/ack-issuance')},'operation':{k:v[k] for k in ('writer','operationId','operationNonce','intentSha256','head')},'settlement':None if settlement is None else {k:settlement[k] for k in ('reservationSha256','outcome','terminalEvidenceSha256')},'preCancel':pre_cancel}
        proc=subprocess.run(['node',os.environ['NX_R4_NODE_CLIENT']],input=json.dumps(data),text=True,capture_output=True,timeout=12)
        self.assertEqual(proc.returncode,0,proc.stderr)
        return json.loads(proc.stdout)
    def test_client_exact_ai02_six_roles(self):
        for role in ROLES:
            v=self.scope(role);self.open_native(v)
            self.native.command('RESERVE_SENT');self.native.phase='RESERVE_SENT'
            r=self.node_call(v);self.assertEqual(r,{'status':'PENDING','reservationSha256':dh(v),'effectAuthorized':False})
            self.native.command('RESERVE_STATUS');self.native.phase='PENDING'
            self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'PENDING')
            p=self.terminal_request(v);s=self.node_call(v,p)
            self.assertEqual(s,{'status':'SETTLED','reservationSha256':dh(v),'effectAuthorized':False})
            self.native.command('SETTLE_STATUS',p);self.native.phase='SETTLED'
            self.assertEqual(read(self.j)[2]['ordinaryWriter']['status'],'SETTLED')
            self.close_native('OS_CLOSED_SETTLED_STATUS_ONLY')
        self.assertEqual(self.signed,12)
        print('NX_R4_CASE exact_ai02_client_all_six_held_roles PASS',flush=True)
    def test_client_exact_ai02_pre_cancel(self):
        v=self.scope('MANUAL');before=read(self.j);self.open_native(v)
        self.assertEqual(self.node_call(v,pre_cancel=True),{'cancelled':True})
        self.close_native('OS_CLOSED_UNKNOWN')
        self.assertEqual(read(self.j),before);self.assertEqual(self.signed,0)
        print('NX_R4_CASE exact_ai02_client_pre_cancel_no_rpc PASS',flush=True)

if __name__=='__main__':
    import sys
    prefixes=('test_client_',) if '--node-only' in sys.argv else (('test_freshness_',) if '--freshness-only' in sys.argv else ('test_native_','test_freshness_','test_client_'))
    names=[n for n in NativeR4.__dict__ if n.startswith(prefixes)]
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(NativeR4(n) for n in names))
    raise SystemExit(not result.wasSuccessful())
