"""New scoped tests only; existing LAB fixtures supply actual external CAS and TLS.
No inherited acceptance cases executed. No Windows/prod custody claim."""
import contextlib, socket, ssl, threading, time, unittest, http.client, sys, fcntl
from test_observer_writer_wire import verify_envelope, pem, pin, h
from provider import sha, dh
from installer_correspondence_observer import InstallerCorrespondenceObserver
from test_observer_writer_wire import WireTests
from provider import canonical
from installer_observer_route import PATH

class DeadlineTests(WireTests):
    @contextlib.contextmanager
    def tcp(self,app,tls=True):
        with contextlib.closing(socket.create_connection(('127.0.0.1',app[0]),timeout=4)) as sock:
            if not tls:yield sock;return
            ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(self.p/'client.pem'),str(self.p/'client.key'))
            with ctx.wrap_socket(sock,server_hostname='127.0.0.1') as conn:yield conn
    def header(self,raw):return f'POST {PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {len(raw)}\r\nConnection: close\r\n\r\n'.encode()
    def closed(self,sock):
        try:
            data=sock.recv(4096);self.assertFalse(data,data)
        except (ConnectionResetError,ssl.SSLEOFError,BrokenPipeError):pass
    def test_absolute_slow_header(self):
        with self.wire() as app:
            start=time.monotonic()
            with self.tcp(app) as conn:
                conn.sendall(b'POST '+PATH.encode()+b' HTTP/1.1\r\n')
                for _ in range(4):time.sleep(.45);conn.sendall(b'X-Test: x\r\n')
                self.closed(conn)
            elapsed=time.monotonic()-start;print('SLOW_HEADER_SEC',elapsed,flush=True);self.assertGreater(elapsed,2.2);self.assertLess(elapsed,3.0);self.assertEqual(self.f.held_calls,0);self.unchanged()
    def test_absolute_slow_body(self):
        with self.wire() as app:
            start=time.monotonic();raw=canonical(self.request())
            with self.tcp(app) as conn:
                conn.sendall(self.header(raw)+raw[:1]);
                for i in range(1,5):time.sleep(.45);conn.sendall(raw[i:i+1])
                self.closed(conn)
            elapsed=time.monotonic()-start;print('SLOW_BODY_SEC',elapsed,flush=True);self.assertGreater(elapsed,2.2);self.assertLess(elapsed,3.0);self.assertEqual((self.f.signs,self.outer_signs,self.f.held_calls),(0,0,0));self.unchanged()
    def test_handshake_budget_and_accept_independence(self):
        with self.wire() as app:
            start=time.monotonic()
            with self.tcp(app,False) as stalled:
                self.rpc_wire(app,self.request());self.assertLess(time.monotonic()-start,1.5)
                self.closed(stalled)
            elapsed=time.monotonic()-start;print('STALL_TLS_SEC',elapsed,flush=True);self.assertGreater(elapsed,2.2);self.assertLess(elapsed,3.0);self.assertEqual((self.f.signs,self.outer_signs),(1,1));self.unchanged()
    def test_shared_ingress_measurement_budget(self):
        entered=threading.Event()
        def hook(stage):
            if stage=='BEFORE_MEASUREMENT':entered.set();time.sleep(.9)
        self.f.hook=hook
        with self.wire() as app:
            raw=canonical(self.request());start=time.monotonic()
            with self.tcp(app) as conn:
                conn.sendall(self.header(raw)+raw[:1]);time.sleep(1.8);conn.sendall(raw[1:]);self.assertTrue(entered.wait(.5));self.closed(conn)
            elapsed=time.monotonic()-start;print('SHARED_BUDGET_SEC',elapsed,flush=True);self.assertLess(elapsed,3.0);self.assertGreater(elapsed,2.2)
            end=time.monotonic()+1
            while self.f.fds and time.monotonic()<end:time.sleep(.01)
            self.assertFalse(self.f.fds);self.assertEqual((self.f.signs,self.outer_signs),(0,0));self.unchanged()
    def test_16_slots_include_tls(self):
        with self.wire() as app,contextlib.ExitStack() as stack:
            start=time.monotonic();sockets=[stack.enter_context(self.tcp(app,False)) for _ in range(16)];time.sleep(.15)
            with self.tcp(app,False) as rejected:
                t=time.monotonic();self.closed(rejected);self.assertLess(time.monotonic()-t,.6)
            for s in sockets:self.closed(s)
            elapsed=time.monotonic()-start;print('SIXTEEN_TLS_SLOTS_SEC',elapsed,flush=True);self.assertLess(elapsed,3.2)
            time.sleep(.05);self.rpc_wire(app,self.request());self.assertEqual((self.f.signs,self.outer_signs),(1,1));self.unchanged()
    def test_five_native_stages_under_same_hold(self):
        seen=[];f=self.f;orig=f.obs._held_state;budget=[]
        @contextlib.contextmanager
        def held(rq,n,end):
            budget.append(end-time.monotonic_ns())
            with orig(rq,n,end) as old:
                class H:
                    ledger_fd=old.ledger_fd
                    def observe(self,stage,n,r):seen.append(stage);return old.observe(stage,n,r)
                    def measure(self,deadline):budget.append(deadline-time.monotonic_ns());return old.measure(deadline)
                    def verify_ledger_evidence(self,raw):return old.verify_ledger_evidence(raw)
                    def finish_observation(self):return old.finish_observation()
                yield H()
        f.obs._held_state=held
        with self.wire() as app:
            raw=canonical(self.request())
            with self.tcp(app) as conn:
                conn.sendall(self.header(raw)+raw[:1]);time.sleep(.7);conn.sendall(raw[1:]);res=http.client.HTTPResponse(conn);res.begin();self.assertEqual(res.status,200);res.read()
            self.assertEqual(seen,['BEFORE_MEASUREMENT','AFTER_MEASUREMENT','BEFORE_SIGN','AFTER_SIGN','AFTER_OUTER_SIGN']);self.assertTrue(0<budget[1]<budget[0]<1_900_000_000);self.assertEqual((f.signs,self.outer_signs),(1,1));self.unchanged();print('REMAINING_NATIVE_MEASURE_NS',budget,flush=True)
    def test_pre_sign_shorter_limit(self):
        self.f.hook=lambda stage:time.sleep(2.02) if stage=='BEFORE_SIGN' else None
        with self.wire() as app:
            self.rpc_wire(app,self.request(),expected=503);self.assertEqual((self.f.signs,self.outer_signs),(0,0));self.unchanged()
    def test_final_shorter_limit_and_custody(self):
        self.outer_hook=lambda:time.sleep(2.23)
        with self.wire() as app:
            self.rpc_wire(app,self.request(),expected=503);self.assertEqual((self.f.signs,self.outer_signs),(1,1));self.assertFalse(self.f.fds);self.unchanged()

    def test_raw_stability_and_codec_digest_separate(self):
        # Existing signed LAB linkage fixture ONLY. Derive codec digest from
        # authenticated payload, not raw envelope and not the challenge.
        f=self.f;calc=f.calculate_preparation;orig=f.obs._held_state
        def codec(raw):return dh(['LAB ONLY separate codec vector',verify_envelope(f.ledgerkey.public_key(),raw)])
        raw=f.ledger.read_bytes();digest=codec(raw);self.assertNotEqual(digest,sha(raw));self.assertNotEqual(digest,f.approved)
        f.binding['ledgerEvidenceSha256']=digest
        f.scope['intentSha256']=sha(b'nexowire.installer.original-intent.v1\0\x02'+f.attempt.encode()+b''.join(bytes.fromhex(f.binding[k]) for k in ('operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256')))
        f.calculate_preparation=lambda tree:{**calc(tree),'ledgerEvidenceSha256':codec(f.ledger.read_bytes())}
        f.prep=f.calculate_preparation(f.approved);f.enrolled.update(scope=f.scope,originalBinding=f.binding,preparation=f.prep)
        @contextlib.contextmanager
        def held(rq,n,end):
            with orig(rq,n,end) as old:
                class H:
                    ledger_fd=old.ledger_fd
                    def observe(self,*args):return old.observe(*args)
                    def measure(self,deadline):return old.measure(deadline)
                    def verify_ledger_evidence(self,raw):return {**verify_envelope(f.ledgerkey.public_key(),raw),'ledgerEvidenceSha256':codec(raw)}
                    def finish_observation(self):return old.finish_observation()
                yield H()
        f.obs=InstallerCorrespondenceObserver(enrolled=f.enrolled,observer_public_key_pem=pem(f.observerkey.public_key()),observer_spki_sha256=pin(f.observerkey.public_key()),peer_certificate_sha256=self.fp,held_state=held,sign_existing=f.sign)
        with self.wire() as app:
            result=self.rpc_wire(app,self.request());self.assertEqual(result['observedLedgerEvidenceSha256'],digest);self.assertEqual((f.signs,self.outer_signs),(1,1));self.unchanged();print('LAB_CODEC_DISTINCT_FROM_RAW_AND_TREE',flush=True)
    def test_post_outer_sign_loss_with_spent_ingress(self):
        f=self.f;seen=[]
        def hook(stage):
            seen.append(stage)
            if stage=='AFTER_OUTER_SIGN':fcntl.flock(f.fds[0][1],fcntl.LOCK_UN)
        f.hook=hook
        with self.wire() as app:
            raw=canonical(self.request())
            with self.tcp(app) as conn:
                conn.sendall(self.header(raw)+raw[:1]);time.sleep(.6);conn.sendall(raw[1:]);res=http.client.HTTPResponse(conn);res.begin();self.assertEqual(res.status,503);res.read()
            self.assertEqual(seen[-1],'AFTER_OUTER_SIGN');self.assertEqual((f.signs,self.outer_signs),(1,1));self.assertFalse(f.fds);self.unchanged()
    def test_reenrollment_replay_limitation_status_only(self):
        # Simulated observer object replacement, NOT physical restart. Same
        # enrollment without durable nonce tombstones permits remeasurement.
        # This test records the residual limitation, not durable replay PASS.
        f=self.f;old=f.obs
        with self.wire() as app:
            q=self.request();self.rpc_wire(app,q);self.rpc_wire(app,q,expected=503)
            f.obs=InstallerCorrespondenceObserver(enrolled=f.enrolled,observer_public_key_pem=pem(f.observerkey.public_key()),observer_spki_sha256=pin(f.observerkey.public_key()),peer_certificate_sha256=self.fp,held_state=old._held_state,sign_existing=f.sign)
            result=self.rpc_wire(app,q);self.assertIs(result['effectAuthorized'],False);self.assertEqual((f.signs,self.outer_signs,f.measures),(2,2,2));self.unchanged();print('RESIDUAL_REPLAY_ON_SAME_ENROLLMENT_RECREATION_STATUS_ONLY',flush=True)

    def test_native_raw_mismatch_and_explicit_finish_required(self):
        f=self.f;orig=f.obs._held_state;mode='raw'
        @contextlib.contextmanager
        def held(rq,n,end):
            with orig(rq,n,end) as old:
                class H:
                    ledger_fd=old.ledger_fd
                    def observe(self,*args):
                        v=old.observe(*args)
                        if mode=='raw':v['ledgerRawSha256']=h('foreign held ledger bytes')
                        return v
                    def measure(self,deadline):return old.measure(deadline)
                    def verify_ledger_evidence(self,raw):return old.verify_ledger_evidence(raw)
                    def finish_observation(self):return False
                yield H()
        f.obs._held_state=held
        with self.wire() as app:
            self.rpc_wire(app,self.request(),expected=503);self.assertEqual((f.signs,self.outer_signs),(0,0));self.unchanged()
            mode='finish';self.rpc_wire(app,self.request(),expected=503);self.assertEqual((f.signs,self.outer_signs),(1,1));self.unchanged()
    def test_disconnect_after_outer_before_native_finish(self):
        f=self.f;at=threading.Event();resume=threading.Event()
        def hook(stage):
            if stage=='AFTER_OUTER_SIGN':at.set();assert resume.wait(1)
        f.hook=hook
        with self.wire() as app:
            with self.tcp(app) as conn:
                raw=canonical(self.request());conn.sendall(self.header(raw)+raw);self.assertTrue(at.wait(1));conn.shutdown(socket.SHUT_RDWR);resume.set()
            until=time.monotonic()+1
            while f.fds and time.monotonic()<until:time.sleep(.01)
            self.assertFalse(f.fds);self.assertEqual((f.signs,self.outer_signs),(1,1));self.unchanged()

if __name__=='__main__':
    names=sys.argv[1:] or [n for n in DeadlineTests.__dict__ if n.startswith('test_')];assert all(n in DeadlineTests.__dict__ for n in names);result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(DeadlineTests(n) for n in names));raise SystemExit(not result.wasSuccessful())
