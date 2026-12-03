"""New R5-only acceptance using the accepted R4 native process/harness.
No previous R4 test methods selected. Real exact R5 provider + mTLS + checkpoint.
"""
import contextlib,http.client,socket,ssl,threading,unittest
from native_supervisor import NativeR4,ROLES,EXE
from r5_native_writer_boundary import NativeWriterBoundary,STAGES,native_r5_command
from provider import canonical,dh,need,parse,ms
from durable_operations import WRITER
from test_provider import u,h,read

class NativeR5(NativeR4):
    def setUp(self):
        super().setUp()
        self.guards=[];self.kill_stage=None;self.pause_stage=None
        self.entered=threading.Event();self.resume=threading.Event();self.finished=threading.Event()
        self.boundary=NativeWriterBoundary(self)
        self.g.upstream.policy.writer_boundary=self.boundary.writer_boundary
        # The missing-history tests must get past authenticated principal
        # action checks and reach exact R5 dispatch, not a TLS/auth failure.
        self.c['principals'][0]['actions']+=['READ_ORDINARY_WRITER_STATUS','SETTLE_HISTORICAL_ORDINARY_WRITER']
    def stage_hook(self,stage,guard):
        if stage==self.pause_stage:
            self.entered.set()
            need(self.resume.wait(1))
        if stage==self.kill_stage:
            guard.process.kill();guard.process.wait(timeout=3)
    def state(self):
        return read(self.j)[2]
    def checkpoint_rows(self):
        with self.store.txn() as db:
            return (db.execute('SELECT token,confirmed FROM authority').fetchone(),
                    db.execute("SELECT seq,hash,pending_seq,pending_hash FROM checkpoint WHERE role='witness'").fetchone())
    def dead_close(self):
        self.assertIsNotNone(self.native.p.poll())
        self.native.cleanup();self.native=None
        self.assertEqual(self.compete(),0)
    def marker(self,name):
        print('NX_R5_CASE '+name+' PASS',flush=True)
    def test_r5_held_stages_six_roles(self):
        for role in ROLES:
            v=self.scope(role);self.open_native(v);n=self.native;pid=n.p.pid
            self.reserve(v);self.assertEqual(self.state()['ordinaryWriter']['status'],'PENDING')
            packet=self.terminal_request(v);self.settle(packet)
            self.assertEqual(self.state()['ordinaryWriter']['status'],'SETTLED')
            a,b=self.guards[-2:]
            self.assertEqual(tuple(a.stages),STAGES);self.assertEqual(tuple(b.stages),STAGES)
            self.assertIs(a.native,n);self.assertIs(b.native,n);self.assertEqual(a.process.pid,pid)
            self.assertIs(a.process,b.process);self.assertNotEqual(a.binding,b.binding)
            self.assertEqual(a.file_identity_sha256,b.file_identity_sha256)
            self.assertEqual(self.compete(),2)
            self.close_native('OS_CLOSED_SETTLED_STATUS_ONLY')
        self.assertEqual(len(self.guards),12);self.assertEqual(self.signed,12)
        self.marker('six_roles_same_native_handle_all_nine_stages')
    def loss_before_mutation(self,stage):
        before=read(self.j);cp=self.checkpoint_rows()
        v=self.scope('NATIVE_AGENT');self.open_native(v)
        self.kill_stage=stage;self.reserve(v,expect=503);self.dead_close()
        self.assertEqual(read(self.j),before);self.assertEqual(self.checkpoint_rows(),cp)
        self.assertEqual(self.signed,0);self.assertEqual(self.guards[-1].stages[-1],stage)
        self.marker(stage.lower()+'_native_loss_no_mutation')
    def test_r5_loss_before_local_lock(self):self.loss_before_mutation('BEFORE_LOCAL_LOCK')
    def test_r5_loss_before_prepare(self):self.loss_before_mutation('BEFORE_PREPARE')
    def test_r5_loss_after_prepare_before_commit(self):
        before=read(self.j);v=self.scope('SYSTEM_HUB');self.open_native(v)
        self.kill_stage='BEFORE_COMMIT';self.reserve(v,expect=503);self.dead_close()
        self.assertEqual(read(self.j),before)
        a,cp=self.checkpoint_rows();self.assertIsNotNone(a[0]);self.assertEqual(a[1],0)
        self.assertEqual(cp[:2],before[:2]);self.assertEqual(cp[2],before[0]+1)
        # Exact external PREPARE exists, old local state must not be thawed.
        from provider import Denied
        with self.assertRaises(Denied):self.recover()
        self.assertEqual(read(self.j),before);self.assertEqual(self.checkpoint_rows(),(a,cp))
        self.marker('prepared_successor_old_local_recovery_denied')
    def test_r5_loss_after_commit_before_confirm(self):
        v=self.scope('PRELOGIN_AGENT');self.open_native(v)
        self.kill_stage='BEFORE_CONFIRM';self.reserve(v,expect=503);self.dead_close()
        n,d,state=read(self.j);self.assertEqual(state['ordinaryWriter']['scope'],v)
        self.assertEqual(state['ordinaryWriter']['status'],'PENDING')
        a,cp=self.checkpoint_rows();self.assertIsNotNone(a[0]);self.assertEqual(a[1],0);self.assertEqual(cp[2:],(n,d))
        self.assertEqual(self.signed,0)
        # Explicit isolated operator checkpoint-only recovery, not a writer
        # settlement. Independently signed lab quiescence, no native replay.
        self.recover();self.assertEqual(read(self.j),(n,d,state))
        self.kill_stage=None
        w=self.scope('MANUAL');self.open_native(w);self.reserve(w,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        self.assertEqual(read(self.j),(n,d,state))
        self.marker('commit_before_confirm_loss_checkpoint_only_pending_preserved')
    def test_r5_loss_after_confirm(self):
        v=self.scope('SCHEDULER_FORWARD');self.open_native(v)
        self.kill_stage='AFTER_CONFIRM';self.reserve(v,expect=503);self.dead_close()
        self.assertEqual(self.state()['ordinaryWriter']['status'],'PENDING')
        a,cp=self.checkpoint_rows();self.assertIsNotNone(a[0]);self.assertEqual(a[1],1)
        self.assertEqual(cp[:2],read(self.j)[:2]);self.assertEqual(self.signed,0)
        self.marker('confirmed_reservation_native_loss_no_signed_reply')
    def test_r5_loss_after_release(self):
        v=self.scope('SCHEDULER_RELEASE');self.open_native(v)
        self.kill_stage='AFTER_RELEASE';self.reserve(v,expect=503);self.dead_close()
        self.assertEqual(self.state()['ordinaryWriter']['status'],'PENDING')
        a,cp=self.checkpoint_rows();self.assertIsNone(a[0]);self.assertEqual(cp[:2],read(self.j)[:2])
        self.assertEqual(self.signed,1)
        self.marker('after_release_native_loss_signed_response_discarded')
    def test_r5_loss_after_settlement_sign(self):
        v=self.scope('MANUAL');self.open_native(v);self.reserve(v)
        p=self.terminal_request(v);self.kill_stage='AFTER_RESPONSE_SIGN'
        self.rpc('SETTLE_ORDINARY_WRITER',p,expect=503);self.dead_close()
        n,d,s=read(self.j);rec=s['ordinaryWriter'];self.assertEqual(rec['status'],'SETTLED')
        self.assertEqual((rec['scope'],rec['outcome'],rec['terminalEvidenceSha256']),(v,p['outcome'],p['terminalEvidenceSha256']))
        self.assertEqual(self.signed,2)
        # Checkpoint recovery is explicit and cannot rewrite the original.
        self.recover();self.kill_stage=None
        self.open_native(v);self.reserve(v,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        self.assertEqual(read(self.j),(n,d,s))
        self.marker('settlement_signed_then_native_loss_no_replay')
    def test_r5_cancel_during_live_guard(self):
        v=self.scope('NATIVE_AGENT');self.open_native(v)
        self.native.command('RESERVE_SENT');self.native.phase='RESERVE_SENT'
        self.pause_stage='BEFORE_CONFIRM';self.kill_stage='BEFORE_CONFIRM'
        q={'domain':WRITER,'action':'RESERVE_ORDINARY_WRITER','authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':{'scope':v}}
        ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(self.p/'client.pem'),str(self.p/'client.key'))
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',self.server.server_port,context=ctx,timeout=3)) as c:
            c.request('POST','/v1/lifecycle/ordinary-writer',body=canonical(q),headers={'Content-Type':'application/json'})
            try:
                self.assertTrue(self.entered.wait(3));self.assertEqual(self.state()['ordinaryWriter']['status'],'PENDING')
                self.assertEqual(self.compete(),2)
                c.sock.shutdown(socket.SHUT_RDWR);c.close()
            finally:self.resume.set()
        # Synchronize on the request boundary mutex, not an arbitrary sleep.
        self.assertTrue(self.boundary.mutex.acquire(timeout=4));self.boundary.mutex.release()
        self.dead_close();self.assertEqual(self.signed,0);self.assertEqual(self.state()['ordinaryWriter']['scope'],v)
        a,cp=self.checkpoint_rows();self.assertIsNotNone(a[0]);self.assertEqual(a[1],0)
        self.marker('cancel_during_live_guard_durable_pending_retained')
    def test_r5_historical_no_scope_rewrite_or_auto_settle(self):
        v=self.scope('PRELOGIN_AGENT');self.open_native(v);self.reserve(v)
        before=read(self.j);self.native.cleanup();self.native=None
        self.assertEqual(self.compete(),0)
        self.stop();self.start();self.g.upstream.remote=self.r
        # Real provider state is COMMITTED for the recovery transition
        # while the independent ordinary writer record is PENDING.
        self.assertEqual(self.state()['state'],'COMMITTED')
        self.assertEqual(self.state()['ordinaryWriter']['status'],'PENDING')
        original={'scope':v,'reservationSha256':dh(v),'outcome':'NO_EFFECT','terminalEvidenceSha256':h('unproven terminal')}
        self.rpc('READ_ORDINARY_WRITER_STATUS',{'reservationSha256':dh(v),'operationNonce':v['operationNonce']},expect=503)
        self.rpc('SETTLE_HISTORICAL_ORDINARY_WRITER',original,expect=503)
        # New boot identity is not historical authority. No rewriting.
        new={**v,'bootId':u()};self.open_native(new);self.reserve(new,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        # A newly acquired OS handle cannot settle the old reservation.
        self.open_native(v);self.rpc('SETTLE_ORDINARY_WRITER',original,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        fresh=self.scope('SYSTEM_HUB');self.open_native(fresh);self.reserve(fresh,expect=503);self.close_native('OS_CLOSED_UNKNOWN')
        self.assertEqual(read(self.j),before);self.assertEqual(self.signed,1)
        self.marker('historical_routes_absent_reboot_original_scope_no_thaw')

    def native_guard_negative(self,mode):
        before=read(self.j);cp=self.checkpoint_rows()
        v=self.scope('MANUAL');self.open_native(v)
        self.native.command('RESERVE_SENT');self.native.phase='RESERVE_SENT'
        request=dh({'lab':'original','scope':v});principal=self.fp
        native_r5_command(self.native,'R5_BEGIN',request,principal)
        if mode=='request_substitution':line='R5_STAGE BEFORE_JOURNAL '+h('foreign')+' '+principal
        elif mode=='principal_substitution':line='R5_STAGE BEFORE_JOURNAL '+request+' '+h('foreign principal')
        elif mode=='skip_stage':line='R5_STAGE BEFORE_LOCAL_LOCK '+request+' '+principal
        elif mode=='repeat_stage':
            native_r5_command(self.native,'R5_STAGE','BEFORE_JOURNAL',request,principal)
            line='R5_STAGE BEFORE_JOURNAL '+request+' '+principal
        elif mode=='early_status':line='RESERVE_STATUS '+' '.join(self.native.key)
        else:raise AssertionError(mode)
        self.native.p.stdin.write(line+'\n');self.native.p.stdin.flush()
        self.assertEqual(self.native.q.get(timeout=4),'DENIED_UNKNOWN')
        self.assertEqual(self.native.p.wait(timeout=5),10);self.dead_close()
        self.assertEqual(read(self.j),before);self.assertEqual(self.checkpoint_rows(),cp)
        self.assertEqual(self.signed,0)
        self.marker('native_guard_'+mode+'_denied')
    def test_r5_native_request_substitution(self):self.native_guard_negative('request_substitution')
    def test_r5_native_principal_substitution(self):self.native_guard_negative('principal_substitution')
    def test_r5_native_skip_stage(self):self.native_guard_negative('skip_stage')
    def test_r5_native_repeat_stage(self):self.native_guard_negative('repeat_stage')
    def test_r5_native_early_status(self):self.native_guard_negative('early_status')

if __name__=='__main__':
    names=[n for n in NativeR5.__dict__ if n.startswith('test_r5_')]
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(NativeR5(n) for n in names))
    raise SystemExit(not result.wasSuccessful())
