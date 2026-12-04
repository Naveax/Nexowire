"""Actual R9 provider/native worker through anonymous private pipes.
Reuse existing R9 setup, but never execute its fixed-file action or old tests.
This suite verifies exchange/delivery/cancel semantics, not product execution.
"""
import importlib.util,os,sys,threading,time,unittest
from pathlib import Path
from provider import canonical,dh,parse,unb64,b64,sha
from test_provider import read
REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('r9_transport_existing',REPO/'test/ai01/protected-supervisor-r9-transport.py')
base=importlib.util.module_from_spec(spec);sys.modules[spec.name]=base;spec.loader.exec_module(base)
mod=base.mod
class Cases(base.Cases):
    def setUp(self):
        super().setUp()
        self.in_r,self.in_w=os.pipe();self.out_r,self.out_w=os.pipe()
        self.pipe=mod.PrivateEffectExchange(self.sup,self.endpoint,self.client('client'),self.pin,self.in_r,self.out_w)
        self.thread=threading.Thread(target=self.pipe.serve,daemon=True);self.thread.start()
    def close_fd(self,name):
        fd=getattr(self,name,None)
        if fd is not None:os.close(fd);setattr(self,name,None)
    def tearDown(self):
        if hasattr(self,'pipe'):
            self.close_fd('in_w');self.close_fd('out_r')
            self.pipe.cancel();self.thread.join(6)
            self.close_fd('in_r');self.close_fd('out_w')
        super().tearDown()
    def send(self,raw):
        data=memoryview(raw+b'\n')
        while data:
            n=os.write(self.in_w,data);self.assertGreater(n,0);data=data[n:]
    def exchange(self,q):
        self.send(canonical(q));data=bytearray()
        while not data.endswith(b'\n'):
            chunk=os.read(self.out_r,4096);self.assertTrue(chunk)
            data.extend(chunk);self.assertLessEqual(len(data),mod.MAX+1)
        raw=bytes(data[:-1])
        env=parse(raw);body=parse(unb64(env['payload']))
        self.assertEqual(body['requestSha256'],dh(q));self.assertEqual(body['nonce'],q['nonce'])
        self.witnesskey.public_key().verify(unb64(env['signature']),unb64(env['payload']))
        return raw,body['result']
    def issued_pipe(self):
        p={'scope':self.scope,'reservationSha256':dh(self.scope),'operatorEvidence':b64(self.approved)}
        q=self.request(mod.RESERVE,{'scope':self.scope});_,r=self.exchange(q)
        self.assertIs(r['effectAuthorized'],False)
        _,r=self.exchange(self.request(mod.ISSUE_EFFECT,p));self.assertIs(r['effectAuthorized'],False)
        return self.request(mod.CONSUME_EFFECT,{**p,'ticket':r['ticket']})
    def await_state(self,wanted):
        until=time.monotonic()+5
        while time.monotonic()<until and self.sup.state!=wanted:time.sleep(.005)
        self.assertEqual(self.sup.state,wanted)
    def await_ack(self):
        until=time.monotonic()+1
        while time.monotonic()<until and not self.sup._pipe_ack:time.sleep(.002)
        self.assertTrue(self.sup._pipe_ack)
    def assert_burned_no_action(self):
        row=read(self.j)[2]['ordinaryWriter']
        self.assertEqual(row['status'],'UNKNOWN');self.assertEqual(row['effect']['state'],'CONSUMED')
        self.check_target(self.before)
    def test_exact_delivery_ack_and_eof(self):
        q=self.issued_pipe();receipt,r=self.exchange(q)
        self.assertIs(r['effectAuthorized'],True);self.assertFalse(self.sup._pipe_ack)
        self.send(canonical({'domain':mod.PIPE_DOMAIN,'command':'ACK_CONSUMPTION',
            'requestSha256':dh(q),'receiptSha256':sha(receipt)}))
        self.await_ack();self.assert_burned_no_action()
        self.close_fd('in_w');self.await_state('UNKNOWN')
        self.assertFalse(self.sup._pipe_ack);self.assertIsNone(self.sup._slot)
        print('NX_R9_PIPE actual_signed_exchange_exact_delivery_ack_eof_invalidates PASS',flush=True)
    def test_unacknowledged_consumption_cannot_take(self):
        q=self.issued_pipe();_,r=self.exchange(q)
        self.assertIs(r['effectAuthorized'],True)
        with self.assertRaises(Exception):self.sup._take_verified_consumption(canonical(q))
        self.await_state('UNKNOWN');self.assert_burned_no_action()
        print('NX_R9_PIPE unacknowledged_slot_denied_burn_preserved PASS',flush=True)
    def test_wrong_ack(self):
        q=self.issued_pipe();receipt,r=self.exchange(q)
        self.send(canonical({'domain':mod.PIPE_DOMAIN,'command':'ACK_CONSUMPTION',
            'requestSha256':dh(q),'receiptSha256':'1'*64}))
        self.await_state('UNKNOWN');self.assertFalse(self.sup._pipe_ack)
        self.assertIsNone(self.sup._slot);self.assert_burned_no_action()
        print('NX_R9_PIPE wrong_receipt_ack_denied PASS',flush=True)
    def test_replay_reserve(self):
        q=self.request(mod.RESERVE,{'scope':self.scope})
        self.exchange(q);before=read(self.j);self.send(canonical(q))
        self.await_state('UNKNOWN');self.assertEqual(read(self.j),before)
        self.check_target(self.before)
        print('NX_R9_PIPE replay_reserve_no_second_mutation PASS',flush=True)
    def test_foreign_scope(self):
        before=read(self.j);q=self.request(mod.RESERVE,{'scope':{**self.scope,'writer':'SYSTEM_HUB'}})
        self.send(canonical(q));self.await_state('UNKNOWN');self.assertEqual(read(self.j),before)
        print('NX_R9_PIPE foreign_role_scope_denied_before_reserve PASS',flush=True)
    def test_lost_consumption_response(self):
        q=self.issued_pipe();self.close_fd('out_r');self.send(canonical(q))
        self.await_state('UNKNOWN');self.assert_burned_no_action()
        self.assertFalse(self.sup._pipe_ack);self.assertIsNone(self.sup._slot)
        print('NX_R9_PIPE broken_reply_after_durable_consume_no_slot PASS',flush=True)
if __name__=='__main__':
    suite=unittest.TestSuite(Cases(n) for n in Cases.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
