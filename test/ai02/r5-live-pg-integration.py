"""Actual PG16 + exact R5 signer/CAS/mTLS; native/consent remain synthetic.
Acceptance only. Reuses existing R4 disposable PG schema and exact stage DML.
"""
import contextlib,http.client,importlib.util,ssl,threading,unittest
from pathlib import Path
from psycopg.types.json import Jsonb
from provider import *
from test_provider import h,u,keypin,read
from test_r5_signer import SignerTests
from ack_custody import AckSignerApplication,RemoteBurn,serve_signer
from serve import Application,Server,tls_context
from issuer_pg_r5_boundary import IssuerPgBoundary,SignerPgBoundary,current_guard,reader_observe
from durable_operations import ISSUE
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('ai02_r4_pg_fixture',ROOT/'test/ai02/r4-atomic-integration.py')
old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)

def configure(conn):
    with conn('nx_fixture_admin') as a:
        a.execute('CREATE ROLE nx_lifecycle_ack_live_reader NOLOGIN; CREATE ROLE nx_fixture_ack_reader LOGIN; GRANT nx_lifecycle_ack_live_reader TO nx_fixture_ack_reader')
        a.execute('CREATE SCHEMA nx_ack_review; CREATE EXTENSION pgrowlocks WITH SCHEMA nx_ack_review')
        a.execute('REVOKE ALL ON SCHEMA nx_ack_review FROM PUBLIC; REVOKE ALL ON FUNCTION nx_ack_review.pgrowlocks(text) FROM PUBLIC; GRANT USAGE ON SCHEMA nx_ack_review TO nx_lifecycle_sql_owner; GRANT EXECUTE ON FUNCTION nx_ack_review.pgrowlocks(text) TO nx_lifecycle_sql_owner')
        a.execute((ROOT/'sql/recovery-ack-live-observation-review.sql').read_text())
        a.execute('GRANT USAGE ON SCHEMA helper_selection TO nx_lifecycle_ack_live_reader; GRANT EXECUTE ON FUNCTION helper_selection.observe_exact_consume_ack_lock_review(jsonb,uuid,bigint,text,integer[]) TO nx_lifecycle_ack_live_reader')
        assert a.execute("""SELECT
         has_table_privilege('nx_fixture_ack_reader','core_dispatch.authorities','SELECT'),
         has_table_privilege('nx_fixture_ack_reader','helper_selection.leases','SELECT'),
         has_function_privilege('nx_fixture_ack_reader','helper_selection.lock_exact_consume_for_ack(jsonb,uuid,bigint,text)','EXECUTE'),
         has_function_privilege('nx_fixture_ack_reader','helper_selection.stage_recovery_consume(jsonb,uuid,bigint,text,text)','EXECUTE'),
         has_function_privilege('nx_fixture_ack_reader','nx_ack_review.pgrowlocks(text)','EXECUTE'),
         has_function_privilege('nx_fixture_issuer','helper_selection.observe_exact_consume_ack_lock_review(jsonb,uuid,bigint,text,integer[])','EXECUTE')""").fetchone()==(False,)*6
    print('R5_PG_READER_ACL_DISJOINT PASS',flush=True)

class PgCases(SignerTests):
    def setUp(self):
        self.kill_stage=None;self.killed=False;self.last_pid=None
        super().setUp()
        self.sc['deadlineMs']=ms()+28000;self.sc.pop('envelopeSha256')
        self.raw=canonical(self.env({'domain':'nexowire.recovery.original-authorization.v1','scope':self.sc},self.issuer))
        self.sc['envelopeSha256']=sha(self.raw)
        with self.conn('nx_fixture_admin') as a:
            a.execute('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES(%s,1)',(self.j.a,))
            a.execute('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard')
            a.execute('UPDATE core_dispatch.authorities SET lifecycle_store_id=%s,lifecycle_sequence=%s,lifecycle_head=%s WHERE authority_id=%s',(self.j.s,self.whead['sequence'],self.whead['hash'],self.j.a))
            a.execute('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard')
        self.c['principals'][0]['certificateSha256']=self.fp
        self.c['tls'].update(certificateFile=str(self.p/'server.pem'),keyFile=str(self.p/'server.key'),clientCaFile=str(self.p/'ca.pem'))
        self.setup_provider()
        self.provider_server=Server(('127.0.0.1',0),self.app0,tls_context(self.c))
        self.provider_thread=threading.Thread(target=self.provider_server.serve_forever,daemon=True);self.provider_thread.start()
    def tearDown(self):
        if getattr(self,'provider_server',None):
            self.provider_server.shutdown();self.provider_server.server_close();self.provider_thread.join(2)
        super().tearDown()
    def kill(self,pid):
        with self.conn('nx_fixture_admin') as db:
            need(db.execute('SELECT pg_terminate_backend(%s,1000)',(int(pid),)).fetchone()[0] is True)
        self.killed=True
    def hook(self,stage,obs):
        self.signer_stages.append(stage);self.last_pid=obs['pid']
        if stage==self.kill_stage:self.kill(obs['pid'])
    def start_signer(self):
        outer=self;boundary=SignerPgBoundary(lambda:self.conn('nx_fixture_ack_reader'),self.hook)
        class Policy:
            live_boundary=staticmethod(boundary.live_boundary)
            def sign(self,raw):
                outer.calls+=1;sig=outer.ackkey.sign(raw)
                if outer.kill_stage=='DURING_SIGN':outer.kill(outer.last_pid)
                return sig
        app=AckSignerApplication(self.s,self.fp,keypin(self.witnesskey),keypin(self.ackevkey),keypin(self.ackkey),RemoteBurn(self.remote('foreign')),Policy())
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'ackserver.pem',self.p/'ackserver.key');ctx.load_verify_locations(cafile=self.p/'ca.pem')
        self.ackserver=serve_signer(('127.0.0.1',0),app,ctx)
        self.ackthread=threading.Thread(target=self.ackserver.serve_forever,daemon=True);self.ackthread.start()
        self.c['durableOperations']['ackSigner']['endpoint']=f'https://127.0.0.1:{self.ackserver.server_port}/v1/lifecycle/sign-reserved-ack'
    def setup_provider(self):
        super().setup_provider()
        p=self.g.upstream.policy;p.ack_boundary=IssuerPgBoundary(lambda:self.conn('nx_fixture_issuer'),self.fp).ack_boundary
        old_hold=p.hold;outer=self
        @contextlib.contextmanager
        def hold(*args):
            with old_hold(*args) as e:
                if args[5]['action']=='ISSUE_COMMITTED_ACK':
                    ev=parse(unb64(e.ack_commit_evidence['payload']))
                    ev['pgCommitSha256']=current_guard().binding
                    e.ack_commit_evidence=outer.env(ev,outer.ackevkey)
                yield e
        p.hold=hold;self.app0=Application(self.c,self.witnesskey.public_key(),None,self.g)
        if getattr(self,'provider_server',None):self.provider_server.app=self.app0
    def rpc_d(self,act,p):
        q={'domain':ISSUE,'action':act,'authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':p}
        need(act=='ISSUE_COMMITTED_ACK')
        ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'))
        ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(self.p/'client.pem',self.p/'client.key')
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',self.provider_server.server_port,context=ctx,timeout=3)) as c:
            c.request('POST','/v1/lifecycle/ack-issuance',body=canonical(q),headers={'Content-Type':'application/json','Connection':'close'})
            r=c.getresponse();need(r.status==200);env=parse(r.read(MAX+1))
        raw=unb64(env['payload']);self.witnesskey.public_key().verify(unb64(env['signature']),raw)
        v=parse(raw);need(v['nonce']==q['nonce'] and v['requestSha256']==dh(q));return v['result']
    def consume(self):
        t=super().consume()
        with self.conn('nx_fixture_consume') as db:
            db.execute('BEGIN');db.execute("SET LOCAL synchronous_commit='on'")
            v=db.execute('SELECT helper_selection.stage_recovery_consume(%s::jsonb,%s::uuid,%s::bigint,%s::text,%s::text)',(Jsonb(t['scope']),t['leaseId'],t['previous']['sequence'],t['previous']['hash'],t['next']['hash'])).fetchone()[0]
            need(str(v)==t['leaseId']);db.execute('COMMIT')
        return t
    def test_pg_positive(self):
        t=self.consume();v=self.issue(t);self.assertEqual(v['status'],'ACK_ISSUED_ONCE')
        self.assertEqual((self.calls,self.burn_count()),(1,1))
        self.assertEqual(self.signer_stages,['BEFORE_BURN','AFTER_BURN','AFTER_SIGN','BEFORE_REPLY'])
        self.ackkey.public_key().verify(unb64(v['ack']['signature']),unb64(v['ack']['payload']))
        with self.conn('nx_fixture_admin') as db:
            db.execute('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=%s FOR UPDATE NOWAIT',(self.j.a,)).fetchone()
        with self.assertRaises(Denied):self.issue(t)
        print('R5_PG_ACTUAL_SIGNER_ONCE_AND_RELEASE PASS',flush=True)
    def test_pg_missing(self):
        t=super().consume()
        with self.assertRaises(Denied):self.issue(t)
        self.assertEqual((self.calls,self.burn_count()),(0,0))
        self.assertIsNone(read(self.j)[2].get('ackIssuance'))
        print('R5_PG_MISSING_COMMITTED_CONSUME_DENIED PASS',flush=True)
    def test_pg_uncommitted(self):
        t=super().consume()
        with self.conn('nx_fixture_consume') as db:
            db.execute('BEGIN');db.execute("SET LOCAL synchronous_commit='on'")
            v=db.execute('SELECT helper_selection.stage_recovery_consume(%s::jsonb,%s::uuid,%s::bigint,%s::text,%s::text)',(Jsonb(t['scope']),t['leaseId'],t['previous']['sequence'],t['previous']['hash'],t['next']['hash'])).fetchone()[0]
            need(str(v)==t['leaseId'])
            try:
                with self.assertRaises(Denied):self.issue(t)
                self.assertEqual((self.calls,self.burn_count()),(0,0))
                self.assertIsNone(read(self.j)[2].get('ackIssuance'))
            finally:db.execute('ROLLBACK')
        print('R5_PG_UNCOMMITTED_CONSUME_DENIED PASS',flush=True)
    def test_pg_concurrent(self):
        t=self.consume();barrier=threading.Barrier(2);results=[];errors=[]
        def attempt():
            try:
                barrier.wait(timeout=2);results.append(self.issue(t)['status'])
            except Denied:results.append('DENIED')
            except BaseException as e:errors.append(repr(e))
        workers=[threading.Thread(target=attempt) for _ in range(2)]
        for w in workers:w.start()
        for w in workers:w.join(5)
        self.assertFalse(any(w.is_alive() for w in workers))
        self.assertEqual(errors,[])
        self.assertCountEqual(results,['ACK_ISSUED_ONCE','DENIED'])
        self.assertEqual((self.calls,self.burn_count()),(1,1))
        print('R5_PG_CONCURRENT_ISSUANCE_ONE_USE PASS',flush=True)
    def test_pg_markers_without_row_lock(self):
        from issuer_pg_r5_boundary import keys
        t=self.consume();q={'domain':ISSUE,'action':'ISSUE_COMMITTED_ACK','authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':{'transition':t,'ack':self.make_ack(t)}}
        k=keys(q)
        with self.conn('nx_fixture_issuer') as db,self.conn('nx_fixture_ack_reader') as reader:
            db.execute('BEGIN')
            try:
                for i in (0,2):
                    need(db.execute('SELECT pg_try_advisory_xact_lock(%s::integer,%s::integer)',k[i:i+2]).fetchone()[0] is True)
                with self.assertRaises(Exception):reader_observe(reader,q)
            finally:db.execute('ROLLBACK')
        print('R5_PG_REQUEST_MARKERS_WITHOUT_ROW_LOCK_DENIED PASS',flush=True)
    def test_pg_nonce_and_unlock(self):
        t=self.consume();q={'domain':ISSUE,'action':'ISSUE_COMMITTED_ACK','authorityId':self.j.a,'storeId':self.j.s,'nonce':h(u()),'payload':{'transition':t,'ack':self.make_ack(t)}}
        b=IssuerPgBoundary(lambda:self.conn('nx_fixture_issuer'),self.fp)
        with self.conn('nx_fixture_ack_reader') as reader:
            with b.ack_boundary(q,self.fp) as guard:
                self.assertEqual(reader_observe(reader,q),guard.observation)
                with self.assertRaises(Exception):reader_observe(reader,{**q,'nonce':h(u())})
            with self.assertRaises(Exception):reader_observe(reader,q)
        print('R5_PG_WRONG_NONCE_AND_RELEASE_DENIED PASS',flush=True)
    def loss(self,stage,signs,burns):
        t=self.consume();self.kill_stage=stage
        with self.assertRaises(Denied):self.issue(t)
        self.assertTrue(self.killed);self.assertEqual((self.calls,self.burn_count()),(signs,burns))
        self.assertIsNotNone(read(self.j)[2]['ackIssuance'])
        self.recover();self.kill_stage=None
        with self.assertRaises(Denied):self.issue(t)
        self.assertEqual((self.calls,self.burn_count()),(signs,burns))
        print('R5_PG_'+stage+'_LOSS_NO_ACK_NO_REPLAY PASS',flush=True)
    def test_pg_before_burn(self):self.loss('BEFORE_BURN',0,0)
    def test_pg_after_burn(self):self.loss('AFTER_BURN',0,1)
    def test_pg_during_sign(self):self.loss('DURING_SIGN',1,1)
    def test_pg_after_reply(self):
        t=self.consume();original=self.app0.durable.signer.sign_reserved
        def lost(q,a):
            out=original(q,a);self.kill(self.last_pid);return out
        self.app0.durable.signer.sign_reserved=lost
        with self.assertRaises(Denied):self.issue(t)
        self.assertTrue(self.killed);self.assertEqual((self.calls,self.burn_count()),(1,1))
        self.assertIsNotNone(read(self.j)[2]['ackIssuance']);self.recover()
        with self.assertRaises(Denied):self.issue(t)
        self.assertEqual((self.calls,self.burn_count()),(1,1))
        print('R5_PG_POST_SIGNER_LOSS_NO_REPLY_NO_REPLAY PASS',flush=True)

if __name__=='__main__':
    with old.pg() as (conn,cfg):
        configure(conn);PgCases.conn=staticmethod(conn)
        suite=unittest.TestSuite(PgCases(n) for n in dir(PgCases) if n.startswith('test_pg_'))
        r=unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(not r.wasSuccessful())
