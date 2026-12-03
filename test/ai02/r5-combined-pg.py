"""New combined recovery scenarios only, on actual PG16 + persisted R5 +
external checkpoint process + two registered TLS principals + R5 signer.
Native and owner consent are still explicit test policy, not physical custody.
No previously accepted R5 test method is executed.
"""
import contextlib,http.client,importlib.util,select,socket,ssl,struct,tempfile,threading,unittest
from pathlib import Path
import psycopg
from psycopg.types.json import Jsonb
from provider import *
from test_provider import h,u,keypin,read
from test_r5_multi_device import MultiTests
from ack_custody import AckSignerApplication,RemoteBurn,serve_signer
from issuer_pg_r5_boundary import IssuerPgBoundary,SignerPgBoundary,current_guard
from durable_operations import ISSUE
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('accepted_r5_pg',ROOT/'test/ai02/r5-live-pg-integration.py')
accepted=importlib.util.module_from_spec(spec);spec.loader.exec_module(accepted)

def recvall(sock,n):
    out=bytearray()
    while len(out)<n:
        b=sock.recv(n-len(out))
        if not b:raise EOFError('postgres stream closed')
        out.extend(b)
    return bytes(out)

class DropCommitReply:
    """Disposable Unix-socket proxy. Real backend COMMIT response is withheld.
    Not a database emulator, no access outside the private fixture cluster.
    """
    def __init__(self,cfg):
        self.cfg=cfg;self.committed=False;self.error=None;self.ready=threading.Event()
    def __enter__(self):
        self.root=tempfile.TemporaryDirectory(prefix='nx-pg-commit-loss-')
        self.listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.listener.settimeout(10)
        self.listener.bind(str(Path(self.root.name)/('.s.PGSQL.'+str(self.cfg['port']))));self.listener.listen(1)
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
        return self
    def run(self):
        try:
            down,_=self.listener.accept()
            with down,socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as up:
                down.settimeout(5);up.settimeout(5)
                up.connect(str(Path(self.cfg['host'])/('.s.PGSQL.'+str(self.cfg['port']))))
                hdr=recvall(down,4);n=struct.unpack('!I',hdr)[0];need(8<=n<=65536)
                payload=recvall(down,n-4);need(payload[:4]==b'\x00\x03\x00\x00');up.sendall(hdr+payload)
                dropping=False;complete=False
                while True:
                    sockets,_,_=select.select([down,up],[],[],10);need(bool(sockets))
                    for a in sockets:
                        typ=recvall(a,1);length=recvall(a,4);n=struct.unpack('!I',length)[0];need(4<=n<=1024*1024)
                        b=recvall(a,n-4)
                        if a is down:
                            need(not dropping)
                            if typ==b'Q' and b==b'COMMIT\0':dropping=True
                            up.sendall(typ+length+b)
                        elif dropping:
                            if typ==b'C':need(b==b'COMMIT\0');complete=True
                            if typ==b'Z':
                                need(complete and b==b'I');self.committed=True;self.ready.set();return
                        else:down.sendall(typ+length+b)
        except BaseException as e:self.error=repr(e);self.ready.set()
    def __exit__(self,*exc):
        self.listener.close();self.thread.join(6);self.root.cleanup()

class Combined(MultiTests):
    def setUp(self):
        self.cancel_stage=False;self.signer_entered=threading.Event();self.cancel_release=threading.Event()
        self.issuer_done=threading.Event();self.rotation_in_signer=False;self.rotation_seen=False
        super().setUp()
        with self.conn('nx_fixture_admin') as a:
            a.execute('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES(%s,1)',(self.j.a,))
            a.execute('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard')
            a.execute('UPDATE core_dispatch.authorities SET lifecycle_store_id=%s,lifecycle_sequence=%s,lifecycle_head=%s WHERE authority_id=%s',(self.j.s,self.whead['sequence'],self.whead['hash'],self.j.a))
            a.execute('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard')
    def multi_gate(self,cfg,k):
        gate=super().multi_gate(cfg,k);policy=gate.upstream.policy;old_hold=policy.hold;outer=self
        @contextlib.contextmanager
        def boundary(q,principal):
            need(principal in outer.routes and q['payload']['transition']['scope']==outer.routes[principal][1])
            try:
                with IssuerPgBoundary(lambda:outer.conn('nx_fixture_issuer'),principal).ack_boundary(q,principal) as g:yield g
            finally:outer.issuer_done.set()
        @contextlib.contextmanager
        def hold(*args):
            with old_hold(*args) as e:
                if args[5]['action']=='ISSUE_COMMITTED_ACK':
                    ev=parse(unb64(e.ack_commit_evidence['payload']))
                    ev['pgCommitSha256']=current_guard().binding
                    e.ack_commit_evidence=outer.env(ev,outer.ackevkey)
                yield e
        policy.ack_boundary=boundary;policy.hold=hold
        return gate
    def rotate(self,status):
        root=read(self.dj)[2]['registration'];r={**root,'generation':str(int(root['generation'])+1),
            'ownerEpoch':str(int(root['ownerEpoch'])+1),'ownerAccountId':u(),'directoryHead':h(u()),
            'previousRegistrationSha256':dh(root),'issuedMs':ms(),'expiresMs':ms()+10000}
        raw=canonical(r);env={'payload':b64(raw),'signature':b64(self.operator.sign(REG.encode()+b'\0'+raw))}
        before=read(self.dj);v=self.rpc_multi(self.dp,'/v1/directory/registration',self.q(REG,'REGISTER',decision=env),self.admin,status)
        if status==200:self.assertEqual(read(self.dj)[2]['registration'],r);self.assertFalse(v['authorityGranted'])
        else:self.assertEqual(read(self.dj),before)
    def hook(self,stage,obs):
        self.signer_stages.append(stage)
        if stage=='BEFORE_BURN' and self.rotation_in_signer:
            self.rotate(503);self.rotation_seen=True
        if stage=='AFTER_BURN' and self.cancel_stage:
            self.signer_entered.set();need(self.cancel_release.wait(1.5))
    def start_multi_signer(self):
        outer=self;boundary=SignerPgBoundary(lambda:self.conn('nx_fixture_ack_reader'),self.hook)
        class P:
            live_boundary=staticmethod(boundary.live_boundary)
            def sign(self,raw):outer.calls+=1;return outer.ackkey.sign(raw)
        app=AckSignerApplication(self.s,self.fp,keypin(self.witnesskey),keypin(self.ackevkey),keypin(self.ackkey),RemoteBurn(self.remote('foreign')),P(),self.multisigner)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(self.p/'ackserver.pem',self.p/'ackserver.key');ctx.load_verify_locations(cafile=self.p/'ca.pem')
        self.ackserver=serve_signer(('127.0.0.1',0),app,ctx);self.ackthread=threading.Thread(target=self.ackserver.serve_forever,daemon=True);self.ackthread.start()
        self.c['durableOperations']['ackSigner']['endpoint']=f'https://127.0.0.1:{self.ackserver.server_port}/v1/lifecycle/sign-reserved-ack'
    def stage(self,db,t):
        db.execute('BEGIN');db.execute("SET LOCAL synchronous_commit='on'")
        result=db.execute('SELECT helper_selection.stage_recovery_consume(%s::jsonb,%s::uuid,%s::bigint,%s::text,%s::text)',(Jsonb(t['scope']),t['leaseId'],t['previous']['sequence'],t['previous']['hash'],t['next']['hash'])).fetchone()[0]
        self.assertEqual(str(result),t['leaseId'])
    def prepare(self,fp):
        t=self.consume_device(fp);self.v3(fp,'PREPARE_PENDING',t);return t
    def committed(self,fp):
        t=self.prepare(fp)
        with self.conn('nx_fixture_consume') as db:
            self.stage(db,t);self.v3(fp,'COMPARE_APPEND',t);db.execute('COMMIT')
        return t
    def issue_q(self,t):
        a=self.make_ack(t);a['expiresMs']=min(a['expiresMs'],t['scope']['deadlineMs'])
        return self.q(ISSUE,'ISSUE_COMMITTED_ACK',payload={'transition':t,'ack':a})
    def issue_device(self,fp,t,status=200):
        return self.rpc_multi(self.wp,'/v1/lifecycle/ack-issuance',self.issue_q(t),fp,status)
    def local_head(self):
        with self.conn('nx_fixture_admin') as a:
            seq,hh=a.execute('SELECT lifecycle_sequence::text,lifecycle_head FROM core_dispatch.authorities WHERE authority_id=%s',(self.j.a,)).fetchone()
            return {'sequence':seq.decode('ascii') if isinstance(seq,bytes) else seq,'hash':hh.decode('ascii') if isinstance(hh,bytes) else hh}
    def test_combined_multi(self):
        for fp in (self.fp1,self.fp2):
            r=self.rpc_multi(self.dp,'/v1/directory/registration',self.q(REG,'CURRENT_REGISTRATION'),fp)
            self.assertEqual(r['registration']['deviceId'],self.routes[fp][0]['deviceId'])
        t=self.committed(self.fp2)
        self.issue_device(self.fp1,t,503);self.assertEqual((self.calls,self.burn_count()),(0,0))
        self.assertEqual(self.issue_device(self.fp2,t)['status'],'ACK_ISSUED_ONCE')
        self.assertEqual((self.calls,self.burn_count()),(1,1));self.issue_device(self.fp2,t,503)
        self.assertEqual(self.signer_stages,['BEFORE_BURN','AFTER_BURN','AFTER_SIGN','BEFORE_REPLY'])
        print('R5_COMBINED_REAL_MULTI_PG_SIGNER PASS',flush=True)
    def test_combined_rotation_active(self):
        t=self.committed(self.fp2);self.rotation_in_signer=True
        self.assertEqual(self.issue_device(self.fp2,t)['status'],'ACK_ISSUED_ONCE')
        self.assertTrue(self.rotation_seen);self.assertEqual((self.calls,self.burn_count()),(1,1))
        self.assertEqual(self.local_head(),t['next'])
        print('R5_COMBINED_OWNER_ROTATION_DURING_SIGNER_DENIED PASS',flush=True)
    def test_combined_rotation_prior(self):
        before=read(self.j);self.rotate(200)
        self.rpc_multi(self.dp,'/v1/directory/registration',self.q(REG,'CURRENT_REGISTRATION'),self.fp2,503)
        t=self.consume_device(self.fp2);self.v3(self.fp2,'PREPARE_PENDING',t,503)
        self.assertEqual(read(self.j),before);self.assertEqual(self.local_head(),t['previous'])
        self.assertEqual((self.calls,self.burn_count()),(0,0))
        print('R5_COMBINED_ROTATED_ROOT_OLD_REGISTRY_DENIED PASS',flush=True)
    def test_combined_cancel(self):
        t=self.committed(self.fp2);self.cancel_stage=True
        q=self.issue_q(t);ctx=ssl.create_default_context(cafile=str(self.p/'ca.pem'));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        side=self.certs_by_fp[self.fp2];ctx.load_cert_chain(self.p/(side+'.pem'),self.p/(side+'.key'))
        con=http.client.HTTPSConnection('127.0.0.1',self.wp,context=ctx,timeout=3)
        try:
            con.request('POST','/v1/lifecycle/ack-issuance',body=canonical(q),headers={'Content-Type':'application/json'})
            self.assertTrue(self.signer_entered.wait(2));con.sock.shutdown(socket.SHUT_RDWR);con.close()
        finally:self.cancel_release.set();con.close()
        self.assertTrue(self.issuer_done.wait(3));self.assertEqual(self.burn_count(),1)
        self.assertIsNotNone(read(self.j)[2]['ackIssuance']);count=self.calls
        self.cancel_stage=False;self.issue_device(self.fp2,t,503);self.assertEqual((self.calls,self.burn_count()),(count,1))
        print('R5_COMBINED_ACTUAL_TLS_CANCEL_NO_REISSUANCE PASS',flush=True)
    def test_combined_witness_ahead(self):
        t=self.prepare(self.fp2)
        with self.conn('nx_fixture_consume') as db:
            self.stage(db,t);self.v3(self.fp2,'COMPARE_APPEND',t)
            self.issue_device(self.fp2,t,503);db.execute('ROLLBACK')
        self.assertEqual(self.local_head(),t['previous']);self.assertEqual(read(self.j)[2]['head'],t['next'])
        self.issue_device(self.fp2,t,503);self.assertEqual((self.calls,self.burn_count()),(0,0))
        self.assertIsNone(read(self.j)[2].get('ackIssuance'))
        print('R5_COMBINED_WITNESS_AHEAD_PG_ROLLBACK_DENIED PASS',flush=True)
    def test_combined_lost_commit(self):
        t=self.prepare(self.fp2)
        with DropCommitReply(self.pgcfg) as proxy:
            db=psycopg.connect(host=proxy.root.name,port=self.pgcfg['port'],dbname='postgres',user='nx_fixture_consume',
                autocommit=True,connect_timeout=2,sslmode='disable',gssencmode='disable',cursor_factory=psycopg.ClientCursor)
            try:
                self.stage(db,t);self.v3(self.fp2,'COMPARE_APPEND',t)
                with self.assertRaises(psycopg.OperationalError):db.execute('COMMIT')
                self.assertTrue(proxy.ready.wait(2));self.assertTrue(proxy.committed,proxy.error)
            finally:db.close()
        self.assertEqual(self.local_head(),t['next']);self.assertEqual(read(self.j)[2]['head'],t['next'])
        self.assertEqual((self.calls,self.burn_count()),(0,0));self.assertIsNone(read(self.j)[2].get('ackIssuance'))
        # A newly initiated explicit audit request is checked against a fresh
        # committed PG row. Lost COMMIT itself did not auto-issue or retry.
        self.assertEqual(self.issue_device(self.fp2,t)['status'],'ACK_ISSUED_ONCE')
        self.issue_device(self.fp2,t,503);self.assertEqual((self.calls,self.burn_count()),(1,1))
        print('R5_COMBINED_REAL_COMMIT_REPLY_LOST_NO_AUTO_ISSUANCE PASS',flush=True)

if __name__=='__main__':
    with accepted.old.pg() as (conn,cfg):
        accepted.configure(conn)
        Combined.conn=staticmethod(conn);Combined.pgcfg=cfg
        suite=unittest.TestSuite(Combined(n) for n in dir(Combined) if n.startswith('test_combined_'))
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(not result.wasSuccessful())
