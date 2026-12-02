"""Actual R4 services, disposable PG and laboratory-only consent/native/signer.
No production credentials, effects or fixture promotion."""
import contextlib, json, os, pathlib, subprocess, tempfile, time, threading, sys
import psycopg
import traceback
from provider import *
from test_r4_durable import DurableTests
from runtime_routes import WRITERS
from test_provider import u,h,keypin,read
from serve import Application,Server,tls_context
from issuer_pg_guard import IssuerPgGuard,current_issuer_observation
from psycopg.errors import LockNotAvailable

ROOT=Path(__file__).resolve().parents[2]
RUNNER=ROOT/'test/ai02/r4-atomic-integration.cjs'
PINS={'core-broker-dispatch-authority.sql':'a120585a92d7ab41bb2d1a3aaf5c0bc31f9ca74b','helper-selection-authority.sql':'32338077c0cd85789f475b1a76e93ad4a1351863','core-broker-dispatch-credentials.sql':'4cd511f8246025c7293202070527c66710b80a62','core-broker-dispatch-credential-fence.sql':'6c847b5386312a2550318f68792822feb5a93192','large-transfer-authority.sql':'ab495d8c34b10cdd04f88e5ad1b2d40fde8b082d','helper-selection-lifecycle-review.sql':'09a18ac5f64d282b5964740edddd6ad5d65cd866'}
def runpg(*args):subprocess.run(args,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25,env={**{k:v for k,v in os.environ.items() if not k.startswith('PG')},'LC_ALL':'C'})
@contextlib.contextmanager
def pg():
    assert os.getuid()!=0
    with tempfile.TemporaryDirectory(prefix='nx-r4-pg-') as root:
        p=Path(root);sock=p/'sock';sock.mkdir(mode=0o700);data=p/'data';port=55582
        runpg('initdb','-D',str(data),'-U','nx_fixture_admin','--auth=trust','--no-locale')
        runpg('pg_ctl','-D',str(data),'-l',str(p/'postgres.log'),'-o',f"-c listen_addresses='' -c unix_socket_directories='{sock}' -p {port}",'-w','start')
        cfg={'host':str(sock),'port':port,'dbname':'postgres','connect_timeout':2}
        def conn(user):return psycopg.connect(**cfg,user=user,autocommit=True)
        try:
            with conn('nx_fixture_admin') as a:
                for name,pin in PINS.items():
                    if name.startswith('helper-selection-lifecycle'):a.execute('CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_consume LOGIN; GRANT nx_lifecycle_consume TO nx_fixture_consume')
                    b=(ROOT/'sql'/name).read_bytes();assert hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()==pin;a.execute(b.decode())
                a.execute('CREATE ROLE nx_lifecycle_ack_observer NOLOGIN; CREATE ROLE nx_fixture_issuer LOGIN; GRANT nx_lifecycle_ack_observer TO nx_fixture_issuer')
                a.execute((ROOT/'sql/recovery-ack-issuance-lock-review.sql').read_text())
                a.execute('GRANT USAGE ON SCHEMA helper_selection TO nx_lifecycle_ack_observer; GRANT EXECUTE ON FUNCTION helper_selection.lock_exact_consume_for_ack(jsonb,uuid,bigint,text) TO nx_lifecycle_ack_observer')
                assert a.execute("SELECT has_function_privilege('nx_fixture_issuer','helper_selection.stage_recovery_consume(jsonb,uuid,bigint,text,text)','EXECUTE'), has_function_privilege('nx_fixture_issuer','helper_selection.restore_recovery_consume(jsonb,uuid,bigint,text,text)','EXECUTE'), has_table_privilege('nx_fixture_issuer','helper_selection.leases','SELECT')").fetchone()==(False,False,False)
            yield conn,{'host':str(sock),'port':port,'database':'postgres','user':'nx_fixture_consume','ssl':False,'connectionTimeoutMillis':2000}
        finally:runpg('pg_ctl','-D',str(data),'-m','immediate','-w','stop')
def main_case(conn,pgconfig,lost=False):
    c=DurableTests();c.setUp()
    try:
        c.sc['deadlineMs']=ms()+28000;c.sc.pop('envelopeSha256');c.raw=canonical(c.env({'domain':'nexowire.recovery.original-authorization.v1','scope':c.sc},c.issuer));c.sc['envelopeSha256']=sha(c.raw)
        t={'kind':'CONSUME','scope':c.sc,'leaseId':u(),'previous':c.whead}
        n=str(int(c.whead['sequence'])+1);t['next']={'sequence':n,'hash':dh(['nexowire.lifecycle.transition.v1',c.whead['sequence'],c.whead['hash'],n,['CONSUME',c.sc,t['leaseId']]])}
        with conn('nx_fixture_admin') as a:
            a.execute('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES(%s,1)',(c.j.a,))
            a.execute('ALTER TABLE core_dispatch.authorities DISABLE TRIGGER lifecycle_anchor_guard')
            a.execute('UPDATE core_dispatch.authorities SET lifecycle_store_id=%s,lifecycle_sequence=%s,lifecycle_head=%s WHERE authority_id=%s',(c.j.s,c.whead['sequence'],c.whead['hash'],c.j.a))
            a.execute('ALTER TABLE core_dispatch.authorities ENABLE TRIGGER lifecycle_anchor_guard')
        c.c['principals']=[{'certificateSha256':c.fp,'notBeforeMs':ms()-100,'expiresMs':ms()+30000,'actions':['READBACK','PREPARE_PENDING','COMPARE_APPEND','FREEZE_UNKNOWN','RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER','ISSUE_COMMITTED_ACK']}]
        c.c['tls'].update(certificateFile=str(c.p/'server.pem'),keyFile=str(c.p/'server.key'),clientCaFile=str(c.p/'ca.pem'))
        # Test evidence is bound to an actual PG guard observation. Existing
        # lab consent/native evidence remains explicitly synthetic.
        policy=c.g.upstream.policy;old_hold=policy.hold
        @contextlib.contextmanager
        def hold(*args):
            with old_hold(*args) as e:
                if args[4] and args[5]['action']=='ISSUE_COMMITTED_ACK' and not c.no_evidence:
                    obs=current_issuer_observation();q=args[5];assert obs['requestSha256']==dh(q) and obs['consumeSha256']==transition(q['payload']['transition'],c.j.a,c.j.s)
                    v=parse(unb64(e.ack_commit_evidence['payload']));v['pgCommitSha256']=dh(obs);e.ack_commit_evidence=c.env(v,c.ackevkey)
                yield e
        policy.hold=hold
        app=Application(c.c,c.witnesskey.public_key(),None,c.g);wrapped=IssuerPgGuard(app,lambda:conn('nx_fixture_issuer'))
        # Preserve server-side error diagnostics in this lab only; never expose
        # exception details in the production HTTP response.
        guard_handle=wrapped.handle
        def diagnosed(path,raw,certificate):
            try:return guard_handle(path,raw,certificate)
            except Exception:
                if parse(raw).get('action')=='ISSUE_COMMITTED_ACK':traceback.print_exc()
                raise
        wrapped.handle=diagnosed
        server=Server(('127.0.0.1',0),wrapped,tls_context(c.c));th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
        # During actual outbound TLS signer I/O an independent PG session
        # must be unable to obtain the exact anchor. Also test shared directory
        # rotation while external CONFIRM is retained.
        orig=c.ackserver.RequestHandlerClass.do_POST;observed=[];errors=[];marker=c.p/'signer-entered'
        def signing(handler):
            try:
                with conn('nx_fixture_admin') as d:
                    try:d.execute('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=%s FOR UPDATE NOWAIT',(c.j.a,)).fetchone()
                    except LockNotAvailable:pass
                    else:raise AssertionError('issuer lost PG lock before signer')
                _,_,old=read(c.dj);reg=old['registration'];new={**reg,'generation':str(int(reg['generation'])+1),'directoryHead':h('rotate'), 'previousRegistrationSha256':dh(reg),'issuedMs':ms(),'expiresMs':ms()+10000};raw=canonical(new)
                q={'authorityId':c.j.a,'storeId':c.j.s,'domain':REG,'action':'REGISTER','nonce':h(u()),'decision':{'payload':b64(raw),'signature':b64(c.operator.sign(REG.encode()+b'\0'+raw))}}
                try:Directory(c.dj,c.operator.public_key()).run(q,'lab',c.gate())
                except (Denied,sqlite3.OperationalError):pass
                else:raise AssertionError('directory rotation crossed issuance hold')
                assert read(c.dj)[2]==old
                observed.append(True);marker.write_text('locked')
                if lost:time.sleep(.12)
                orig(handler)
            except BaseException as e:errors.append(repr(e));traceback.print_exc();handler.send_response(503);handler.end_headers()
        c.ackserver.RequestHandlerClass.do_POST=signing
        def ep(k,port,path):return {**keypin(k),'endpoint':f'https://127.0.0.1:{port}{path}','caPem':(c.p/'ca.pem').read_text(),'clientCertificatePem':(c.p/'client.pem').read_text(),'clientKeyPem':(c.p/'client.key').read_text(),'serverSpkiSha256':c.pin,'timeoutMs':2500}
        try:
            with contextlib.ExitStack() as stack:
                dirport,dk=stack.enter_context(c.app());ackport,ak=stack.enter_context(c.app('ack'));writers={}
                for w in WRITERS:
                    port,k=(dirport,dk) if w=='OWNER_DIRECTORY' else stack.enter_context(c.app('writer',w));writers[w]=ep(k,port,'/v1/lifecycle/writer-evidence')
                wp=ep(c.witnesskey,server.server_port,'/v1/lifecycle/readback');pin=wp['spkiSha256'];ack=ep(ak,ackport,'/v1/lifecycle/ack')
                config={'authorityId':c.j.a,'storeId':c.j.s,**{k:v for k,v in wp.items() if k not in ('publicKeyPem','spkiSha256')},'witnessPublicKeyPem':wp['publicKeyPem'],'witnessSpkiSha256':pin,'recoveryAckSpkiSha256':ack['spkiSha256']}
                op=c.ws();operation={k:op[k] for k in ('writer','operationId','operationNonce','intentSha256','head')}
                inp={'witness':config,'registration':c.rr,'issuer':keypin(c.issuer),'directory':ep(dk,dirport,'/v1/lifecycle/owner-directory'),'ack':ack,'participants':writers,'ackRegistration':{'serviceIdentity':c.ack['ackServiceIdentity'],'registrationReceiptSha256':c.ack['ackRegistrationReceiptSha256'],'custodyReceiptSha256':c.ack['ackCustodyReceiptSha256']},'durableOperations':{'tenantId':c.s['tenantId'],'fileIdentitySha256':c.nativefile,'writer':ep(c.witnesskey,server.server_port,'/v1/lifecycle/ordinary-writer'),'issuance':ep(c.witnesskey,server.server_port,'/v1/lifecycle/ack-issuance')},'pg':pgconfig,'raw':b64(c.raw),'transition':t,'operation':operation,'marker':str(marker)}
                def node(mode):
                    z=subprocess.run(['node',str(RUNNER),mode],input=json.dumps(inp),text=True,capture_output=True,timeout=35);print(z.stdout,end='',flush=True)
                    if z.returncode:raise AssertionError(z.stderr+'\nfixture signer calls='+str(c.sign_calls)+' error='+repr(c.sign_error)+' guard errors='+repr(errors))
                if not lost:
                    node('runtime');c.cons_override={'expiresMs':ms()-1};node('stale');c.cons_override=None
                    node('ordinary')
                node('consume')
                assert c.sign_calls==0 and read(c.j)[2].get('ackIssuance') is None
                if not lost:
                    c.ack_evidence_lifetime=100;node('deny-issuance');assert c.sign_calls==0 and read(c.j)[2].get('ackIssuance') is None;c.ack_evidence_lifetime=4000
                    node('issue');assert c.sign_calls==1 and len(observed)==1 and not errors and c.sign_error is None
                    node('replay');assert c.sign_calls==1
                    print('R4_ACTUAL_PG_LOCK_DURING_SIGNER_AND_DIRECTORY_ROTATION_DENIED PASS',flush=True)
                else:
                    c.lose=True;node('cancel-lost')
                    end=time.monotonic()+3
                    while c.sign_calls==0 and time.monotonic()<end:time.sleep(.02)
                    # Wait for server request completion; retained token must
                    # be confirmed and issuance tombstone cannot be undone.
                    time.sleep(.35);assert c.sign_calls==1 and len(observed)==1 and not errors and c.sign_error is None
                    assert read(c.j)[2]['ackIssuance']['consumeSha256']==transition(t,c.j.a,c.j.s)
                    c.recover();c.lose=False;node('replay');assert c.sign_calls==1
                    print('R4_CANCELLED_LOST_SIGNER_REPLY_BURNED_AFTER_RECOVERY PASS',flush=True)
                with conn('nx_fixture_admin') as d:
                    d.execute('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=%s FOR UPDATE NOWAIT',(c.j.a,)).fetchone()
                assert read(c.j)[2]['ackIssuance']['consumeSha256']==transition(t,c.j.a,c.j.s)
        finally:server.shutdown();server.server_close();th.join(3)
    finally:c.tearDown()
if __name__=='__main__':
    DurableTests.setUpClass()
    try:
        with pg() as (conn,cfg):
            main_case(conn,cfg);main_case(conn,cfg,True)
    finally:DurableTests.tearDownClass()
