"""Review-only issuer PG guard for exact R4 Application.
No signer, no evidence issuer, no DB write, no public factory. The independent
policy must consume the live observation, not a caller-supplied digest.
"""
import contextvars,contextlib
import psycopg
from psycopg.types.json import Jsonb
from provider import parse,need,exact,transition,sha,dh,ms,digest as is_digest
from durable_operations import ISSUE
_current=contextvars.ContextVar('nx_issuer_pg_guard',default=None)

def current_issuer_observation():
    value=_current.get()
    need(value is not None)
    return value

class IssuerPgGuard:
    def __init__(self,application,connect):
        self.application=application;self.connect=connect
    def handle(self,path,raw,certificate):
        q=parse(raw)
        if q.get('action')!='ISSUE_COMMITTED_ACK':
            return self.application.handle(path,raw,certificate)
        need(path=='/v1/lifecycle/ack-issuance' and q.get('domain')==ISSUE and exact(q,'domain action authorityId storeId nonce payload') and exact(q['payload'],'transition ack') and is_digest(q['nonce']))
        # Authenticate principal before acquiring any PG or SQLite lock.
        app=self.application;now=ms();need(q['authorityId']==app.j.a and q['storeId']==app.j.s)
        need(sum(p['certificateSha256']==sha(certificate) and p['notBeforeMs']<=now<p['expiresMs'] and q['action'] in p['actions'] for p in app.c['principals'])==1)
        t=q['payload']['transition'];digest=transition(t,app.j.a,app.j.s);need(t['kind']=='CONSUME')
        need(_current.get() is None)
        with contextlib.closing(self.connect()) as db:
            db.execute('BEGIN ISOLATION LEVEL READ COMMITTED')
            try:
                db.execute("SET LOCAL lock_timeout='350ms'")
                db.execute("SET LOCAL statement_timeout='750ms'")
                db.execute("SET LOCAL idle_in_transaction_session_timeout='10000ms'")
                args=(Jsonb(t['scope']),t['leaseId'],t['next']['sequence'],t['next']['hash'])
                def observe():
                    row=db.execute('SELECT helper_selection.lock_exact_consume_for_ack(%s::jsonb,%s::uuid,%s::bigint,%s::text)',args).fetchone()[0]
                    need(row=={'leaseId':t['leaseId'],'state':'ACTIVE','scope':t['scope'],'head':t['next']})
                    pid,xid=db.execute('SELECT pg_backend_pid(),pg_current_xact_id()::text').fetchone()
                    # SQL_ASCII libpq may return text columns as bytes.
                    # Keep exact XID decimal text; never coerce through float.
                    if isinstance(xid,bytes):xid=xid.decode('ascii','strict')
                    need(type(pid) is int and pid>0 and isinstance(xid,str) and xid.isascii() and xid.isdecimal())
                    return {'row':row,'pid':str(pid),'xid':xid,'consumeSha256':digest,'requestSha256':dh(q),'nonce':q['nonce']}
                v=observe();token=_current.set(v)
                try:
                    # The actual R4 service acquires SQLite/external CAS here;
                    # its finalizer performs remote signer I/O before returning.
                    result=app.handle(path,raw,certificate)
                    need(observe()==v)
                    return result
                finally:_current.reset(token)
            finally:
                # No local mutation. Any error or connection loss discards
                # the response; a durable external issuance is still burned.
                db.execute('ROLLBACK')
