"""R5 PG-only acceptance adapter. No native custody or effect authorization.
An observation before/after signing is NOT atomicity at the signature instant.
"""
import contextlib, contextvars
from psycopg.types.json import Jsonb
from provider import dh,digest,exact,need,transition,ms,parse,unb64
from durable_operations import ISSUE
_current=contextvars.ContextVar('nx_r5_pg_review_guard',default=None)

def current_guard():
    g=_current.get();need(g is not None);return g

def txt(v):
    if isinstance(v,bytes):v=v.decode('ascii','strict')
    need(isinstance(v,str) and v.isascii() and bool(v));return v

def original_request(q):
    need(exact(q,'domain action authorityId storeId nonce payload') and q['domain']==ISSUE
         and q['action']=='ISSUE_COMMITTED_ACK' and digest(q['nonce']) and exact(q['payload'],'transition ack'))
    t=q['payload']['transition'];need(t['kind']=='CONSUME');transition(t,q['authorityId'],q['storeId'])
    a=q['payload']['ack'];need(a['scope']==t['scope'] and a['head']==t['next'] and a['leaseId']==t['leaseId'])
    need(ms()<min(t['scope']['deadlineMs'],a['expiresMs']));return t

def keys(q):
    raw=bytes.fromhex(dh(['nexowire.ai02.pg-review-request-markers.v1',q]))
    k=[int.from_bytes(raw[i:i+4],'big',signed=True) for i in range(0,16,4)]
    need(k[:2]!=k[2:]);return k

def args_for(q):
    t=original_request(q);return (Jsonb(t['scope']),t['leaseId'],t['next']['sequence'],t['next']['hash'])

def binding(q,obs):
    t=original_request(q)
    need(exact(obs,'row pid xid vxid database serverStartedUs')
         and obs['row']=={'leaseId':t['leaseId'],'state':'ACTIVE','scope':t['scope'],'head':t['next']})
    for k in ('pid','xid','database','serverStartedUs'):
        need(isinstance(obs[k],str) and obs[k].isascii() and obs[k].isdecimal() and int(obs[k])>0)
    need(isinstance(obs['vxid'],str) and len(obs['vxid'].split('/'))==2
         and all(x.isascii() and x.isdecimal() and int(x)>0 for x in obs['vxid'].split('/')))
    return dh(['nexowire.ai02.pg-live-ack-review.v1',dh(q),obs])

def issuer_observe(db,q):
    row=db.execute('SELECT helper_selection.lock_exact_consume_for_ack(%s::jsonb,%s::uuid,%s::bigint,%s::text)',args_for(q)).fetchone()[0]
    pid,xid,vxid,dbid,started=db.execute("""SELECT pg_backend_pid(),pg_current_xact_id()::text,l.virtualtransaction,
      (SELECT oid FROM pg_database WHERE datname=current_database())::text,
      (extract(epoch FROM pg_postmaster_start_time())*1000000)::bigint::text
      FROM pg_locks l WHERE l.locktype='transactionid' AND l.pid=pg_backend_pid()
      AND l.mode='ExclusiveLock' AND l.granted AND l.transactionid::text=(pg_current_xact_id()::text::numeric % 4294967296)::text""").fetchone()
    return {'row':row,'pid':str(pid),'xid':str(int(txt(xid))%4294967296),'vxid':txt(vxid),
            'database':txt(dbid),'serverStartedUs':txt(started)}

def reader_observe(db,q):
    need(db.autocommit)
    return db.execute('SELECT helper_selection.observe_exact_consume_ack_lock_review(%s::jsonb,%s::uuid,%s::bigint,%s::text,%s::integer[])',
                      (*args_for(q),keys(q))).fetchone()[0]

class IssuerGuard:
    def __init__(self,db,q,obs):
        self.db=db;self.request_sha=dh(q);self.observation=obs;self.binding=binding(q,obs)
    def assert_held(self,stage,q):
        need(dh(q)==self.request_sha and issuer_observe(self.db,q)==self.observation)

class IssuerPgBoundary:
    def __init__(self,connect,principal):
        self.connect=connect;self.principal=principal
    @contextlib.contextmanager
    def ack_boundary(self,q,principal):
        need(principal==self.principal and _current.get() is None);original_request(q)
        with contextlib.closing(self.connect()) as db:
            need(db.autocommit);db.execute('BEGIN ISOLATION LEVEL READ COMMITTED')
            try:
                db.execute("SET LOCAL lock_timeout='350ms'")
                db.execute("SET LOCAL statement_timeout='750ms'")
                db.execute("SET LOCAL idle_in_transaction_session_timeout='10000ms'")
                obs=issuer_observe(db,q);k=keys(q)
                for i in (0,2):
                    need(db.execute('SELECT pg_try_advisory_xact_lock(%s::integer,%s::integer)',k[i:i+2]).fetchone()[0] is True)
                g=IssuerGuard(db,q,obs);token=_current.set(g)
                try:
                    yield g
                    g.assert_held('BEFORE_RETURN',q)
                finally:_current.reset(token)
            finally:
                # No reconnect or substitute transaction. Failed rollback
                # propagates and discards any prepared HTTP response.
                db.execute('ROLLBACK')

class SignerGuard:
    def __init__(self,db,r,q,original,obs,hook):
        self.db=db;self.original=original;self.observation=obs;self.binding=binding(original,obs)
        self.r_sha=dh(r);self.q_sha=dh(q);self.hook=hook
        need(self.binding==r['liveBinding'])
        ev=parse(unb64(q['payload']['evidence']['payload']))
        need(ev['pgCommitSha256']==self.binding)
    def assert_held(self,stage,r,q):
        need(dh(r)==self.r_sha and dh(q)==self.q_sha and ms()<r['expiresMs'])
        if self.hook is not None:self.hook(stage,self.observation)
        need(reader_observe(self.db,self.original)==self.observation)

class SignerPgBoundary:
    def __init__(self,connect,hook=None):
        self.connect=connect;self.hook=hook
    @contextlib.contextmanager
    def live_boundary(self,r,q):
        need(q['action']=='SIGN_RESERVED_ACK' and q['nonce']==r['issuance']['requestNonce'])
        original={'domain':ISSUE,'action':'ISSUE_COMMITTED_ACK','authorityId':q['authorityId'],
                  'storeId':q['storeId'],'nonce':q['nonce'],
                  'payload':{'transition':r['transition'],'ack':q['payload']['ack']}}
        original_request(original)
        with contextlib.closing(self.connect()) as db:
            need(db.autocommit);db.execute("SET statement_timeout='500ms'");db.execute("SET lock_timeout='300ms'")
            yield SignerGuard(db,r,q,original,reader_observe(db,original),self.hook)
