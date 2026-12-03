"""R5 boundary adapter for actual disposable Windows native sessions.
Acceptance only: no production policy, consent, effect or historical mutation.
Caller supplies a protected session selected before request admission, not
a path, lock boolean, scope digest or callback from an untrusted request.
"""
import contextlib,threading
from provider import canonical,dh,need,exact
from durable_operations import WRITER,WRITER_SCOPE

ROLES=('PRELOGIN_AGENT','SYSTEM_HUB','NATIVE_AGENT','SCHEDULER_FORWARD','SCHEDULER_RELEASE','MANUAL')
STAGES=('BEFORE_JOURNAL','BEFORE_LOCAL_LOCK','BEFORE_RESERVATION','BEFORE_PREPARE','BEFORE_COMMIT','BEFORE_CONFIRM','AFTER_CONFIRM','AFTER_RESPONSE_SIGN','AFTER_RELEASE')

def native_r5_command(native,op,*fields):
    native.p.stdin.write(op+' '+' '.join(fields)+'\n')
    native.p.stdin.flush()
    need(native.q.get(timeout=4)=='MATCHED_STATUS_ONLY')

class HeldWriterGuard:
    def __init__(self,owner,native,q,principal):
        self.owner=owner
        self.native=native
        self.process=native.p
        self.request=canonical(q)
        self.request_sha=dh(q)
        self.scope=canonical(q['payload']['scope'])
        self.file_identity_sha256=owner.nativefile
        self.principal=principal
        self.stages=[]
        self.binding=dh(['nexowire.lab.r5.held-native-request.v1',dh(q),principal,
                         owner.nativefile,str(self.process.pid),list(native.key)])
        native_r5_command(native,'R5_BEGIN',self.request_sha,principal)
    def assert_held(self,stage,q):
        # No substitute handle, session or reopened descriptor.
        need(len(self.stages)<len(STAGES) and stage==STAGES[len(self.stages)])
        self.stages.append(stage)
        need(canonical(q)==self.request and canonical(q['payload']['scope'])==self.scope)
        self.owner.stage_hook(stage,self)
        v=q['payload']['scope']
        need(self.owner.native is self.native and self.native.p is self.process and self.process.poll() is None
             and self.owner.nativefile==self.file_identity_sha256==v['fileIdentitySha256']
             and self.principal==self.owner.fp)
        self.native.check(v)
        if q['action']=='SETTLE_ORDINARY_WRITER':
            self.native.command('CHECK_TERMINAL',q['payload'])
        # Actual independent raw LockFileEx competitor; not a mock flag.
        # Together with the live private fixture check, this is lab custody,
        # not proof against a privileged hostile kernel/process.
        native_r5_command(self.native,'R5_STAGE',stage,self.request_sha,self.principal)
        need(self.owner.compete()==2 and self.process.poll() is None)

class NativeWriterBoundary:
    def __init__(self,owner):
        self.owner=owner
        self.mutex=threading.Lock()
    @contextlib.contextmanager
    def writer_boundary(self,q,principal):
        o=self.owner
        need(principal==o.fp and exact(q,'domain action authorityId storeId nonce payload')
             and q['domain']==WRITER and q['action'] in ('RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER'))
        settle=q['action']=='SETTLE_ORDINARY_WRITER'
        need(exact(q['payload'],'scope'+(' reservationSha256 outcome terminalEvidenceSha256' if settle else '')))
        v=q['payload']['scope'];n=o.native
        need(exact(v,' '.join(WRITER_SCOPE)) and v['writer'] in ROLES and n is not None
             and n.phase==('SETTLE_SENT' if settle else 'RESERVE_SENT')
             and n.v==v and v['fileIdentitySha256']==o.nativefile and n.p.poll() is None)
        need(self.mutex.acquire(blocking=False))
        try:
            guard=HeldWriterGuard(o,n,q,principal)
            o.guards.append(guard)
            yield guard
            need(tuple(guard.stages)==STAGES)
            native_r5_command(n,'R5_END',guard.request_sha,principal)
        finally:
            # Ends the RPC observation boundary only. The native handle is
            # owned by the original session, never released/reopened here.
            self.mutex.release()
