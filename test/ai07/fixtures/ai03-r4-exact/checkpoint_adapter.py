"""R2 adapter hook implementation. Requires independent evidence/signer policy.
No bundled policy, local fallback, bootstrap or ACK issuer.
"""
import contextlib, importlib, json, os, threading, time
from cryptography.exceptions import InvalidSignature
from pathlib import Path
from provider import need, exact, Denied
from external_checkpoint import scope, RemoteCheckpoint

class CustodyAdapter:
    def __init__(self,remote,instance,policy):
        self.remote=remote;self.instance=scope(instance);self.policy=policy;self.local=threading.local()
        need(all(callable(getattr(policy,k,None)) for k in ('preflight','hold','sign')))
    @contextlib.contextmanager
    def hold(self,role,a,s,action,principal,request,checkpoint,state):
        need((a,s)==(self.instance['authorityId'],self.instance['storeId']) and getattr(self.local,'hold',None) is None)
        # Duplicate scope validation also protects direct use of the adapter.
        def bound(t):
            if t is not None:
                v=t['scope'];need(all(v.get(k)==self.instance[k] for k in ('authorityId','storeId','deviceId','installationLineageId')))
        if role=='witness':
            bound(request.get('transition'));bound(state.get('transition'));bound(state.get('active'))
        args=(role,a,s,action,principal,request,checkpoint,state)
        # Preflight is deliberately non-authorizing and non-mutating. A fresh
        # independent policy hold is mandatory after ACQUIRE. No cached evidence.
        # Explicit read-only policy contract. No fallback to hold(), which
        # might acquire physical exclusion or consume independent evidence.
        start=time.monotonic();need(self.policy.preflight(*args) is None and time.monotonic()-start<0.75)
        token=self.remote.call('ACQUIRE',self.instance,role,checkpoint)
        outer=self
        attempted=False
        finished=False
        try:
            with self.policy.hold(*args) as evidence:
                need(getattr(evidence,'tenant_id',None)==self.instance['tenantId'])
                class Hold:
                    prepared=None;confirmed=None
                    def __getattr__(self,k):return getattr(evidence,k)
                    def verify_peer(self,peer):
                        need(not attempted and self.confirmed is None)
                        outer.remote.call('CHECK_PEER',outer.instance,role,peer,token)
                    def prepare(self,new):
                        nonlocal attempted
                        need(self.prepared is None and self.confirmed is None)
                        attempted=True # BEFORE network IO: a lost reply is ambiguous.
                        outer.remote.call('PREPARE',outer.instance,role,new,token);self.prepared=dict(new)
                    def committed(self,new):
                        nonlocal attempted
                        need(self.confirmed is None and new==(self.prepared if self.prepared is not None else checkpoint))
                        attempted=True
                        outer.remote.call('CONFIRM',outer.instance,role,new,token);self.confirmed=dict(new)
                h=Hold();self.local.hold=h
                try:yield h;need(h.confirmed is not None);finished=True
                finally:self.local.hold=None
        except (Denied,InvalidSignature):
            # Only a deterministic rejection before ANY checkpoint mutation
            # attempt. The journal has no committed state at this point.
            # Transport exceptions, policy exit failures after confirmation,
            # and unknown PREPARE/CONFIRM never take this path.
            if not attempted and not finished:
                self.remote.call('ABORT_UNPREPARED',self.instance,role,checkpoint,token)
            raise
        self.remote.call('RELEASE',self.instance,role,h.confirmed,token)
    def sign(self,raw):
        h=getattr(self.local,'hold',None);need(h is not None and h.confirmed is not None);return self.policy.sign(raw)

def create_adapter(c):
    # R2 config unchanged. A separately ACL-protected operator config identifies
    # independent checkpoint host and real policy implementation. No defaults.
    path=os.environ.get('NEXOWIRE_EXTERNAL_CUSTODY_CONFIG');need(isinstance(path,str) and Path(path).is_absolute() and Path(path).is_file());v=json.loads(Path(path).read_text())
    need(exact(v,'scope endpoint caFile certificateFile keyFile serverSpkiSha256 policyModule'))
    instance=scope(v['scope']);need(all(instance[k]==c['instanceScope'][k] for k in c['instanceScope']))
    name=v['policyModule'];need(isinstance(name,str) and name not in ('checkpoint_adapter','external_checkpoint') and not name.startswith(('test','fixture')))
    policy=importlib.import_module(name).create_policy(c,instance)
    remote=RemoteCheckpoint(v['endpoint'],v['caFile'],v['certificateFile'],v['keyFile'],v['serverSpkiSha256'])
    return CustodyAdapter(remote,instance,policy)
