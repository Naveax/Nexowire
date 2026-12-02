"""Exact R3 + PG client integration fixture only. No production evidence/issuer."""
import contextlib, json, pathlib, subprocess, sys, sqlite3
from cryptography.hazmat.primitives.asymmetric import ed25519
from provider import Journal, ms, sha, b64
from binding import BoundGate
from test_provider import u, keypin, read
from test_integration_r2 import Cases
from test_external_checkpoint import CTX, child_server
from external_checkpoint import CheckpointStore, RemoteCheckpoint
from checkpoint_adapter import CustodyAdapter

class Policy:
    def __init__(self,c,tenant):self.c=c;self.tenant=tenant
    @contextlib.contextmanager
    def hold(self,*args):
        class Evidence:pass
        e=Evidence();e.tenant_id=self.tenant;e.owner=self.c.owner
        e.runtime_registration=self.c.registration;e.original_authorization=self.c.raw
        yield e
    def sign(self,raw):return self.c.signer.sign(raw)

def main():
    c=Cases();c.setUp();proc=None
    try:
        with c.wire() as (_,server,cfg,cert):
            c.t['scope']['deadlineMs']=ms()+29000
            c.raw=c.encode(c.t['scope']);c.t['scope']['envelopeSha256']=sha(c.raw);c.rehash(c.t)
            scope={**c.scope,'tenantId':u()};n,h,_=read(c.j)
            old=c.root/'old.sqlite'
            with contextlib.closing(c.j.connect()) as src,contextlib.closing(sqlite3.connect(old)) as dst:src.backup(dst)
            store=CheckpointStore(c.root/'external.sqlite');store.create();store.enroll(scope,'witness',{'sequence':str(n),'hash':h})
            recv,send=CTX.Pipe(False);proc=CTX.Process(target=child_server,args=(send,str(c.root),{sha(cert):[(scope,'witness')]}),daemon=True);proc.start();send.close()
            assert recv.poll(5);port=recv.recv();recv.close()
            remote=RemoteCheckpoint('https://127.0.0.1:'+str(port)+'/v1/checkpoint',str(c.root/'ca.pem'),str(c.root/'client.pem'),str(c.root/'client.key'),cfg['serverSpkiSha256'])
            c.bound=BoundGate(CustodyAdapter(remote,scope,Policy(c,scope['tenantId'])),c.scope,c.issuerpin);server.app=c.make_app(cert)
            directory=keypin(ed25519.Ed25519PrivateKey.generate());ack=keypin(ed25519.Ed25519PrivateKey.generate())
            writers='PRELOGIN_AGENT NATIVE_AGENT SYSTEM_HUB BROKER HELPER_RUNTIME HELPER_DEPLOYMENT MANUAL SCHEDULER_FORWARD SCHEDULER_RELEASE TRANSFER_SOURCE TRANSFER_TARGET CORE_WRITER OWNER_DIRECTORY'.split()
            pins={w:directory if w=='OWNER_DIRECTORY' else keypin(ed25519.Ed25519PrivateKey.generate()) for w in writers}
            cfg['recoveryAckSpkiSha256']=ack['spkiSha256']
            data={'config':cfg,'registration':c.registration,'transition':c.t,'auth':b64(c.raw),'issuer':c.issuerpin,'directory':directory,'ack':ack,'participants':pins}
            runner=sys.argv[1]
            z=subprocess.run(['node',runner],input=json.dumps(data),text=True,capture_output=True,timeout=70);print(z.stdout,end='');assert z.returncode==0,z.stderr
            assert read(c.j)[2]['state']=='FROZEN' and read(c.j)[0]==4
            with store.txn() as db:
                assert db.execute('SELECT seq,hash,pending_seq FROM checkpoint').fetchone()==(read(c.j)[0],read(c.j)[1],None)
                assert db.execute('SELECT token FROM authority').fetchone()==(None,)
            print('R3_EXTERNAL_CHECKPOINT_EXACT_FROZEN_COMMIT PASS',flush=True)
            c.j=Journal(old,'witness',c.a,c.s);server.app=c.make_app(cert)
            z=subprocess.run(['node',runner,'stale'],input=json.dumps(data),text=True,capture_output=True,timeout=10);print(z.stdout,end='');assert z.returncode==0,z.stderr
            assert read(c.j)[0]==1
    finally:
        if proc is not None:proc.terminate();proc.join(5)
        c.tearDown()
if __name__=='__main__':main()
