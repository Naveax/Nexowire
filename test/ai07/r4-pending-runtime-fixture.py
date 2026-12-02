"""AI07 acceptance harness ONLY: unchanged R4 Application/Server/Journal/adapter.
Lab keys and original-terminal fixture evidence; never provision or mint effects.
"""
import contextlib,json,sys,threading
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'fixtures/ai03-r4-exact'))
from test_r4_pending import PendingTests
from test_provider import u,h,keypin,read,leg
from provider import *
from serve import Application,Server,tls_context

class Lab(PendingTests):
    def runTest(self):pass
    def seed_terminal(self,job,claim,outcome):
        # Test-only legacy history seeding with exact real PG row bytes.
        old=read(self.j)[2];j=json.loads(job);c=json.loads(claim)
        assert j['pending_id']==c['request_id'] and [j['source_device_id'],j['target_device_id']]==self.devices and c['state']=='UNKNOWN'
        t={'authorityId':self.j.a,'storeId':self.j.s,'kind':'TRANSFER_CLAIM','rowId':c['request_id'],'originalSha256':sha(claim.encode()),'jobSha256':sha(job.encode()),'originalState':c['state'],'previousSequence':old['head']['sequence'],'previousHash':old['head']['hash'],'outcome':outcome,'evidenceSha256':h('fixture'),**self.owner,'frozenWitnessSha256':old['transitionSha256']}
        ch={**{k:t[k] for k in ('authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256')},'domain':'nexowire.lifecycle.legacy-terminal.mutation.v1','head':old['head'],'devices':self.devices,'nonce':h(u())}
        op=b64(b'x'*64)
        def env(name,action,payload,result):
            now=ms();nonce=h(u());q={'domain':LEG,'action':action,'authorityId':self.j.a,'storeId':self.j.s,'nonce':nonce,'payload':payload}
            return self.env({'domain':LEG,'action':action,'authorityId':self.j.a,'storeId':self.j.s,'nonce':nonce,'requestSha256':dh(q),'issuedMs':now,'expiresMs':now+4500,'result':{**result,'expiresMs':now+4000}},self.legacykeys[name])
        d=env('directory','VERIFY_TERMINAL_MUTATION',{'challenge':ch,'operatorEvidence':op},{'decision':'TERMINAL_MUTATION_ONLY','challengeSha256':dh(ch),'devices':ch['devices'],**{k:self.rr[k] for k in ('directoryId','directoryGeneration','restoreEpoch','registrationSha256','ownerAccountId','ownerEpoch','directoryHead')}})
        obs=[env(name,'READ_ORIGINAL_FENCE',{'challenge':ch,'writer':name,'deviceId':dev},{'challengeSha256':dh(ch),'writer':name,'deviceId':dev,'permanentlyFenced':True,'outcome':outcome,'evidenceSha256':h(name)}) for name,dev in zip(TERMINAL_WRITERS['TRANSFER_CLAIM'],ch['devices'],strict=True)]
        proofs={'directory':d,'observations':obs};t['evidenceSha256']=dh(proofs)
        t['nextHash']=sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[t[k] for k in LEG_BOUND]+[str(int(t['previousSequence'])+1)]+[t[k] for k in LEG_TAIL]).encode())
        legacy_run(self.w,leg(self.j,'PREPARE_FROZEN_TERMINAL',{'transition':t,'challenge':ch,'proofs':proofs,'operatorEvidence':op}),'lab',self.g)
        legacy_run(self.w,leg(self.j,'APPEND_FROZEN_TERMINAL',{'transition':t}),'lab',self.g)
        return t
    @contextlib.contextmanager
    def witness(self):
        self.c['tls'].update(certificateFile=str(self.p/'server.pem'),keyFile=str(self.p/'server.key'),clientCaFile=str(self.p/'ca.pem'))
        self.c['principals'][0].update(certificateSha256=self.fp,expiresMs=ms()+30000)
        # No unsupported actions granted. All requests hit real R4 dispatch.
        app=Application(self.c,self.witnesskey.public_key(),None,self.g);srv=Server(('127.0.0.1',0),app,tls_context(self.c));th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
        try:yield srv.server_port,self.witnesskey
        finally:srv.shutdown();srv.server_close();th.join(3)
    def client_cfg(self,app,path):
        port,k=app;pin=keypin(k)
        return {'endpoint':f'https://127.0.0.1:{port}{path}','caFile':str(self.p/'ca.pem'),'certificateFile':str(self.p/'client.pem'),'keyFile':str(self.p/'client.key'),'serverSpkiSha256':self.pin,'publicKeyPem':pin['publicKeyPem'],'signerSpkiSha256':pin['spkiSha256'],'timeoutMs':2200}
    def checkpoint_exact(self,before):
        assert read(self.j)==before
        with self.store.txn() as db:
            assert db.execute("SELECT seq,hash,pending_seq FROM checkpoint WHERE role='witness'").fetchone()==(before[0],before[1],None)
            assert db.execute('SELECT token FROM authority').fetchone()==(None,)
def send(v):print(json.dumps(v,separators=(',',':')),flush=True)
def receive():
    raw=sys.stdin.readline()
    if not raw:raise EOFError('fixture input closed')
    return json.loads(raw)
def main():
    Lab.setUpClass();f=Lab();f.setUp()
    traces=[];lock=threading.Lock();original_handle=Application.handle
    def traced(self,path,raw,cert):
        q=json.loads(raw);item={'action':q.get('action'),'path':path,'ok':False}
        try:
            result=original_handle(self,path,raw,cert);item['ok']=True;return result
        finally:
            with lock:traces.append(item)
    # Observation only: call exact original Application.handle; no substitute.
    Application.handle=traced
    try:
        f.frozen()
        send({'authorityId':f.j.a,'storeId':f.j.s,'devices':f.devices,'owner':f.owner,'head':read(f.j)[2]['head']})
        seed=receive();t=f.seed_terminal(seed['job'],seed['claim'],seed['outcome']);before=read(f.j)
        with contextlib.ExitStack() as stack:
            w=stack.enter_context(f.witness());d=stack.enter_context(f.app())
            s=stack.enter_context(f.app('writer','TRANSFER_SOURCE'));g=stack.enter_context(f.app('writer','TRANSFER_TARGET'))
            # Real R4 fixture has one persisted directory registration. The second
            # device's mapping is independently signed by lab key only.
            native=keypin(f.nativekey);transfer=keypin(ed25519.Ed25519PrivateKey.generate())
            cfg={**{k:f.rr[k] for k in ('directoryId','directoryGeneration','restoreEpoch','registrationSha256')},'authorityId':f.j.a,'storeId':f.j.s,'originalSignerSpkiSha256':keypin(f.issuer)['spkiSha256'],'recoveryAckSpkiSha256':keypin(f.ackkey)['spkiSha256'],'originalNativeSpkiSha256':native['spkiSha256'],'originalNativePublicKeyPem':native['publicKeyPem'],'originalTransferAuthoritySpkiSha256':transfer['spkiSha256'],'originalTransferAuthorityPublicKeyPem':transfer['publicKeyPem'],'witness':f.client_cfg(w,'/v1/lifecycle/transition'),'directory':f.client_cfg(d,'/v1/lifecycle/owner-directory'),'participants':{'TRANSFER_SOURCE':f.client_cfg(s,'/v1/lifecycle/writer-evidence'),'TRANSFER_TARGET':f.client_cfg(g,'/v1/lifecycle/writer-evidence')}}
            send({'transition':t,'config':cfg})
            cmd=receive();assert cmd=={'finish':True}
            f.checkpoint_exact(before);send({'traces':traces,'checkpointUnchanged':True})
    finally:
        Application.handle=original_handle;f.tearDown();Lab.tearDownClass()
if __name__=='__main__':main()
