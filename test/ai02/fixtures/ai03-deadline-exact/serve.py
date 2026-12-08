import argparse, contextlib, importlib, json, ssl, socket, threading, time, select
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from provider import *
from binding import BoundGate, instance_scope
from runtime_routes import RuntimeRoutes, validate_config as runtime_config, ACTIONS as RUNTIME_ACTIONS
from durable_operations import DurableOperations, config_check as durable_config, ACTIONS as DURABLE_ACTIONS
from ordinary_effect import config_check as effect_config
from pending_job_readback import PendingJobReadback, DOMAIN as PENDING_JOB_DOMAIN, ACTIONS as PENDING_JOB_ACTIONS
from pending_job_service import PendingJobService, config_check as pending_config
from multi_device import MultiDeviceGate, RegistryService, DOMAIN as DEVICE_SET_DOMAIN, config_check as device_config

WITNESS_ACTIONS={READ:{'READBACK'},MUT:{'PREPARE_PENDING','COMPARE_APPEND','FREEZE_UNKNOWN','READ_FROZEN'},LEG:{'READ_FROZEN_TERMINAL_STATE','PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL','FREEZE_TERMINAL_UNKNOWN','READ_FROZEN_TERMINAL_COMMIT','READ_FROZEN_TERMINAL_HISTORY'}}
DIR_ACTIONS={REG:{'REGISTER','CURRENT_REGISTRATION'}}

def config_load(path):
    p=Path(path);need(p.is_file() and p.stat().st_size<=MAX);c=json.loads(p.read_text(encoding='utf-8'))
    need(exact(c,'canonical role authorityId storeId databasePath bind port tls signer registrationOperator legacyProofKeys principals adapterModule instanceScope originalAuthorizationSigner'+(' runtime' if 'runtime' in c else '')+(' durableOperations' if 'durableOperations' in c else '')+(' pendingJobReadback' if 'pendingJobReadback' in c else '')+(' pendingJob' if 'pendingJob' in c else '')+(' multiDevice' if 'multiDevice' in c else '')+(' ordinaryEffect' if 'ordinaryEffect' in c else '')+(' installerRollback' if 'installerRollback' in c else '')))
    need(c['canonical']==CANONICAL and c['role'] in ('witness','directory') and uid(c['authorityId']) and uid(c['storeId']))
    bound=instance_scope(c['instanceScope']);need(bound['authorityId']==c['authorityId'] and bound['storeId']==c['storeId'])
    need(exact(c['originalAuthorizationSigner'],'publicKeyPem spkiSha256'));pub(c['originalAuthorizationSigner']['publicKeyPem'],c['originalAuthorizationSigner']['spkiSha256'])
    need(isinstance(c['port'],int) and 1<=c['port']<=65535)
    import ipaddress
    ipaddress.ip_address(c['bind']);need(c['bind'] not in ('0.0.0.0','::'))
    need(Path(c['databasePath']).is_absolute())
    need(exact(c['tls'],'certificateFile keyFile clientCaFile serverSpkiSha256'))
    for k in ('certificateFile','keyFile','clientCaFile'):need(Path(c['tls'][k]).is_absolute() and Path(c['tls'][k]).is_file())
    cert=x509.load_pem_x509_certificate(Path(c['tls']['certificateFile']).read_bytes())
    need(sha(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==c['tls']['serverSpkiSha256'])
    need(exact(c['signer'],'publicKeyPem spkiSha256'));key=pub(c['signer']['publicKeyPem'],c['signer']['spkiSha256']);need(c['signer']['spkiSha256']!=c['tls']['serverSpkiSha256'])
    reg=None
    if c['role']=='directory':
        need(exact(c['registrationOperator'],'publicKeyPem spkiSha256'));reg=pub(c['registrationOperator']['publicKeyPem'],c['registrationOperator']['spkiSha256']);need(c['registrationOperator']['spkiSha256'] not in (c['signer']['spkiSha256'],c['tls']['serverSpkiSha256']))
    else:need(c['registrationOperator'] is None)
    need(c['originalAuthorizationSigner']['spkiSha256'] not in (c['signer']['spkiSha256'],c['tls']['serverSpkiSha256']))
    if c['role']=='directory':need(c['originalAuthorizationSigner']['spkiSha256']!=c['registrationOperator']['spkiSha256'])
    if c['role']=='witness':
        expected={'directory','CORE_WRITER','HELPER_RUNTIME','HELPER_DEPLOYMENT','TRANSFER_SOURCE','TRANSFER_TARGET'}
        need(isinstance(c['legacyProofKeys'],dict) and set(c['legacyProofKeys'])==expected)
        pins=[c['signer']['spkiSha256'],c['tls']['serverSpkiSha256'],c['originalAuthorizationSigner']['spkiSha256']]
        for value in c['legacyProofKeys'].values():
            need(exact(value,'publicKeyPem spkiSha256'));pub(value['publicKeyPem'],value['spkiSha256']);pins.append(value['spkiSha256'])
        need(len(pins)==len(set(pins)))
    else:need(c['legacyProofKeys'] is None)
    allowed=runtime_config(c) if 'runtime' in c else set().union(*(WITNESS_ACTIONS if c['role']=='witness' else DIR_ACTIONS).values());
    if 'durableOperations' in c:allowed|=durable_config(c)
    if 'ordinaryEffect' in c:allowed|=effect_config(c)
    if 'installerRollback' in c:
        from installer_rollback import config_check as rollback_config
        allowed|=rollback_config(c)
    if 'pendingJobReadback' in c:
        need(c['pendingJobReadback'] is True and 'durableOperations' in c and c['role']=='witness');allowed|=PENDING_JOB_ACTIONS
    if 'pendingJob' in c:allowed|=pending_config(c)
    if 'multiDevice' in c:allowed|=device_config(c)
    seen=set()
    need(isinstance(c['principals'],list) and 1<=len(c['principals'])<=128)
    for p in c['principals']:
        need(exact(p,'certificateSha256 authorityId storeId actions notBeforeMs expiresMs') and digest(p['certificateSha256']) and p['certificateSha256'] not in seen and p['authorityId']==c['authorityId'] and p['storeId']==c['storeId'])
        need(isinstance(p['actions'],list) and bool(p['actions']) and len(set(p['actions']))==len(p['actions']) and set(p['actions'])<=allowed and integer(p['notBeforeMs']) and integer(p['expiresMs']) and p['notBeforeMs']<p['expiresMs']);seen.add(p['certificateSha256'])
    need(isinstance(c['adapterModule'],str) and bool(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]*',c['adapterModule'])) and not c['adapterModule'].startswith(('test','fixture')))
    if 'runtime' in c or 'durableOperations' in c or 'pendingJob' in c or 'multiDevice' in c:need(c['adapterModule']=='checkpoint_adapter')
    return c,key,reg

class Application:
    def __init__(self,c,key,reg,adapter):
        self.c=c;self.key=key;self.adapter=adapter;need(callable(getattr(adapter,'hold',None)) and callable(getattr(adapter,'sign',None)))
        self.j=Journal(c['databasePath'],c['role'],c['authorityId'],c['storeId']);self.impl=Witness(self.j,{name:pub(value['publicKeyPem'],value['spkiSha256']) for name,value in c.get('legacyProofKeys',{}).items()}) if c['role']=='witness' else Directory(self.j,reg)
        self.runtime=RuntimeRoutes(c,self.j,reg,key,adapter) if 'runtime' in c else None
        if 'ordinaryEffect' in c:effect_config(c)
        self.durable=DurableOperations(c,self.j,adapter) if 'durableOperations' in c else None
        self.pending_jobs=None
        if c.get('pendingJobReadback') is True:
            need(self.durable is not None);p=c['legacyProofKeys']['directory'];self.pending_jobs=PendingJobReadback(self.j,self.durable,pub(p['publicKeyPem'],p['spkiSha256']))
        if 'pendingJob' in c:self.pending_jobs=PendingJobService(c,self.j,adapter,self.durable,self.runtime)
        self.registry=None
        if 'multiDevice' in c:
            need(isinstance(adapter,MultiDeviceGate))
            if device_config(c):self.registry=RegistryService(c,self.j,adapter)
        else:need(not isinstance(adapter,MultiDeviceGate))
    def handle(self,path,raw,certificate,cancelled=None,*,ingress_deadline_ns=None):
        start=time.monotonic_ns(); ingress_deadline_ns=start+2_500_000_000 if ingress_deadline_ns is None else ingress_deadline_ns
        need(type(ingress_deadline_ns) is int and start<ingress_deadline_ns<=start+2_500_000_000)
        pre_sign=min(ingress_deadline_ns,start+2_000_000_000); final=min(ingress_deadline_ns,start+2_200_000_000)
        q=parse(raw);need(isinstance(q,dict) and q.get('authorityId')==self.j.a and q.get('storeId')==self.j.s and digest(q.get('nonce')))
        action=q.get('action');domain=q.get('domain');fp=sha(certificate);now=ms()
        principals=[p for p in self.c['principals'] if p['certificateSha256']==fp and p['notBeforeMs']<=now<p['expiresMs'] and action in p['actions']]
        need(len(principals)==1)
        def finalize(result):
            # Called only after SQLite COMMIT and external checkpoint confirmation,
            # before exiting the same independent custody hold.
            need(time.monotonic_ns()<pre_sign and principals[0]['notBeforeMs']<=ms()<principals[0]['expiresMs'])
            response={'domain':domain,'nonce':q['nonce'],'requestSha256':sha(raw)}
            if domain in (READ,MUT):response.update(result)
            else:
                now=ms();response.update(action=action,authorityId=self.j.a,storeId=self.j.s,issuedMs=now,expiresMs=now+2000,result=result)
            payload=canonical(response);sig=self.adapter.sign(payload)
            need(isinstance(sig,bytes) and len(sig)==64);self.key.verify(sig,payload)
            out=canonical({'payload':b64(payload),'signature':b64(sig)})
            need(len(out)<=MAX and time.monotonic_ns()<final and principals[0]['notBeforeMs']<=ms()<principals[0]['expiresMs']);return out
        if action=='READ_INSTALLER_OBSERVER_CORRESPONDENCE':
            from installer_observer_route import run_observer
            need(self.runtime is not None and callable(cancelled))
            return run_observer(self.runtime,q,path,fp,certificate,finalize,cancelled,final,pre_sign_deadline_ns=pre_sign)
        if self.registry is not None and domain==DEVICE_SET_DOMAIN:return self.registry.run(q,path,fp,finalize)
        if self.pending_jobs is not None and domain==PENDING_JOB_DOMAIN:return self.pending_jobs.run(q,path,fp,finalize)
        if self.j.role=='witness':
            if self.durable is not None and domain in DURABLE_ACTIONS:return self.durable.run(q,path,fp,finalize)
            need(domain in WITNESS_ACTIONS and action in WITNESS_ACTIONS[domain] and path==('/v1/lifecycle/readback' if domain==READ else '/v1/lifecycle/transition'))
            return legacy_run(self.impl,q,fp,self.adapter,finalize) if domain==LEG else self.impl.run(q,fp,self.adapter,finalize)
        if self.runtime is not None:
            if action in RUNTIME_ACTIONS[self.runtime.cfg['mode']]:return self.runtime.run(q,path,fp,finalize)
            need(self.runtime.cfg['mode']=='directory')
        # No synthetic directory consent or writer proof route.
        need(domain==REG and action in DIR_ACTIONS[REG] and path=='/v1/directory/registration')
        return self.impl.run(q,fp,self.adapter,finalize)

INGRESS_NS=2_500_000_000

class IngressBudget:
    """One accept-to-response budget. The socket timer is not a worker kill.
    Retain the slot until the worker and its actual custody unwind.
    """
    def __init__(self,accepted_ns):
        self.deadline_ns=accepted_ns+INGRESS_NS;self.expired=threading.Event()
    def remaining(self):
        ns=self.deadline_ns-time.monotonic_ns();need(not self.expired.is_set() and ns>0);return ns/1_000_000_000
    def cancel(self,sock):
        self.expired.set()
        with contextlib.suppress(OSError):sock.shutdown(socket.SHUT_RDWR)

class Server(ThreadingHTTPServer):
    daemon_threads=True;request_queue_size=16
    def __init__(self,address,app,tls):
        self.app=app;self.tls=tls;self.slots=threading.BoundedSemaphore(16);self._ingress=threading.local();super().__init__(address,Handler)
    def process_request(self,request,address):
        # Acquire before TLS handshake, never block the accept loop on a peer.
        accepted_ns=time.monotonic_ns()
        if not self.slots.acquire(blocking=False):request.close();return
        try:
            threading.Thread(target=self._serve_budgeted,args=(request,address,IngressBudget(accepted_ns)),daemon=True).start()
        except BaseException:request.close();self.slots.release();raise
    def _serve_budgeted(self,request,address,budget):
        sock=request;timer=None
        try:
            sock=self.tls.wrap_socket(request,server_side=True,do_handshake_on_connect=False)
            timer=threading.Timer(budget.remaining(),budget.cancel,args=(sock,));timer.daemon=True;timer.start()
            sock.settimeout(budget.remaining());sock.do_handshake();sock.settimeout(budget.remaining())
            self._ingress.budget=budget
            self.finish_request(sock,address)
        except Exception:pass
        finally:
            if timer is not None:timer.cancel()
            self._ingress.budget=None
            try:self.shutdown_request(sock)
            finally:self.slots.release()
    def handle_error(self,request,client_address):pass

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def setup(self):
        self.budget=self.server._ingress.budget;super().setup();self.connection.settimeout(self.budget.remaining())
    def do_POST(self):
        self.close_connection=True
        try:
            self.connection.settimeout(self.budget.remaining())
            need(self.connection.version()=='TLSv1.3' and self.connection.getpeercert(binary_form=True))
            need(self.headers.get_all('Content-Type')==['application/json'] and not self.headers.get_all('Transfer-Encoding') and not self.headers.get_all('Content-Encoding') and not self.headers.get_all('Expect'))
            lengths=self.headers.get_all('Content-Length');need(lengths is not None and len(lengths)==1 and bool(re.fullmatch(r'[1-9][0-9]{0,4}',lengths[0])));n=int(lengths[0]);need(n<=MAX)
            raw=self.rfile.read(n);need(len(raw)==n);self.budget.remaining()
            def cancelled():
                try:return self.budget.expired.is_set() or time.monotonic_ns()>=self.budget.deadline_ns or self.connection.fileno()<0 or self.connection.pending()>0 or bool(select.select([self.connection],[],[],0)[0])
                except (OSError,ValueError):return True
            out=self.server.app.handle(self.path,raw,self.connection.getpeercert(binary_form=True),cancelled,ingress_deadline_ns=self.budget.deadline_ns);status=200
        except Exception:out=b'{"error":"unavailable"}';status=503
        try:
            self.connection.settimeout(self.budget.remaining())
            self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(out)));self.send_header('Connection','close');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(out)
        except (OSError,Denied):pass

def tls_context(c):
    t=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);t.minimum_version=t.maximum_version=ssl.TLSVersion.TLSv1_3;t.verify_mode=ssl.CERT_REQUIRED;t.load_cert_chain(c['tls']['certificateFile'],c['tls']['keyFile']);t.load_verify_locations(cafile=c['tls']['clientCaFile']);t.options|=ssl.OP_NO_TICKET;return t

def main():
    p=argparse.ArgumentParser();p.add_argument('--config',required=True);p.add_argument('--initialize',metavar='OPERATOR_APPROVAL_FILE');args=p.parse_args()
    try:
        c,k,r=config_load(args.config);module=importlib.import_module(c['adapterModule']);upstream=module.create_adapter(c);adapter=MultiDeviceGate(upstream,c) if 'multiDevice' in c else BoundGate(upstream,c['instanceScope'],c['originalAuthorizationSigner']);app=Application(c,k,r,adapter)
        if args.initialize:
            # No public initialization endpoint. Real independent custodian
            # must authenticate approval, prove new store/restore separation,
            # and durably anchor the exact initialized checkpoint.
            need(callable(getattr(adapter,'bootstrap',None)));approval=Path(args.initialize);need(approval.is_file() and approval.stat().st_size<=MAX)
            with adapter.bootstrap(c['role'],c['authorityId'],c['storeId'],approval.read_bytes()) as custody:
                need(custody is not None and callable(getattr(custody,'prepare',None)) and callable(getattr(custody,'committed',None)))
                state=custody.initial_state
                if c['role']=='witness':
                    validate_witness_state(state,c['authorityId'],c['storeId']);need(state['transition'] is None and state['active'] is None and state['state'] in ('UNANCHORED','COMMITTED','FROZEN') and not state.get('legacyPending') and not state.get('legacyHistory'))
                else:need(state=={'registration':None,'registrationSha256':'0'*64})
                checkpoint={'sequence':'1','hash':dh(['nexowire.provider.journal.v1',c['role'],c['authorityId'],c['storeId'],'1','0'*64,sha(canonical(state))])}
                custody.prepare(checkpoint);app.j.initialize(state);custody.committed(checkpoint)
            print('STORE_INITIALIZED_NOT_AUTHORITY');return
        # Existing store only; startup doesn't create or migrate any state.
        with contextlib.closing(app.j.connect()) as db:app.j.latest(db)
        server=Server((c['bind'],c['port']),app,tls_context(c));print('PROVIDER_LISTENING_NOT_PHYSICAL_ACCEPTANCE',flush=True)
        try:server.serve_forever()
        finally:server.server_close()
    except Exception:raise SystemExit('PROVIDER_STARTUP_DENIED') from None
if __name__=='__main__':main()
