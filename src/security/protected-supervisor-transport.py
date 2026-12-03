"""Authenticated native writer custody service and provider-side transport.

Runtime component, not an effect issuer. The trusted composition must provision
the executable, keys, descriptor identity and registry binding independently.
No request chooses a path, role registration, signer, executable or effect.
No local ledger, retry, TTL thaw, effect execution or fabricated terminal.
"""
from __future__ import annotations
import contextlib
import hashlib
import http.client
import json
import queue
import re
import ssl
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import base64

PATH='/v1/supervisor/writer-custody'
DOMAIN='nexowire.lifecycle.ordinary-writer.provider.v1'
RESERVE='RESERVE_ORDINARY_WRITER'
SETTLE='SETTLE_ORDINARY_WRITER'
HISTORICAL='SETTLE_HISTORICAL_ORDINARY_WRITER'
HISTORY_STAGES=('BEFORE_JOURNAL','BEFORE_LOCAL_LOCK','AFTER_ACQUIRE','BEFORE_HISTORICAL_SETTLEMENT',
    'BEFORE_PREPARE','BEFORE_COMMIT','BEFORE_CONFIRM','AFTER_CONFIRM','AFTER_RESPONSE_SIGN','AFTER_RELEASE')
ROLES=('PRELOGIN_AGENT','SYSTEM_HUB','NATIVE_AGENT','SCHEDULER_FORWARD','SCHEDULER_RELEASE','MANUAL')
STAGES=('BEFORE_JOURNAL','BEFORE_LOCAL_LOCK','BEFORE_RESERVATION','BEFORE_PREPARE','BEFORE_COMMIT',
        'BEFORE_CONFIRM','AFTER_CONFIRM','AFTER_RESPONSE_SIGN','AFTER_RELEASE')
MAX=32768
SCOPE_FIELDS=frozenset('tenantId authorityId storeId ownerAccountId ownerEpoch directoryHead directoryId directoryGeneration restoreEpoch registrationSha256 deviceId installationLineageId resourceId bootId sessionEpoch generation fileIdentitySha256 writer operationId operationNonce intentSha256 head'.split())
HEX=re.compile(r'[0-9a-f]{64}\Z')
class CustodyDenied(RuntimeError):pass
def need(condition):
    if not condition:raise CustodyDenied('SUPERVISOR_CUSTODY_DENIED')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
def digest(value):return sha(canonical(value))
def exact(v,keys):return type(v) is dict and set(v)==set(keys)
def is_digest(v):return type(v) is str and HEX.fullmatch(v) is not None and v!='0'*64
def parse(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX)
    value=json.loads(raw)
    need(canonical(value)==raw)
    return value
def utc():return time.time_ns()//1_000_000
def unb64(s):
    need(type(s) is str and re.fullmatch(r'[A-Za-z0-9_-]+',s) is not None)
    raw=base64.urlsafe_b64decode(s+'='*((-len(s))%4))
    need(base64.urlsafe_b64encode(raw).rstrip(b'=').decode()==s)
    return raw
def spki(cert):
    return sha(x509.load_der_x509_certificate(cert).public_key().public_bytes(
        serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))

@dataclass(frozen=True)
class Enrollment:
    # All values from the protected local composition, NEVER the HTTP body.
    descriptor:Path
    descriptor_sha256:str
    volume_serial:str
    file_id:str
    stable_scope_bytes:bytes
    device_principal:str
    observer_principal:str
    worker:Path
    worker_sha256:str
    witness_public_key:bytes
    witness_spki_sha256:str

class NativeWorker:
    def __init__(self,e,scope,history=None):
        need(e.worker.is_absolute() and e.descriptor.is_absolute() and e.worker.is_file() and
             e.worker.resolve()==e.worker and e.descriptor.resolve()==e.descriptor and
             sha(e.worker.read_bytes())==e.worker_sha256)
        args=[str(e.worker),'--ordinary',str(ROLES.index(scope['writer'])+1),str(e.descriptor),
            e.descriptor_sha256,e.volume_serial,e.file_id,scope['registrationSha256'],digest(scope),
            scope['operationNonce'],scope['intentSha256']]
        if history is not None:
            q,archive=history;p=q['payload']
            args[1]='--historical';args[7]=p['currentRegistrationSha256']
            args.extend([p['reservationSha256'],scope['fileIdentitySha256'],p['terminalEvidenceSha256'],
                digest(q),e.device_principal,str(archive.path),archive.volume_serial,archive.file_id,p['outcome']])
        self.p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,encoding='ascii',text=True,close_fds=True,bufsize=1)
        self.lines=queue.Queue(maxsize=4)
        self.reader=threading.Thread(target=self._read,daemon=True);self.reader.start()
        try:
            need(self.lines.get(timeout=4)=='HELD_STATUS_ONLY')
            need(sha(e.worker.read_bytes())==e.worker_sha256)
        except BaseException:self.abort();raise
    def _read(self):
        try:
            for line in self.p.stdout:
                self.lines.put(line.rstrip('\r\n'),timeout=1)
        except (OSError,queue.Full):pass
    def command(self,cmd,expected='MATCHED_STATUS_ONLY'):
        need(self.p.poll() is None and '\r' not in cmd and '\n' not in cmd and len(cmd)<=350)
        self.p.stdin.write(cmd+'\n');self.p.stdin.flush()
        need(self.lines.get(timeout=2)==expected and (cmd=='CLOSE' or self.p.poll() is None))
    def abort(self):
        if self.p.poll() is None:
            self.p.kill();self.p.wait(timeout=4)
        if not self.p.stdin.closed:self.p.stdin.close()
        self.reader.join(2)
        if not self.p.stdout.closed:self.p.stdout.close()

class Supervisor:
    stages=STAGES
    """Single enrolled session. One local trusted owner, one exact provider
    request at a time. A foreign transport principal cannot mutate state.
    Authenticated malformed, replayed or interrupted active requests poison
    the session; no reopen. A new session still requires durable admission.
    """
    def __init__(self,e:Enrollment,scope,history=None):
        self.e=e
        need(exact(scope,SCOPE_FIELDS) and scope['writer'] in ROLES)
        stable=parse(e.stable_scope_bytes)
        need(exact(stable,SCOPE_FIELDS-{'writer','operationId','operationNonce','intentSha256','head'}))
        need(all(scope[k]==v for k,v in stable.items()))
        need(all(is_digest(v) for v in (e.descriptor_sha256,e.worker_sha256,e.device_principal,e.observer_principal,
            e.witness_spki_sha256,scope['fileIdentitySha256'],scope['registrationSha256'],scope['operationNonce'],scope['intentSha256'])))
        need(e.device_principal!=e.observer_principal and re.fullmatch('[0-9a-f]{16}',e.volume_serial) and re.fullmatch('[0-9a-f]{32}',e.file_id))
        self.witness=serialization.load_pem_public_key(e.witness_public_key)
        need(isinstance(self.witness,Ed25519PublicKey) and
             sha(self.witness.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==e.witness_spki_sha256)
        self.scope=parse(canonical(scope));self.scope_sha=digest(self.scope);self.lock=threading.RLock()
        self.native=NativeWorker(e,self.scope,history)
        self.state='HELD';self.active=None;self.stage=0;self.binding=None;self.rpc_ended=False
        self.sent_nonces=set();self.expected=None
    def _abort(self):
        self.state='UNKNOWN'
        self.native.abort()
    def cancel(self):
        with self.lock:
            if self.state not in ('UNKNOWN','CLOSED'):self._abort()
    def check(self,scope):
        with self.lock:
            try:
                need(self.state not in ('UNKNOWN','CLOSED') and canonical(scope)==canonical(self.scope))
                self.native.command('CHECK')
            except BaseException:
                self._abort();raise
    def _validate(self,q,principal):
        need(principal==self.e.device_principal and exact(q,'domain action authorityId storeId nonce payload'.split()))
        need(q['domain']==DOMAIN and q['action'] in (RESERVE,SETTLE) and is_digest(q['nonce']) and
            all(q[k]==self.scope[k] for k in ('authorityId','storeId')))
        p=q['payload']
        need(exact(p,['scope'] if q['action']==RESERVE else ['scope','reservationSha256','outcome','terminalEvidenceSha256']))
        need(canonical(p['scope'])==canonical(self.scope))
        if q['action']==SETTLE:
            need(p['reservationSha256']==self.scope_sha and p['outcome'] in ('APPLIED','NO_EFFECT') and is_digest(p['terminalEvidenceSha256']))
    def _expected_state(self,q):return 'HELD' if q['action']==RESERVE else 'PENDING'
    def _begin(self,q,request_sha,principal):
        p=q['payload'];suffix='' if q['action']==RESERVE else ' '+p['outcome']+' '+p['terminalEvidenceSha256']
        self.native.command('BEGIN '+request_sha+' '+principal+suffix)
    def _result(self,q,result):
        wanted='PENDING' if q['action']==RESERVE else 'SETTLED'
        need(result=={'status':wanted,'reservationSha256':self.scope_sha,'effectAuthorized':False})
        return wanted
    def observe(self,message,peer):
        # Authenticate before touching the session, including on errors.
        need(peer==self.e.observer_principal)
        with self.lock:
            try:
                need(self.state not in ('UNKNOWN','CLOSED'))
                need(exact(message,'command request principal stage'.split()))
                q=message['request'];principal=message['principal'];cmd=message['command'];stage=message['stage']
                self._validate(q,principal)
                request_sha=digest(q)
                if cmd=='BEGIN':
                    need(stage is None and self.active is None and not self.rpc_ended and q['nonce'] not in self.sent_nonces and self.expected==canonical(q))
                    need(self.state==self._expected_state(q))
                    self._begin(q,request_sha,principal)
                    self.sent_nonces.add(q['nonce']);self.active=canonical(q);self.stage=0
                    self.binding=digest(['nexowire.native-supervisor.custody.v1',request_sha,principal,
                        self.scope['fileIdentitySha256'],str(self.native.p.pid),self.e.worker_sha256,self.e.descriptor_sha256])
                else:
                    need(self.active==canonical(q) and not self.rpc_ended and self.binding is not None)
                    if cmd=='STAGE':
                        need(type(stage) is str and self.stage<len(self.stages) and stage==self.stages[self.stage])
                        self.native.command('STAGE '+str(self.stage)+' '+request_sha+' '+principal);self.stage+=1
                    elif cmd=='END':
                        need(stage is None and self.stage==len(self.stages))
                        self.native.command('END '+request_sha+' '+principal);self.rpc_ended=True
                    else:need(False)
                return {'binding':self.binding,'fileIdentitySha256':self.scope['fileIdentitySha256'],
                        'requestSha256':request_sha,'principal':principal,'command':cmd,'stage':stage,'effectAuthorized':False}
            except BaseException:
                self._abort();raise
    def submit(self,endpoint,tls,server_pin,action,settlement=None):
        """Existing local caller. Same exact prearmed transport as private client."""
        with self.lock:
            payload={'scope':self.scope}
            if settlement is not None:
                need(exact(settlement,['reservationSha256','outcome','terminalEvidenceSha256']))
                payload.update(settlement)
            q={'domain':DOMAIN,'action':action,'authorityId':self.scope['authorityId'],'storeId':self.scope['storeId'],
               'nonce':secrets.token_hex(32),'payload':payload}
            raw=canonical(q)
        return parse(unb64(parse(self.submit_exact(endpoint,tls,server_pin,raw))['payload']))['result'].copy()
    def submit_exact(self,endpoint,tls,server_pin,raw):
        """Protected composition's private child exchange. The existing
        supervisor owns TLS, exact prearm, native stages and signed receipt.
        Return original signed bytes only AFTER native OBSERVED. No grant."""
        u=urlsplit(endpoint)
        need(u.scheme=='https' and u.hostname and u.port and u.path=='/v1/lifecycle/ordinary-writer' and
             not(u.username or u.password or u.query or u.fragment) and is_digest(server_pin))
        need(tls.verify_mode==ssl.CERT_REQUIRED and tls.check_hostname and tls.minimum_version==ssl.TLSVersion.TLSv1_3 and
             tls.maximum_version==ssl.TLSVersion.TLSv1_3)
        try:
            q=parse(raw)
            with self.lock:
                self._validate(q,self.e.device_principal)
                need(self.expected is None and self.active is None and not self.rpc_ended and
                     q['nonce'] not in self.sent_nonces and self.state==self._expected_state(q))
                self.expected=raw
        except BaseException:
            self.cancel();raise
        try:
            start=time.monotonic()
            with contextlib.closing(http.client.HTTPSConnection(u.hostname,u.port,context=tls,timeout=5)) as con:
                con.connect();need(con.sock.version()=='TLSv1.3' and spki(con.sock.getpeercert(binary_form=True))==server_pin)
                con.request('POST',u.path,body=raw,headers={'Content-Type':'application/json','Connection':'close'})
                res=con.getresponse();need(res.status==200 and res.getheader('Content-Type')=='application/json' and
                    not res.getheader('Transfer-Encoding') and not res.getheader('Content-Encoding'))
                n=int(res.getheader('Content-Length'));need(0<n<=MAX)
                data=res.read(MAX+1);need(len(data)==n and time.monotonic()-start<5)
            self._accept_receipt(data)
            return data
        except BaseException:
            self.cancel();raise
    def _accept_receipt(self,raw):
        """Only an independently signed, request-bound, fresh provider
        receipt can advance local bookkeeping. Never an effect permit."""
        with self.lock:
            try:
                need(self.state not in ('UNKNOWN','CLOSED') and self.rpc_ended and self.active is not None)
                q=parse(self.active);env=parse(raw)
                need(exact(env,['payload','signature']))
                body=unb64(env['payload']);signature=unb64(env['signature'])
                need(len(signature)==64);self.witness.verify(signature,body);v=parse(body)
                need(exact(v,'domain action authorityId storeId nonce requestSha256 issuedMs expiresMs result'.split()))
                need(all(v[k]==q[k] for k in ('domain','action','authorityId','storeId','nonce')) and v['requestSha256']==digest(q))
                issued,expires=v['issuedMs'],v['expiresMs']
                need(type(issued) is int and type(expires) is int and issued<=utc()<expires and 0<expires-issued<=2000)
                wanted=self._result(q,v['result'])
                self.native.command('OBSERVED')
                need(utc()<expires)
                self.state=wanted;self.active=None;self.binding=None;self.rpc_ended=False;self.expected=None
                return v['result'].copy()
            except BaseException:
                self._abort();raise
    def close(self):
        with self.lock:
            if self.state=='UNKNOWN':return
            need(self.state!='CLOSED')
            try:
                self.native.command('CLOSE','CLOSED_SETTLED_STATUS_ONLY' if self.state=='SETTLED' else 'CLOSED_UNKNOWN')
                need(self.native.p.wait(timeout=3)==0)
            finally:
                self.native.abort();self.state='CLOSED'

@dataclass(frozen=True)
class ArchiveEnrollment:
    path:Path
    volume_serial:str
    file_id:str
    terminal_sha256:str
    current_registration_sha256:str

class HistoricalSupervisor(Supervisor):
    """Exact original scope and independently enrolled archive plus CURRENT
    registration. No issuance, old operation replay or inferred outcome.
    Only protected composition may supply these enrollment inputs.
    """
    stages=HISTORY_STAGES
    def __init__(self,e,raw,archive:ArchiveEnrollment):
        q=parse(raw);scope=q['payload']['scope']
        self.history_request=raw;self.archive=archive
        need(archive.path.is_absolute() and archive.path.resolve()==archive.path and
             re.fullmatch('[0-9a-f]{16}',archive.volume_serial) and re.fullmatch('[0-9a-f]{32}',archive.file_id) and
             is_digest(archive.terminal_sha256) and is_digest(archive.current_registration_sha256))
        # Original stable enrollment remains immutable. R8-derived current
        # registration is separate and must originate from authenticated registry.
        self.e=e;self.scope=scope;self.scope_sha=digest(scope)
        self._validate(q,e.device_principal)
        super().__init__(e,scope,(q,archive))
    def _validate(self,q,principal):
        need(principal==self.e.device_principal and canonical(q)==self.history_request and
             exact(q,'domain action authorityId storeId nonce payload'.split()) and q['domain']==DOMAIN and
             q['action']==HISTORICAL and is_digest(q['nonce']) and
             all(q[k]==self.scope[k] for k in ('authorityId','storeId')))
        p=q['payload']
        need(exact(p,'scope reservationSha256 outcome terminalEvidenceSha256 currentRegistrationSha256 operatorEvidence'.split()) and
             canonical(p['scope'])==canonical(self.scope) and p['reservationSha256']==self.scope_sha and
             p['outcome'] in ('APPLIED','NO_EFFECT') and p['terminalEvidenceSha256']==self.archive.terminal_sha256 and
             p['currentRegistrationSha256']==self.archive.current_registration_sha256 and
             32<=len(unb64(p['operatorEvidence']))<=8192)
    def _expected_state(self,q):return 'HELD'
    def _begin(self,q,request_sha,principal):
        self.native.command('CHECK') # native history context already bound to exact request
    def _result(self,q,result):
        p=q['payload'];need(exact(result,'originalScope status reservationSha256 outcome terminalEvidenceSha256 currentRegistrationSha256 checkpoint effectAuthorized'.split()))
        need(result['originalScope']==self.scope and result['status']=='SETTLED' and result['effectAuthorized'] is False and
             all(result[k]==p[k] for k in ('reservationSha256','outcome','terminalEvidenceSha256','currentRegistrationSha256')))
        cp=result['checkpoint'];need(exact(cp,['sequence','hash']) and type(cp['sequence']) is str and
             re.fullmatch(r'0|[1-9][0-9]*',cp['sequence']) and is_digest(cp['hash']))
        return 'SETTLED'
    def submit(self,*args,**kwargs):
        raise CustodyDenied('HISTORICAL_EXACT_REQUEST_REQUIRED')

class CustodyServer(ThreadingHTTPServer):
    daemon_threads=True
    request_queue_size=4
    def __init__(self,address,tls,supervisor):
        need(tls.verify_mode==ssl.CERT_REQUIRED and tls.minimum_version==ssl.TLSVersion.TLSv1_3 and
             tls.maximum_version==ssl.TLSVersion.TLSv1_3)
        self.supervisor=supervisor;self.tls=tls
        super().__init__(address,CustodyHandler)
    def get_request(self):
        sock,addr=super().get_request();sock.settimeout(2)
        try:return self.tls.wrap_socket(sock,server_side=True),addr
        except BaseException:sock.close();raise

class CustodyHandler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass # do not log authenticated operation data
    def do_POST(self):
        self.close_connection=True
        peer=None
        try:
            need(self.connection.version()=='TLSv1.3')
            peer=sha(self.connection.getpeercert(binary_form=True))
            need(peer==self.server.supervisor.e.observer_principal)
            need(self.path==PATH and self.headers.get('Content-Type')=='application/json' and
                 not self.headers.get('Transfer-Encoding') and not self.headers.get('Content-Encoding') and
                 len(self.headers.get_all('Content-Length',[]))==1)
            length=int(self.headers['Content-Length']);need(0<length<=MAX)
            raw=self.rfile.read(length);need(len(raw)==length)
            result=self.server.supervisor.observe(parse(raw),peer)
            body=canonical(result);status=200
        except Exception:
            if peer==self.server.supervisor.e.observer_principal:self.server.supervisor.cancel()
            body=b'{"error":"CUSTODY_DENIED"}';status=403
        try:
            self.send_response(status);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)));self.send_header('Connection','close')
            self.end_headers();self.wfile.write(body);self.wfile.flush()
        except OSError:
            if peer==self.server.supervisor.e.observer_principal:self.server.supervisor.cancel()

class RemoteWriterBoundary:
    """Provider adapter: use actual authenticated transport for each stage.
    TLS key pin and client certificate come from protected provider enrollment.
    No user callback, fake lock flag, local effect grant or retry.
    """
    def __init__(self,endpoint,tls,server_pin,file_identity,device_principal):
        u=urlsplit(endpoint)
        need(u.scheme=='https' and u.hostname and u.port and u.path==PATH and not(u.username or u.password or u.query or u.fragment))
        need(tls.verify_mode==ssl.CERT_REQUIRED and tls.check_hostname and tls.minimum_version==ssl.TLSVersion.TLSv1_3 and
             tls.maximum_version==ssl.TLSVersion.TLSv1_3 and all(is_digest(v) for v in (server_pin,file_identity,device_principal)))
        self.endpoint=u;self.tls=tls;self.pin=server_pin;self.file_identity=file_identity;self.device_principal=device_principal
    def _call(self,q,principal,command,stage):
        need(principal==self.device_principal and q['payload']['scope']['fileIdentitySha256']==self.file_identity)
        raw=canonical({'command':command,'request':q,'principal':principal,'stage':stage});need(len(raw)<=MAX)
        started=time.monotonic()
        with contextlib.closing(http.client.HTTPSConnection(self.endpoint.hostname,self.endpoint.port,context=self.tls,timeout=2)) as con:
            con.connect();need(con.sock.version()=='TLSv1.3' and spki(con.sock.getpeercert(binary_form=True))==self.pin)
            con.request('POST',PATH,body=raw,headers={'Content-Type':'application/json','Connection':'close'})
            res=con.getresponse();need(res.status==200 and res.getheader('Content-Type')=='application/json' and
                not res.getheader('Transfer-Encoding') and not res.getheader('Content-Encoding'))
            n=int(res.getheader('Content-Length'));need(0<n<=MAX)
            body=res.read(MAX+1);need(len(body)==n);v=parse(body)
        need(time.monotonic()-started<3 and exact(v,'binding fileIdentitySha256 requestSha256 principal command stage effectAuthorized'.split()))
        need(is_digest(v['binding']) and v['fileIdentitySha256']==self.file_identity and v['requestSha256']==digest(q) and
             v['principal']==principal and v['command']==command and v['stage']==stage and v['effectAuthorized'] is False)
        return v['binding']
    @contextlib.contextmanager
    def writer_boundary(self,q,principal):
        need(q['action'] in (RESERVE,SETTLE))
        with self._boundary(q,principal) as guard:yield guard
    @contextlib.contextmanager
    def historical_writer_boundary(self,q,principal):
        need(q['action']==HISTORICAL)
        with self._boundary(q,principal) as guard:yield guard
    @contextlib.contextmanager
    def _boundary(self,q,principal):
        historical=q['action']==HISTORICAL
        stages=HISTORY_STAGES if historical else STAGES
        raw=canonical(q);binding=self._call(q,principal,'BEGIN',None);owner=self
        class Guard:
            file_identity_sha256=owner.file_identity
            current_registration_sha256=q['payload'].get('currentRegistrationSha256') if historical else None
            def __init__(self):self.binding=binding;self.stage=0
            def assert_held(self,stage,request):
                need(canonical(request)==raw and self.stage<len(self.stages) and stage==STAGES[self.stage])
                need(owner._call(request,principal,'STAGE',stage)==binding);self.stage+=1
        guard=Guard()
        yield guard
        need(guard.stage==len(stages) and self._call(q,principal,'END',None)==binding)
