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
import os
import stat
import queue
import re
import ssl
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass,replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import base64

PATH='/v1/supervisor/writer-custody'
EFFECT_PATH='/v1/supervisor/effect-custody'
EFFECT_DOMAIN='nexowire.native-supervisor.effect-custody.v1'
ISSUE_EFFECT='ISSUE_ORDINARY_EFFECT'
CONSUME_EFFECT='CONSUME_ORDINARY_EFFECT'
CONSUME_ROLLBACK='CONSUME_INSTALLER_ROLLBACK'
SETTLE_ROLLBACK='SETTLE_INSTALLER_ROLLBACK'
ROLLBACK_PURPOSE='INSTALLER_SAME_ATTEMPT_ROLLBACK'
EFFECT_STAGES=('BEFORE_JOURNAL','BEFORE_LOCAL_LOCK','AFTER_ACQUIRE','BEFORE_RESERVATION','BEFORE_PREPARE',
    'BEFORE_COMMIT','BEFORE_CONFIRM','AFTER_CONFIRM','BEFORE_EFFECT_SIGN','AFTER_EFFECT_SIGN','AFTER_RESPONSE_SIGN','AFTER_RELEASE')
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

@dataclass(frozen=True)
class InstallerEnrollment:
    """Private protected composition input, never HTTP/request enrollment.
    The host must independently establish signed release policy, original
    state/ledger/head and enrolled paths. This object is NOT a grant.
    """
    original_binding_bytes:bytes
    original_head_bytes:bytes
    release_files:tuple[tuple[Path,str],...]
    def worker_arguments(self,scope):
        binding=parse(self.original_binding_bytes);head=parse(self.original_head_bytes)
        need(exact(binding,'action attemptId operationNonce registrationSha256 fileIdentitySha256 ledgerEvidenceSha256 policySha256 releaseSetSha256'.split()))
        codes={'install':'1','update':'2','uninstall':'3'}
        need(type(binding['action']) is str and binding['action'] in codes and
             type(binding['attemptId']) is str and re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',binding['attemptId']) is not None and
             binding['attemptId']!='00000000-0000-0000-0000-000000000000')
        need(exact(head,['sequence','hash']) and type(head['sequence']) is str and
             re.fullmatch(r'0|[1-9][0-9]{0,18}',head['sequence']) is not None and
             int(head['sequence'])<=9223372036854775807 and is_digest(head['hash']) and
             canonical(scope['head'])==self.original_head_bytes)
        need(scope['writer']=='MANUAL' and scope['operationId']==binding['attemptId'] and
             all(is_digest(binding[k]) and binding[k]==scope[k] for k in ('operationNonce','registrationSha256','fileIdentitySha256')) and
             all(is_digest(binding[k]) for k in ('ledgerEvidenceSha256','policySha256','releaseSetSha256')))
        need(type(self.release_files) is tuple and len(self.release_files)==13)
        paths=[]
        for item in self.release_files:
            need(type(item) is tuple and len(item)==2)
            path,d=item
            need(isinstance(path,Path) and path.is_absolute() and 0<len(str(path))<4096 and is_digest(d))
            paths.append(str(path).casefold())
        need(len(set(paths))==13)
        releases=sha(b'nexowire.installer.release-set.v1\0'+b''.join(bytes.fromhex(d) for _,d in self.release_files))
        need(releases==binding['releaseSetSha256'])
        intent=sha(b'nexowire.installer.original-intent.v1\0'+bytes([int(codes[binding['action']])])+binding['attemptId'].encode('ascii')+
            b''.join(bytes.fromhex(binding[k]) for k in ('operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256')))
        need(intent==scope['intentSha256'])
        # Native worker recomputes exact existing AI05 intent and release-set
        # digest from real held handles BEFORE its HELD_STATUS_ONLY reply.
        # No third codec, no provider request before both checks pass.
        return [codes[binding['action']],binding['attemptId'],binding['fileIdentitySha256'],binding['ledgerEvidenceSha256'],
                binding['policySha256'],binding['releaseSetSha256'],*[v for path,d in self.release_files for v in (str(path),d)]]

class NativeWorker:
    def __init__(self,e,scope,history=None,installer=None):
        need(e.worker.is_absolute() and e.descriptor.is_absolute() and e.worker.is_file() and
             e.worker.resolve()==e.worker and e.descriptor.resolve()==e.descriptor and
             sha(e.worker.read_bytes())==e.worker_sha256)
        args=[str(e.worker),'--ordinary',str(ROLES.index(scope['writer'])+1),str(e.descriptor),
            e.descriptor_sha256,e.volume_serial,e.file_id,scope['registrationSha256'],digest(scope),
            scope['operationNonce'],scope['intentSha256']]
        if installer is not None:
            need(history is None and type(installer) is InstallerEnrollment)
            args[1]='--ordinary-installer';args.extend(installer.worker_arguments(scope))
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
    @property
    def pid(self):return self.p.pid
    def wait(self,timeout):return self.p.wait(timeout=timeout)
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


@dataclass(frozen=True)
class NativeHostChannel:
    """Already inherited private relay ends, provisioned by native host.
    Ownership transfers once to HostNativeWorker. No path/env discovery.
    This does not authenticate the loaded Python image or host by itself.
    """
    read_fd:int
    write_fd:int

class HostNativeWorker:
    """Connect to the same worker held by the protected native launcher.
    Unlike the LAB/review NativeWorker, never starts/reopens a process or
    acquires a second descriptor lock. The native owner verifies its image,
    actual Job/process, and attached artifact handles on every command.
    """
    def __init__(self,e,scope,history,channel:NativeHostChannel,installer=None,rollback=None):
        need(type(channel) is NativeHostChannel and channel.read_fd!=channel.write_fd and
             all(type(fd) is int and stat.S_ISFIFO(os.fstat(fd).st_mode) and
                 not os.get_inheritable(fd) for fd in (channel.read_fd,channel.write_fd)))
        self.read_fd=channel.read_fd;self.write_fd=channel.write_fd
        self.lines=queue.Queue(maxsize=2);self.eof=threading.Event();self.closed=False
        self.aborted=False
        if os.name=='nt':
            import msvcrt
            msvcrt.setmode(self.read_fd,os.O_BINARY);msvcrt.setmode(self.write_fd,os.O_BINARY)
        self.reader=threading.Thread(target=self._read,daemon=True);self.reader.start()
        try:
            line=self.lines.get(timeout=4).split(' ')
            current=scope['registrationSha256'] if history is None else history[0]['payload']['currentRegistrationSha256']
            release='NONE'
            if installer is not None:
                need(history is None and type(installer) is InstallerEnrollment)
                installer.worker_arguments(scope);release=parse(installer.original_binding_bytes)['releaseSetSha256']
            expected=['HELD_STATUS_ONLY',str(ROLES.index(scope['writer'])+1),digest(scope),
                 scope['operationNonce'],scope['intentSha256'],current,e.descriptor_sha256,e.worker_sha256,release]
            if rollback is not None:
                need(history is None and installer is not None)
                expected[0]='HELD_ROLLBACK_STATUS_ONLY'
                expected.extend([rollback.current_ledger_sha256,sha(rollback.forward_archive),sha(rollback.forward_record)])
                if rollback.phase=='SETTLE':
                    expected[0]='HELD_ROLLBACK_SETTLE_STATUS_ONLY'
                need(len(line)==len(expected)+(6 if rollback.phase=='SETTLE' else 2) and is_digest(line[len(expected)]))
                self.held_artifacts_sha256=line[len(expected)];expected.append(self.held_artifacts_sha256)
                if rollback.phase=='SETTLE':
                    expected.extend([sha(rollback.rollback_record),parse(rollback.rollback_record)['sessionBinding'],
                        rollback.rollback_outcome,sha(rollback.rollback_terminal)])
            need(line[:-1]==expected and
                 re.fullmatch('[1-9][0-9]{0,9}',line[-1]) and int(line[-1])<=0xffffffff)
            self.pid=int(line[-1])
        except BaseException:self.abort();raise
    def _read(self):
        try:
            with os.fdopen(self.read_fd,'rb',buffering=0) as source:
                buf=bytearray()
                while True:
                    chunk=source.read(1)
                    if not chunk:break
                    buf.extend(chunk)
                    need(len(buf)<=1024)
                    if chunk==b'\n':
                        line=bytes(buf[:-1])
                        if line.endswith(b'\r'):line=line[:-1]
                        need(line and all(32<=b<=126 for b in line))
                        self.lines.put(line.decode('ascii'),timeout=1);buf.clear()
        except BaseException:pass
        finally:self.eof.set()
    def command(self,cmd,expected='MATCHED_STATUS_ONLY'):
        need(not self.aborted and not self.closed and not self.eof.is_set() and
             type(cmd) is str and 0<len(cmd)<=350 and all(32<=ord(c)<=126 for c in cmd))
        try:
            data=memoryview((cmd+'\n').encode('ascii'))
            while data:
                n=os.write(self.write_fd,data);need(n>0);data=data[n:]
            need(self.lines.get(timeout=2.5)==expected)
            if cmd=='CLOSE':self.closed=True
            else:need(not self.eof.is_set())
        except BaseException:self.abort();raise
    def retire_observe(self,scope):
        """Supporting local evidence only. Owner must independently establish
        durable old-operation fence; Job death alone is not permanent."""
        need(not self.aborted and not self.closed and not self.eof.is_set())
        try:
            data=b'RETIRE_FOR_OBSERVATION\n';need(os.write(self.write_fd,data)==len(data))
            parts=self.lines.get(timeout=6).split(' ')
            need(parts[:-1]==['OLD_JOB_EMPTY_STATUS_ONLY',str(ROLES.index(scope['writer'])+1),digest(scope),
                 scope['operationNonce'],scope['intentSha256'],str(self.pid)] and
                 re.fullmatch('[1-9][0-9]{0,19}',parts[-1]) and int(parts[-1])<=0xffffffffffffffff)
            need(self.eof.wait(3));self.closed=True
            return {'scopeSha256':digest(scope),'operationNonce':scope['operationNonce'],'intentSha256':scope['intentSha256'],
                    'pid':str(self.pid),'creation100ns':parts[-1],'observation':'OLD_JOB_EMPTY_STATUS_ONLY'}
        except BaseException:self.abort();raise
    def wait(self,timeout):
        need(self.closed and self.eof.wait(timeout))
        return 0
    def abort(self):
        if self.aborted:return
        self.aborted=True
        # EOF on the native owner closes its actual Job/worker. The reader
        # owns the read fd until EOF; never close/reuse it under a blocked read.
        os.close(self.write_fd);self.reader.join(2)

class Supervisor:
    stages=STAGES
    observer_path=PATH
    """Single enrolled session. One local trusted owner, one exact provider
    request at a time. A foreign transport principal cannot mutate state.
    Authenticated malformed, replayed or interrupted active requests poison
    the session; no reopen. A new session still requires durable admission.
    """
    def __init__(self,e:Enrollment,scope,history=None,*,native_host:NativeHostChannel|None=None,installer:InstallerEnrollment|None=None,rollback=None):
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
        need(rollback is None or native_host is not None)
        self.native=NativeWorker(e,self.scope,history,installer) if native_host is None else HostNativeWorker(e,self.scope,history,native_host,installer,rollback)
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
    def _stage_rpc(self,request_sha,principal):
        self.native.command('STAGE '+str(self.stage)+' '+request_sha+' '+principal)
    def _end_rpc(self,request_sha,principal):
        self.native.command('END '+request_sha+' '+principal)
    def _observed_rpc(self,q,expires,receipt):
        self.native.command('OBSERVED')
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
                        self.scope['fileIdentitySha256'],str(self.native.pid),self.e.worker_sha256,self.e.descriptor_sha256])
                else:
                    need(self.active==canonical(q) and not self.rpc_ended and self.binding is not None)
                    if cmd=='STAGE':
                        need(type(stage) is str and self.stage<len(self.stages) and stage==self.stages[self.stage])
                        self._stage_rpc(request_sha,principal);self.stage+=1
                    elif cmd=='END':
                        need(stage is None and self.stage==len(self.stages))
                        self._end_rpc(request_sha,principal);self.rpc_ended=True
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
                self._observed_rpc(q,expires,raw)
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
                need(self.native.wait(timeout=3)==0)
            finally:
                self.native.abort();self.state='CLOSED'

@dataclass(frozen=True)
class ArchiveEnrollment:
    path:Path
    volume_serial:str
    file_id:str
    terminal_sha256:str
    current_registration_sha256:str
    effect_state:str|None=None
    effect_consumption_sha256:str|None=None

class HistoricalSupervisor(Supervisor):
    """Exact original scope and independently enrolled archive plus CURRENT
    registration. No issuance, old operation replay or inferred outcome.
    Only protected composition may supply these enrollment inputs.
    """
    stages=HISTORY_STAGES
    def __init__(self,e,raw,archive:ArchiveEnrollment,*,native_host:NativeHostChannel|None=None):
        q=parse(raw);scope=q['payload']['scope']
        self.history_request=raw;self.archive=archive
        need(archive.path.is_absolute() and archive.path.resolve()==archive.path and
             re.fullmatch('[0-9a-f]{16}',archive.volume_serial) and re.fullmatch('[0-9a-f]{32}',archive.file_id) and
             is_digest(archive.terminal_sha256) and is_digest(archive.current_registration_sha256))
        # Original stable enrollment remains immutable. R8-derived current
        # registration is separate and must originate from authenticated registry.
        self.e=e;self.scope=scope;self.scope_sha=digest(scope)
        self._validate(q,e.device_principal)
        super().__init__(e,scope,(q,archive),native_host=native_host)
    @classmethod
    def from_r8(cls,e,raw,archive,cfg,tls,record_raw,enrollment_raw=None,enrollment_record_raw=None,*,native_host:NativeHostChannel|None=None):
        q=parse(raw)
        current=parse(read_recovery_registration(cfg,tls,q['payload']['scope'],record_raw,e.device_principal,
                                               enrollment_raw,enrollment_record_raw))
        need(current['registrationSha256']==q['payload']['currentRegistrationSha256'])
        return cls(e,raw,replace(archive,current_registration_sha256=current['registrationSha256']),native_host=native_host)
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
        p=q['payload'];fields='originalScope status reservationSha256 outcome terminalEvidenceSha256 currentRegistrationSha256 checkpoint effectAuthorized'.split()
        if self.archive.effect_state is not None:
            fields+=['effectState','effectConsumptionSha256']
            need(self.archive.effect_state in ('RESERVED','ISSUED','CONSUMED') and
                 result.get('effectState')==self.archive.effect_state and
                 result.get('effectConsumptionSha256')==self.archive.effect_consumption_sha256 and
                 (is_digest(self.archive.effect_consumption_sha256) if self.archive.effect_state=='CONSUMED' else
                  self.archive.effect_consumption_sha256 is None) and
                 (p['outcome']!='APPLIED' or self.archive.effect_state=='CONSUMED'))
        need(exact(result,fields))
        need(result['originalScope']==self.scope and result['status']=='SETTLED' and result['effectAuthorized'] is False and
             all(result[k]==p[k] for k in ('reservationSha256','outcome','terminalEvidenceSha256','currentRegistrationSha256')))
        cp=result['checkpoint'];need(exact(cp,['sequence','hash']) and type(cp['sequence']) is str and
             re.fullmatch(r'0|[1-9][0-9]*',cp['sequence']) and is_digest(cp['hash']))
        return 'SETTLED'
    def submit(self,*args,**kwargs):
        raise CustodyDenied('HISTORICAL_EXACT_REQUEST_REQUIRED')


REBOOT_ADMIN_DOMAIN='nexowire.owner-directory.device-set.v1'
REBOOT_RECORD_DOMAIN='nexowire.owner-directory.reboot-recovery.v1'
ENROLLMENT_DOMAIN='nexowire.owner-directory.recovery-enrollment.v1'
REGISTRATION_FIELDS=frozenset('authorityId storeId ownerAccountId ownerEpoch directoryHead directoryId directoryGeneration restoreEpoch registrationSha256 deviceId installationLineageId resourceId bootId sessionEpoch generation installationId enrollmentId grantOwnerId deviceEpoch'.split())
RECORD_FIELDS=frozenset('domain tenantId authorityId storeId deviceSetSha256 baseRuntimeRegistrationSha256 previousRecoverySha256 reservationSha256 operationNonce originalScopeSha256 runtimeRegistration issuedMs expiresMs'.split())
RECOVERY_CHANGING={'bootId','sessionEpoch','deviceEpoch','generation','registrationSha256'}

@dataclass(frozen=True)
class SignerPin:
    pem:bytes
    spki_sha256:str
    def key(self):
        k=serialization.load_pem_public_key(self.pem)
        need(isinstance(k,Ed25519PublicKey) and is_digest(self.spki_sha256) and
             sha(k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==self.spki_sha256)
        return k

def signed_value(raw,pin,domain=None):
    env=parse(raw);need(exact(env,['payload','signature']))
    body=unb64(env['payload']);sig=unb64(env['signature']);need(len(sig)==64)
    pin.key().verify(sig,body if domain is None else domain.encode('ascii')+b'\0'+body)
    return parse(body)

@dataclass(frozen=True)
class RecoveryRegistryEnrollment:
    """Independent local configuration, not supplied by a product writer.
    The existing AI02 admin client performs registrations. This connector
    reads only the exact committed R8 record from the original directory.
    """
    base_registration:bytes
    device_set_sha256:str
    base_principals:tuple[str,...]
    operator:SignerPin
    directory:SignerPin
    enrollment:SignerPin|None
    admin_certificate_sha256:str
    server_spki_sha256:str
    endpoint:str

def read_recovery_registration(cfg:RecoveryRegistryEnrollment,tls,scope,record_raw,device_principal,
                               enrollment_raw=None,enrollment_record_raw=None):
    """Recovery-only status binding for native historical custody.
    An independently signed operator record is insufficient without a fresh,
    exact directory readback. Certificate replacement additionally requires
    its original independent enrollment proof. The readback is not consent,
    permanent fence, terminal evidence, or a mutation grant.
    """
    base=parse(cfg.base_registration);need(exact(base,REGISTRATION_FIELDS))
    need(exact(scope,SCOPE_FIELDS) and all(scope[k]==base[k] for k in REGISTRATION_FIELDS if k in scope))
    need(is_digest(cfg.device_set_sha256) and is_digest(device_principal) and is_digest(cfg.admin_certificate_sha256) and
         cfg.admin_certificate_sha256!=device_principal and cfg.base_principals and
         len(set(cfg.base_principals))==len(cfg.base_principals) and
         all(is_digest(x) and x!=cfg.admin_certificate_sha256 for x in cfg.base_principals))
    pins=[cfg.operator.spki_sha256,cfg.directory.spki_sha256,cfg.server_spki_sha256]
    if cfg.enrollment is not None:pins.append(cfg.enrollment.spki_sha256)
    need(all(is_digest(x) for x in pins) and len(set(pins))==len(pins))
    original=digest(scope)
    def record(raw):
        v=signed_value(raw,cfg.operator,REBOOT_RECORD_DOMAIN)
        need(exact(v,RECORD_FIELDS|({'recoveryPrincipalSha256','promotionRootSha256'}&set(v))) and
             v['domain']==REBOOT_RECORD_DOMAIN and v['deviceSetSha256']==cfg.device_set_sha256 and
             v['baseRuntimeRegistrationSha256']==digest(base) and
             v['reservationSha256']==v['originalScopeSha256']==original and v['operationNonce']==scope['operationNonce'] and
             all(v[k]==scope[k] for k in ('tenantId','authorityId','storeId')))
        need(all(is_digest(v[k]) for k in ('recoveryPrincipalSha256','promotionRootSha256') if k in v) and
             type(v['previousRecoverySha256']) is str and HEX.fullmatch(v['previousRecoverySha256']))
        rr=v['runtimeRegistration']
        need(exact(rr,REGISTRATION_FIELDS-{'registrationSha256'}) and
             all(rr[k]==base[k] for k in rr if k not in RECOVERY_CHANGING) and
             all(rr[k]!=base[k] for k in ('bootId','sessionEpoch','deviceEpoch')) and
             type(rr['generation']) is str and re.fullmatch('[1-9][0-9]*',rr['generation']) and
             int(rr['generation'])>int(base['generation']))
        issued,expires=v['issuedMs'],v['expiresMs']
        need(type(issued) is int and type(expires) is int and issued<=utc() and 0<expires-issued<=30000)
        return v,{**rr,'registrationSha256':digest(v)}
    v,current=record(record_raw)
    if 'recoveryPrincipalSha256' not in v:
        need(device_principal in cfg.base_principals and enrollment_raw is None and enrollment_record_raw is None)
    else:
        need(cfg.enrollment is not None and device_principal==v['recoveryPrincipalSha256'] and
             device_principal not in cfg.base_principals and enrollment_raw is not None)
        ev=signed_value(enrollment_raw,cfg.enrollment,ENROLLMENT_DOMAIN)
        source,source_rr=record(enrollment_record_raw if enrollment_record_raw is not None else record_raw)
        need(source.get('recoveryPrincipalSha256')==device_principal and
             int(source_rr['generation'])<=int(current['generation']))
        expected={'domain':ENROLLMENT_DOMAIN,'decision':'RECOVERY_CERTIFICATE_REPLACEMENT_ONLY',
             'tenantId':scope['tenantId'],'authorityId':scope['authorityId'],'storeId':scope['storeId'],
             'deviceId':scope['deviceId'],'installationLineageId':scope['installationLineageId'],
             'reservationSha256':original,'originalScopeSha256':original,'fileIdentitySha256':scope['fileIdentitySha256'],
             'recordSha256':digest(source),'newPrincipalSha256':device_principal,'oldPrincipalsRevoked':True,'possessionVerified':True}
        need(exact(ev,set(expected)|{'nonce','previousPrincipals','issuedMs','expiresMs'}) and
             all(ev[k]==z for k,z in expected.items()) and is_digest(ev['nonce']))
        old=ev['previousPrincipals'];i,e=ev['issuedMs'],ev['expiresMs']
        need(type(old) is list and old and len(set(old))==len(old) and all(is_digest(x) and x!=device_principal and
             x!=cfg.admin_certificate_sha256 for x in old) and type(i) is int and type(e) is int and
             i<=utc() and 0<e-i<=5000 and i<=source['expiresMs'])
    # Never use the recovery record for an ordinary reservation or promotion.
    u=urlsplit(cfg.endpoint)
    need(u.scheme=='https' and u.hostname and u.port and u.path=='/v1/directory/devices' and not(u.username or u.password or u.query or u.fragment))
    need(tls.verify_mode==ssl.CERT_REQUIRED and tls.check_hostname and tls.minimum_version==ssl.TLSVersion.TLSv1_3 and
         tls.maximum_version==ssl.TLSVersion.TLSv1_3)
    q={'domain':REBOOT_ADMIN_DOMAIN,'action':'READ_REBOOT_RECOVERY','authorityId':scope['authorityId'],
       'storeId':scope['storeId'],'nonce':secrets.token_hex(32),'deviceId':scope['deviceId'],'reservationSha256':original}
    raw=canonical(q);started=time.monotonic()
    with contextlib.closing(http.client.HTTPSConnection(u.hostname,u.port,context=tls,timeout=2.5)) as con:
        con.connect();need(con.sock.version()=='TLSv1.3' and spki(con.sock.getpeercert(binary_form=True))==cfg.server_spki_sha256)
        con.request('POST',u.path,body=raw,headers={'Content-Type':'application/json','Connection':'close'})
        res=con.getresponse();need(res.status==200 and res.getheader('Content-Type')=='application/json' and
             not res.getheader('Transfer-Encoding') and not res.getheader('Content-Encoding'))
        n=int(res.getheader('Content-Length'));need(0<n<=MAX);body=res.read(MAX+1);need(len(body)==n)
    reply=signed_value(body,cfg.directory)
    need(exact(reply,'domain action authorityId storeId nonce requestSha256 issuedMs expiresMs result'.split()) and
         all(reply[k]==q[k] for k in ('domain','action','authorityId','storeId','nonce')) and
         reply['requestSha256']==sha(raw))
    i,e=reply['issuedMs'],reply['expiresMs']
    need(type(i) is int and type(e) is int and i<=utc()<e and 0<e-i<=2000 and time.monotonic()-started<2.5)
    need(reply['result']=={'currentRegistration':current,'registrationSha256':current['registrationSha256'],
         'reservationSha256':original,'authorityGranted':False,'effectAuthorized':False,'settlementAuthorized':False})
    return canonical(current)


class EffectSupervisor(Supervisor):
    """R9 observer and private verified response slot. Not a product effect hook.

    One live native session owns reserve/issue/consume. Both signed envelopes
    are verified here before the native response slot can be taken once.
    No effect executor, caller-supplied grant, persistent permit, or replay.
    Only an independently protected composition may instantiate this class.
    """
    observer_path=EFFECT_PATH
    def __init__(self,e,scope,consent:SignerPin,signer:SignerPin,*,native_host:NativeHostChannel|None=None,installer:InstallerEnrollment|None=None,rollback=None):
        need(len({consent.spki_sha256,signer.spki_sha256,e.witness_spki_sha256})==3)
        consent.key();signer.key()
        self.consent=consent;self.signer=signer
        self._observer_nonces=set();self._common=None;self._ticket=None;self._ticket_value=None
        self._ticket_deadline=None;self._slot=None;self._submit_started=None
        self._pipe_owner=None;self._pipe_ack=False;self._delivery_receipt=None
        super().__init__(e,scope,native_host=native_host,installer=installer,rollback=rollback)
        self.session_binding=digest(['nexowire.native-supervisor.session.v1',secrets.token_hex(32),
            self.scope_sha,e.device_principal,e.worker_sha256,e.descriptor_sha256,str(self.native.pid)])
    def _abort(self):
        self._slot=None;self._ticket=None;self._pipe_ack=False;self._delivery_receipt=None
        super()._abort()
    def _validate(self,q,principal):
        if q.get('action')==RESERVE:return super()._validate(q,principal)
        need(exact(q,'domain action authorityId storeId nonce payload'.split()) and
             principal==self.e.device_principal and q['domain']==DOMAIN and
             q['action'] in (ISSUE_EFFECT,CONSUME_EFFECT) and is_digest(q['nonce']) and
             all(q[k]==self.scope[k] for k in ('authorityId','storeId')))
        p=q['payload'];issuing=q['action']==ISSUE_EFFECT
        need(exact(p,['scope','reservationSha256','operatorEvidence']+([] if issuing else ['ticket'])) and
             canonical(p['scope'])==canonical(self.scope) and p['reservationSha256']==self.scope_sha and
             32<=len(unb64(p['operatorEvidence']))<=8192)
        if not issuing:
            need(self._ticket is not None and canonical(p['ticket'])==self._ticket and
                 utc()<self._ticket_value['expiresMs'] and time.monotonic()<self._ticket_deadline)
    def _expected_state(self,q):
        return {RESERVE:'HELD',ISSUE_EFFECT:'PENDING',CONSUME_EFFECT:'ISSUED'}[q['action']]
    def _begin(self,q,request_sha,principal):
        self.stages=STAGES if q['action']==RESERVE else EFFECT_STAGES
        if q['action']==RESERVE:return super()._begin(q,request_sha,principal)
        self.native.command('EFFECT_BEGIN '+('ISSUE' if q['action']==ISSUE_EFFECT else 'CONSUME')+' '+request_sha+' '+principal)
    def _stage_rpc(self,request_sha,principal):
        if self.stages==STAGES:return super()._stage_rpc(request_sha,principal)
        self.native.command('EFFECT_STAGE '+str(self.stage)+' '+request_sha+' '+principal)
    def _end_rpc(self,request_sha,principal):
        if self.stages==STAGES:return super()._end_rpc(request_sha,principal)
        self.native.command('EFFECT_END '+request_sha+' '+principal)
    def observe(self,message,peer):
        need(peer==self.e.observer_principal)
        with self.lock:
            try:
                need(exact(message,'domain command request principal stage observerNonce'.split()) and
                     message['domain']==EFFECT_DOMAIN and is_digest(message['observerNonce']) and
                     message['observerNonce'] not in self._observer_nonces and len(self._observer_nonces)<40)
                self._observer_nonces.add(message['observerNonce'])
                result=super().observe({k:message[k] for k in ('command','request','principal','stage')},peer)
                return {**result,'domain':EFFECT_DOMAIN,'observerNonce':message['observerNonce'],
                        'sessionBinding':self.session_binding}
            except BaseException:
                if self.state!='UNKNOWN':self._abort()
                raise
    def submit_exact(self,endpoint,tls,server_pin,raw):
        with self.lock:
            need(self._submit_started is None and server_pin not in
                 (self.signer.spki_sha256,self.consent.spki_sha256,self.e.witness_spki_sha256))
            self._submit_started=time.monotonic()
        try:return super().submit_exact(endpoint,tls,server_pin,raw)
        finally:
            with self.lock:self._submit_started=None
    def _result(self,q,result):
        if q['action']==RESERVE:
            wanted=super()._result(q,result)
            need(result['effectAuthorized'] is False)
            self._common={'scopeSha256':self.scope_sha,'reservationSha256':self.scope_sha,
                'operationNonce':self.scope['operationNonce'],'intentSha256':self.scope['intentSha256'],
                'principal':self.e.device_principal,'fileIdentitySha256':self.scope['fileIdentitySha256'],
                'registrationSha256':self.scope['registrationSha256'],'sessionBinding':self.session_binding,
                'reservationBinding':self.binding,'reservationNonce':q['nonce'],
                'consentSpkiSha256':self.consent.spki_sha256,'signerSpkiSha256':self.signer.spki_sha256}
            return wanted
        issuing=q['action']==ISSUE_EFFECT;key='ticket' if issuing else 'grant'
        need(exact(result,['status','reservationSha256','effectAuthorized',key]) and
             result['status']==('ISSUED_INTENT_ONLY' if issuing else 'CONSUMED_ONCE_UNKNOWN') and
             result['reservationSha256']==self.scope_sha and result['effectAuthorized'] is (not issuing))
        v=signed_value(canonical(result[key]),self.signer);common=self._common
        need(common is not None and all(v.get(k)==z for k,z in common.items()))
        i,e=v['issuedMs'],v['expiresMs'];now=utc();mono=time.monotonic()
        need(type(i) is int and type(e) is int and i<=now<e and 0<e-i<=2000 and
             self._submit_started is not None and mono-self._submit_started<2.2 and is_digest(v.get('consentSha256')))
        if issuing:
            need(exact(v,set(common)|{'domain','issuanceNonce','consentSha256','issuedMs','expiresMs'}) and
                 v['domain']=='nexowire.provider.ordinary-effect-ticket.v1' and v['issuanceNonce']==q['nonce'])
            self._ticket=canonical(result[key]);self._ticket_value=v
            self._ticket_deadline=mono+(e-now)/1000
            return 'ISSUED'
        t=self._ticket_value;cp=v.get('checkpoint')
        need(exact(v,set(common)|set('domain liveBinding ticketSha256 consumptionSha256 consumptionNonce requestSha256 consentSha256 checkpoint issuedMs expiresMs'.split())) and
             v['domain']=='nexowire.provider.ordinary-effect-consumed.v1' and
             v['liveBinding']==self.binding and v['ticketSha256']==digest(t) and
             v['consumptionNonce']==q['nonce'] and v['requestSha256']==digest(q) and
             e<=t['expiresMs'] and mono<self._ticket_deadline and
             exact(cp,['sequence','hash']) and type(cp['sequence']) is str and
             re.fullmatch(r'0|[1-9][0-9]*',cp['sequence']) and is_digest(cp['hash']))
        record={k:common[k] for k in ('principal','sessionBinding','reservationBinding','reservationNonce',
            'consentSpkiSha256','signerSpkiSha256')}
        record.update(state='CONSUMED',ticketSha256=digest(t),issuanceNonce=t['issuanceNonce'],
            issuanceConsentSha256=t['consentSha256'],expiresMs=t['expiresMs'],consumptionNonce=q['nonce'],
            consumptionConsentSha256=v['consentSha256'],consumptionBinding=self.binding)
        need(v['consumptionSha256']==digest(record))
        self._slot=(canonical(q),v['consumptionSha256'],e,min(self._ticket_deadline,mono+(e-now)/1000))
        return 'CONSUMED'
    def _observed_rpc(self,q,expires,receipt):
        if q['action']==RESERVE:return super()._observed_rpc(q,expires,receipt)
        cmd='EFFECT_OBSERVED '+digest(q)+' '+self.e.device_principal
        if q['action']==CONSUME_EFFECT and self._pipe_owner is not None:
            self._delivery_receipt=sha(receipt);cmd+=' '+self._delivery_receipt
        self.native.command(cmd)
        if q['action']==CONSUME_EFFECT:
            raw,consumed,e,deadline=self._slot
            now=utc();mono=time.monotonic();need(now<min(e,expires) and mono<deadline)
            self._slot=(raw,consumed,min(e,expires),min(deadline,mono+(expires-now)/1000))
        else:
            now=utc();mono=time.monotonic();need(now<min(expires,self._ticket_value['expiresMs']) and mono<self._ticket_deadline)
            self._ticket_deadline=min(self._ticket_deadline,mono+(expires-now)/1000)
    def _take_verified_consumption(self,raw):
        """Private live slot, not an exported permit. Product-specific action
        must be bound and performed by the protected host; no generic callback."""
        with self.lock:
            try:
                need(self.state=='CONSUMED' and self._slot is not None and
                     (self._pipe_owner is None or (self._pipe_ack and not self._pipe_owner._stopped.is_set())))
                expected,consumed,expires,deadline=self._slot
                self._slot=None;self._ticket=None
                need(raw==expected and utc()<expires and time.monotonic()<deadline)
                if self._pipe_owner is not None:
                    need(is_digest(self._delivery_receipt))
                    self.native.command('EFFECT_TAKE_DELIVERED '+sha(raw)+' '+self.e.device_principal+' '+self._delivery_receipt)
                else:
                    need(type(self.native) is NativeWorker)
                    self.native.command('EFFECT_TAKE '+sha(raw)+' '+self.e.device_principal)
                need(utc()<expires and time.monotonic()<deadline and
                     (self._pipe_owner is None or not self._pipe_owner._stopped.is_set()))
                self.state='CONSUMED_TAKEN'
                return consumed
            except BaseException:
                self._abort();raise



    def retire_native_observation(self):
        """After the bound operation, retire its exact original Job. Never
        returns a permanent fence, signed terminal result or effect grant."""
        with self.lock:
            try:
                need(type(self.native) is HostNativeWorker and self.state in ('CONSUMED_TAKEN','ROLLBACK_TAKEN'))
                result=self.native.retire_observe(self.scope)
                self.native.abort();self.state='UNKNOWN'
                return result
            except BaseException:self._abort();raise

@dataclass(frozen=True)
class RollbackEnrollment:
    """Protected composition of immutable original forward record, its signed
    APPLIED archive and current ledger hash. Native owner holds those bytes
    and all 13 artifacts. Not an operator consent or permanent fence proof.
    The provider independently verifies the current ledger, inventory,
    native evidence, permanent fence and consent before issuing any grant.
    """
    forward_record:bytes
    forward_archive:bytes
    current_ledger_sha256:str
    writer:SignerPin
    phase:str='CONSUME'
    rollback_record:bytes|None=None
    rollback_outcome:str|None=None
    rollback_terminal:bytes|None=None

class InstallerRollbackSupervisor(EffectSupervisor):
    """Separate fresh rollback-only slot on the existing native host.
    No RESERVE/ISSUE or forward TAKE, no retry or generic action callback.
    SETTLE_INSTALLER_ROLLBACK uses a fresh settlement-only worker mode,
    never the consumption slot. Both phases share this exact transport.
    """
    def __init__(self,e,scope,consent,signer,*,native_host,installer,rollback:RollbackEnrollment):
        need(type(native_host) is NativeHostChannel and type(installer) is InstallerEnrollment and
             type(rollback) is RollbackEnrollment and is_digest(rollback.current_ledger_sha256) and
             rollback.phase in ('CONSUME','SETTLE'))
        installer.worker_arguments(scope)
        self._rollback_binding=parse(installer.original_binding_bytes)
        need(self._rollback_binding['action'] in ('install','update'))
        self._rollback_files=tuple(d for _,d in installer.release_files)
        self._rollback_forward=parse(rollback.forward_record)
        f=self._rollback_forward
        need(exact(f,'state ticketSha256 principal sessionBinding reservationBinding reservationNonce consentSpkiSha256 signerSpkiSha256 issuanceNonce issuanceConsentSha256 expiresMs consumptionNonce consumptionConsentSha256 consumptionBinding'.split()) and
             f['state']=='CONSUMED' and all(is_digest(f[k]) for k in f if k not in ('state','expiresMs')) and
             type(f['expiresMs']) is int and f['expiresMs']>0 and f['principal']==e.device_principal and
             f['consentSpkiSha256']==consent.spki_sha256 and f['signerSpkiSha256']==signer.spki_sha256 and
             len({scope['operationNonce'],f['reservationNonce'],f['issuanceNonce'],f['consumptionNonce']})==4 and
             len({rollback.writer.spki_sha256,e.witness_spki_sha256,consent.spki_sha256,signer.spki_sha256})==4)
        av=signed_value(rollback.forward_archive,rollback.writer)
        want={'domain':'nexowire.provider.original-ordinary-terminal.v1','decision':'ORIGINAL_TERMINAL_EVIDENCE',
            'tenantId':scope['tenantId'],'authorityId':scope['authorityId'],'storeId':scope['storeId'],
            'scopeSha256':digest(scope),'reservationSha256':digest(scope),'operationNonce':scope['operationNonce'],
            'intentSha256':scope['intentSha256'],'originalBootId':scope['bootId'],'fileIdentitySha256':scope['fileIdentitySha256'],
            'outcome':'APPLIED','effectConsumptionSha256':sha(rollback.forward_record)}
        need(exact(av,set(want)|{'evidenceSha256','issuedMs'}) and all(av[k]==v for k,v in want.items()) and
             is_digest(av['evidenceSha256']) and type(av['issuedMs']) is int and 0<av['issuedMs']<=utc())
        self._rollback_enrollment=rollback
        self._rollback_record=None
        if rollback.phase=='CONSUME':
            need(rollback.rollback_record is None and rollback.rollback_outcome is None and rollback.rollback_terminal is None)
        else:
            c=parse(rollback.rollback_record);self._rollback_record=c
            common={'purpose':ROLLBACK_PURPOSE,'originalBinding':self._rollback_binding,
                'releaseFileSha256':list(self._rollback_files),'reservationSha256':digest(scope),
                'forwardConsumptionSha256':sha(rollback.forward_record),'forwardTerminalEvidenceSha256':sha(rollback.forward_archive),
                'principal':e.device_principal,'consentSpkiSha256':consent.spki_sha256,'signerSpkiSha256':signer.spki_sha256}
            hashes={'currentLedgerEvidenceSha256','sessionBinding','liveBinding','heldArtifactsSha256','requestSha256',
                'consumptionNonce','consentSha256','nativeEvidenceSha256','fenceSha256'}
            need(exact(c,set(common)|hashes) and all(c[k]==v for k,v in common.items()) and all(is_digest(c[k]) for k in hashes) and
                c['sessionBinding']!=f['sessionBinding'] and sha(rollback.rollback_record)!=sha(rollback.forward_record) and
                c['consumptionNonce'] not in (scope['operationNonce'],f['reservationNonce'],f['issuanceNonce'],f['consumptionNonce']) and
                rollback.rollback_outcome in ('APPLIED','NO_EFFECT'))
            tv=signed_value(rollback.rollback_terminal,rollback.writer)
            want={'domain':'nexowire.provider.installer-rollback-terminal.v1','decision':'ORIGINAL_ROLLBACK_TERMINAL_EVIDENCE',
                'purpose':ROLLBACK_PURPOSE,'reservationSha256':digest(scope),'attemptId':scope['operationId'],
                'scopeSha256':digest(scope),'operationNonce':scope['operationNonce'],'intentSha256':scope['intentSha256'],
                'forwardConsumptionSha256':sha(rollback.forward_record),'rollbackConsumptionSha256':sha(rollback.rollback_record),
                'rollbackInventorySha256':self._rollback_files[11],'currentLedgerEvidenceSha256':rollback.current_ledger_sha256,
                'outcome':rollback.rollback_outcome}
            need(exact(tv,set(want)|{'evidenceSha256','issuedMs'}) and all(tv[k]==v for k,v in want.items()) and
                 is_digest(tv['evidenceSha256']) and type(tv['issuedMs']) is int and 0<tv['issuedMs']<=utc())
        super().__init__(e,scope,consent,signer,native_host=native_host,installer=installer,rollback=rollback)
        try:need(self.session_binding!=f['sessionBinding'] and is_digest(self.native.held_artifacts_sha256) and
                 (self._rollback_record is None or self.session_binding!=self._rollback_record['sessionBinding']))
        except BaseException:self.cancel();raise
    def _validate(self,q,principal):
        need(exact(q,'domain action authorityId storeId nonce payload'.split()) and
             q['domain']==DOMAIN and q['action']==(SETTLE_ROLLBACK if self._rollback_enrollment.phase=='SETTLE' else CONSUME_ROLLBACK) and principal==self.e.device_principal and
             is_digest(q['nonce']) and q['nonce'] not in (self.scope['operationNonce'],self._rollback_forward['reservationNonce'],
                self._rollback_forward['issuanceNonce'],self._rollback_forward['consumptionNonce']) and
             all(q[k]==self.scope[k] for k in ('authorityId','storeId')))
        p=q['payload'];r=self._rollback_enrollment
        want={'scope':self.scope,'reservationSha256':self.scope_sha,'purpose':ROLLBACK_PURPOSE,
            'originalBinding':self._rollback_binding,'releaseFileSha256':list(self._rollback_files),
            'forwardConsumptionSha256':sha(r.forward_record),'forwardTerminalEvidenceSha256':sha(r.forward_archive),
            'currentLedgerEvidenceSha256':r.current_ledger_sha256}
        if r.phase=='SETTLE':
            need(q['nonce']!=self._rollback_record['consumptionNonce'])
            want.update(rollbackConsumptionSha256=sha(r.rollback_record),rollbackOutcome=r.rollback_outcome,
                        rollbackTerminalEvidenceSha256=sha(r.rollback_terminal))
        need(exact(p,set(want)|{'operatorEvidence'}) and all(p[k]==v for k,v in want.items()) and
             32<=len(unb64(p['operatorEvidence']))<=8192)
    def _expected_state(self,q):return 'HELD'
    def _begin(self,q,request_sha,principal):
        settle=q['action']==SETTLE_ROLLBACK
        self.stages=tuple(s for s in EFFECT_STAGES if s not in ('BEFORE_EFFECT_SIGN','AFTER_EFFECT_SIGN')) if settle else EFFECT_STAGES
        self._rollback_command='ROLLBACK_SETTLE_' if settle else 'ROLLBACK_'
        self.native.command(self._rollback_command+'BEGIN '+request_sha+' '+principal)
    def _stage_rpc(self,request_sha,principal):
        self.native.command(self._rollback_command+'STAGE '+str(self.stage)+' '+request_sha+' '+principal)
    def _end_rpc(self,request_sha,principal):
        self.native.command(self._rollback_command+'END '+request_sha+' '+principal)
    def observe(self,message,peer):
        with self.lock:
            result=super().observe(message,peer)
            return {**result,'releaseSetSha256':self._rollback_binding['releaseSetSha256'],
                'heldArtifactsSha256':self.native.held_artifacts_sha256,
                'ledgerEvidenceSha256':self._rollback_enrollment.current_ledger_sha256}
    def _result(self,q,result):
        if self._rollback_enrollment.phase=='SETTLE':
            p=q['payload']
            need(result=={'status':'SETTLED','reservationSha256':self.scope_sha,'purpose':ROLLBACK_PURPOSE,
                'effectAuthorized':False,'rollbackState':'SETTLED',
                **{k:p[k] for k in ('rollbackConsumptionSha256','rollbackOutcome','rollbackTerminalEvidenceSha256')}})
            return 'SETTLED'
        need(exact(result,'status reservationSha256 purpose effectAuthorized grant'.split()) and
             result['status']=='ROLLBACK_CONSUMED_ONCE_UNKNOWN' and result['reservationSha256']==self.scope_sha and
             result['purpose']==ROLLBACK_PURPOSE and result['effectAuthorized'] is True)
        g=signed_value(canonical(result['grant']),self.signer);p=q['payload'];v=self.scope
        common={'purpose':ROLLBACK_PURPOSE,'reservationSha256':self.scope_sha,'principal':self.e.device_principal,
            'sessionBinding':self.session_binding,'liveBinding':self.binding,'consumptionNonce':q['nonce'],'requestSha256':digest(q)}
        want={**common,'domain':'nexowire.provider.installer-rollback-consumed.v1','scopeSha256':self.scope_sha,
            'attemptId':v['operationId'],'operationNonce':v['operationNonce'],'intentSha256':v['intentSha256'],
            'fileIdentitySha256':v['fileIdentitySha256'],'registrationSha256':v['registrationSha256'],
            'rollbackInventorySha256':self._rollback_files[11],'rollbackArchiveSha256':self._rollback_files[8]}
        need(exact(g,set(want)|{'rollbackConsumptionSha256','consumption','checkpoint','issuedMs','expiresMs'}) and
             all(g[k]==z for k,z in want.items()))
        c=g['consumption']
        record={**common,**{k:p[k] for k in ('originalBinding','releaseFileSha256','forwardConsumptionSha256',
            'forwardTerminalEvidenceSha256','currentLedgerEvidenceSha256')},
            'heldArtifactsSha256':self.native.held_artifacts_sha256,'consentSpkiSha256':self.consent.spki_sha256,
            'signerSpkiSha256':self.signer.spki_sha256}
        need(exact(c,set(record)|{'consentSha256','nativeEvidenceSha256','fenceSha256'}) and
             all(c[k]==z for k,z in record.items()) and all(is_digest(c[k]) for k in ('consentSha256','nativeEvidenceSha256','fenceSha256')) and
             g['rollbackConsumptionSha256']==digest(c))
        cp=g['checkpoint'];i,e=g['issuedMs'],g['expiresMs'];now=utc();mono=time.monotonic()
        need(exact(cp,['sequence','hash']) and type(cp['sequence']) is str and re.fullmatch(r'0|[1-9][0-9]*',cp['sequence']) and
             is_digest(cp['hash']) and type(i) is int and type(e) is int and i<=now<e and 0<e-i<=2000 and
             self._submit_started is not None and mono-self._submit_started<2.2)
        self._slot=(canonical(q),g['rollbackConsumptionSha256'],e,mono+(e-now)/1000)
        return 'CONSUMED'
    def _observed_rpc(self,q,expires,receipt):
        need(self._pipe_owner is not None)
        if self._rollback_enrollment.phase=='SETTLE':
            need(self._slot is None and not self._pipe_ack)
            self.native.command('ROLLBACK_SETTLE_OBSERVED '+digest(q)+' '+self.e.device_principal+' '+sha(receipt))
            return
        need(self._slot is not None)
        self._delivery_receipt=sha(receipt)
        self.native.command('ROLLBACK_OBSERVED '+digest(q)+' '+self.e.device_principal+' '+self._delivery_receipt)
        raw,consumed,e,deadline=self._slot;now=utc();mono=time.monotonic()
        need(now<min(e,expires) and mono<deadline)
        self._slot=(raw,consumed,min(e,expires),min(deadline,mono+(expires-now)/1000))
    def _take_verified_consumption(self,raw):
        # The forward consumer is deliberately not available here.
        self.cancel();raise CustodyDenied('ROLLBACK_REQUIRES_DISTINCT_SLOT')
    def _take_verified_rollback(self,raw):
        with self.lock:
            try:
                need(self._rollback_enrollment.phase=='CONSUME' and self.state=='CONSUMED' and self._slot is not None and self._pipe_owner is not None and
                     self._pipe_ack and not self._pipe_owner._stopped.is_set() and is_digest(self._delivery_receipt))
                expected,consumed,expires,deadline=self._slot;self._slot=None
                need(expected==raw and utc()<expires and time.monotonic()<deadline)
                self.native.command('ROLLBACK_TAKE_DELIVERED '+sha(raw)+' '+self.e.device_principal+' '+self._delivery_receipt)
                need(utc()<expires and time.monotonic()<deadline and not self._pipe_owner._stopped.is_set())
                self.state='ROLLBACK_TAKEN'
                return consumed
            except BaseException:self._abort();raise


PIPE_DOMAIN='nexowire.native-supervisor.effect-pipe.v1'
class PrivateEffectExchange:
    """Private inherited anonymous pipes for the exact AI02 client.
    Requests and original signed replies are canonical JSON + LF, <= MAX.
    RESERVE -> ISSUE -> CONSUME; no public endpoint, no TAKE command.
    After verifying the final reply, child sends one exact delivery ACK.
    ACK is not authorization: it only unlocks the already verified private
    slot for the same protected host's fixed product action.
    Process/image provenance and action binding remain the host's duty.
    """
    def __init__(self,supervisor:EffectSupervisor,endpoint,tls,server_pin,read_fd,write_fd):
        need(type(supervisor) in (EffectSupervisor,InstallerRollbackSupervisor) and type(read_fd) is int and
             type(write_fd) is int and read_fd!=write_fd and
             stat.S_ISFIFO(os.fstat(read_fd).st_mode) and stat.S_ISFIFO(os.fstat(write_fd).st_mode) and
             not os.get_inheritable(read_fd) and not os.get_inheritable(write_fd))
        if os.name=='nt':
            import msvcrt
            msvcrt.setmode(read_fd,os.O_BINARY);msvcrt.setmode(write_fd,os.O_BINARY)
        self.supervisor=supervisor;self.endpoint=endpoint;self.tls=tls;self.server_pin=server_pin
        self.read_fd=read_fd;self.write_fd=write_fd
        self._lock=threading.Lock();self._stopped=threading.Event()
        self._messages=queue.Queue(maxsize=1);self._state='IDLE';self._started=False
        with supervisor.lock:
            need(supervisor._pipe_owner is None and supervisor.state=='HELD')
            supervisor._pipe_owner=self
    def cancel(self):
        self._stopped.set()
        with self._lock:self._state='UNKNOWN'
        self.supervisor.cancel()
    def _read_frames(self):
        buf=bytearray()
        try:
            while not self._stopped.is_set():
                chunk=os.read(self.read_fd,4096)
                if not chunk:raise CustodyDenied('PRIVATE_EFFECT_PIPE_LOST')
                buf.extend(chunk)
                need(len(buf)<=MAX+1 and buf.count(b'\n')<=1)
                if b'\n' not in buf:continue
                need(buf[-1]==10 and len(buf)>1)
                raw=bytes(buf[:-1]);buf.clear();q=parse(raw)
                with self._lock:
                    need(not self._stopped.is_set())
                    if self._state=='ACK_WAIT':
                        need(exact(q,['domain','command','requestSha256','receiptSha256']) and
                             q['domain']==PIPE_DOMAIN and q['command']=='ACK_CONSUMPTION' and
                             is_digest(q['requestSha256']) and is_digest(q['receiptSha256']))
                        self._state='ACK_IN_FLIGHT'
                    else:
                        need(self._state=='IDLE' and q.get('action') in (((SETTLE_ROLLBACK,) if self.supervisor._rollback_enrollment.phase=='SETTLE' else (CONSUME_ROLLBACK,)) if type(self.supervisor) is InstallerRollbackSupervisor else (RESERVE,ISSUE_EFFECT,CONSUME_EFFECT)))
                        self._state='IN_FLIGHT'
                    self._messages.put_nowait(raw)
        except BaseException:self.cancel()
    def _write_frame(self,raw):
        # Duplicate the descriptor for the bounded writer, preventing reuse
        # of a closed fd if the child stops reading. Host closes peer ends.
        done=queue.Queue(maxsize=1);fd=os.dup(self.write_fd)
        def send():
            try:
                data=memoryview(raw+b'\n')
                while data:
                    n=os.write(fd,data);need(n>0);data=data[n:]
                done.put_nowait(True)
            except BaseException:done.put_nowait(False)
            finally:os.close(fd)
        threading.Thread(target=send,daemon=True).start()
        need(done.get(timeout=2.5) and not self._stopped.is_set())
    def _accept_delivery(self,raw,receipt):
        # Exact ACK, only after the original response frame was written.
        remaining=self.supervisor._slot
        need(remaining is not None)
        deadline=remaining[3]
        wait=min(2.5,deadline-time.monotonic());need(wait>0)
        ack=parse(self._messages.get(timeout=wait))
        need(ack=={'domain':PIPE_DOMAIN,'command':'ACK_CONSUMPTION',
                    'requestSha256':sha(raw),'receiptSha256':sha(receipt)})
        with self.supervisor.lock:
            need(not self._stopped.is_set() and self.supervisor.state=='CONSUMED' and
                 self.supervisor._slot==remaining and self.supervisor._pipe_owner is self and
                 utc()<remaining[2] and time.monotonic()<deadline)
            need(self.supervisor._delivery_receipt==sha(receipt))
            command='ROLLBACK_DELIVERY' if type(self.supervisor) is InstallerRollbackSupervisor else 'EFFECT_DELIVERY'
            self.supervisor.native.command(command+' '+sha(raw)+' '+self.supervisor.e.device_principal+' '+sha(receipt))
            need(not self._stopped.is_set() and utc()<remaining[2] and time.monotonic()<deadline)
            self.supervisor._pipe_ack=True
        with self._lock:
            need(self._state=='ACK_IN_FLIGHT' and not self._stopped.is_set())
            self._state='FINAL'
    def serve(self):
        """No effect execution. EOF, cancellation, malformed/replayed input
        or undelivered receipt invalidates the slot and underlying worker.
        A final ACK never returns a transferable permit to the child.
        """
        with self._lock:
            need(not self._started and not self._stopped.is_set());self._started=True
        threading.Thread(target=self._read_frames,daemon=True).start()
        try:
            while not self._stopped.is_set():
                try:raw=self._messages.get(timeout=.1)
                except queue.Empty:continue
                need(not self._stopped.is_set())
                receipt=self.supervisor.submit_exact(self.endpoint,self.tls,self.server_pin,raw)
                action=parse(raw)['action'];final=action in (CONSUME_EFFECT,CONSUME_ROLLBACK)
                settlement=action==SETTLE_ROLLBACK
                with self._lock:
                    need(self._state=='IN_FLIGHT' and not self._stopped.is_set())
                    # Accept the next frame only after a signed response is
                    # available, dispatch only after the frame was delivered.
                    self._state='ACK_WAIT' if final else 'FINAL' if settlement else 'IDLE'
                self._write_frame(receipt)
                if final:
                    self._accept_delivery(raw,receipt)
                    self._stopped.wait()
                elif settlement:
                    # One status response, no ACK or TAKE. Keep custody until
                    # owner closes or peer cancellation. Never re-dispatch.
                    self._stopped.wait()
        except BaseException:self.cancel()
        finally:self.cancel()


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
            need(self.path==self.server.supervisor.observer_path and self.headers.get('Content-Type')=='application/json' and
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
                need(canonical(request)==raw and self.stage<len(stages) and stage==stages[self.stage])
                need(owner._call(request,principal,'STAGE',stage)==binding);self.stage+=1
        guard=Guard()
        yield guard
        need(guard.stage==len(stages) and self._call(q,principal,'END',None)==binding)
