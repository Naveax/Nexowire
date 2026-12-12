"""Actual private OS pipes, TLS1.3 mutual authentication and signed status.
Disposable provider/worker fixture, not PG or operator authority."""
import base64
import contextlib
import datetime as dt
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import queue
import ssl
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('nx_host_composition',
    ROOT/'src/security/protected-supervisor-host-composition.py')
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
t = mod.transport
checks = 0

def check(ok, name):
    global checks
    if not ok:
        raise AssertionError(name)
    checks += 1
    print('NX_TRANSPORT_COMPOSE_PASS', name, flush=True)

def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()

def signer_pin(key):
    p = key.public_key()
    return t.SignerPin(p.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
        t.sha(p.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)))

def certs(root):
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'NX disposable CA')])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(ca_key,hashes.SHA256()))
    (root/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    result = {}
    for name,server in [('observer',True),('provider',True),('device',False),('operator',False)]:
        key = ec.generate_private_key(ec.SECP256R1())
        c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
            .sign(ca_key,hashes.SHA256()))
        pem=root/(name+'.pem');pk=root/(name+'.key')
        pem.write_bytes(c.public_bytes(serialization.Encoding.PEM))
        pk.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(str(root/'ca.pem'));ctx.load_cert_chain(str(pem),str(pk))
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        result[name]=(ctx,t.sha(c.public_bytes(serialization.Encoding.DER)),
            t.sha(c.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)))
    return result

def post(port,ctx,pin,path,raw):
    with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=3)) as con:
        con.connect()
        assert con.sock.version()=='TLSv1.3' and t.spki(con.sock.getpeercert(binary_form=True))==pin
        con.request('POST',path,body=raw,headers={'Content-Type':'application/json','Connection':'close'})
        r=con.getresponse()
        return r.status,r.read()

def run(root):
    cs=certs(root)
    witness=ed25519.Ed25519PrivateKey.generate()
    wp=signer_pin(witness);cp=signer_pin(ed25519.Ed25519PrivateKey.generate());sp=signer_pin(ed25519.Ed25519PrivateKey.generate())
    scope={k:'fixture' for k in t.SCOPE_FIELDS}
    scope.update(writer='MANUAL',operationNonce='1'*64,intentSha256='2'*64,
                 registrationSha256='3'*64,fileIdentitySha256='4'*64,head={'sequence':'1','hash':'5'*64})
    stable={k:v for k,v in scope.items() if k not in {'writer','operationId','operationNonce','intentSha256','head'}}
    e=t.Enrollment(root/'unused-descriptor','6'*64,'1'*16,'2'*32,t.canonical(stable),
        cs['device'][1],cs['operator'][1],root/'unused-worker','7'*64,wp.pem,wp.spki_sha256)
    worker_read,host_write=os.pipe()
    host_read,worker_write=os.pipe()
    product_read,product_write=os.pipe()
    result_read,result_write=os.pipe()
    commands=[];received=[];errors=queue.Queue()
    hello=' '.join(['HELD_STATUS_ONLY',str(t.ROLES.index(scope['writer'])+1),t.digest(scope),
        scope['operationNonce'],scope['intentSha256'],scope['registrationSha256'],
        e.descriptor_sha256,e.worker_sha256,'NONE','1234'])+'\n'
    os.write(worker_write,hello.encode('ascii'))
    def worker():
        try:
            with os.fdopen(worker_read,'rb',buffering=0) as f:
                while True:
                    line=f.readline()
                    if not line:break
                    commands.append(line.rstrip(b'\r\n').decode('ascii'))
                    os.write(worker_write,b'MATCHED_STATUS_ONLY\n')
        except BaseException as ex:errors.put(ex)
        finally:os.close(worker_write)
    wt=threading.Thread(target=worker,daemon=True);wt.start()
    comp=None;observer_port=None;receipt_bytes=[]
    class Provider(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*args):pass
        def do_POST(self):
            try:
                assert self.connection.version()=='TLSv1.3'
                assert t.sha(self.connection.getpeercert(binary_form=True))==cs['device'][1]
                assert self.path=='/v1/lifecycle/ordinary-writer'
                raw=self.rfile.read(int(self.headers['Content-Length']));q=t.parse(raw)
                assert q['action']==t.RESERVE and q['payload']['scope']==scope
                binding=None
                for i,(command,stage) in enumerate([('BEGIN',None)]+[('STAGE',s) for s in t.STAGES]+[('END',None)]):
                    message={'domain':t.EFFECT_DOMAIN,'command':command,'request':q,
                        'principal':cs['device'][1],'stage':stage,'observerNonce':format(i+1,'064x')}
                    status,body=post(observer_port,cs['operator'][0],cs['observer'][2],t.EFFECT_PATH,t.canonical(message))
                    assert status==200,body
                    v=t.parse(body)
                    assert v['effectAuthorized'] is False and v['requestSha256']==t.digest(q)
                    if binding is None:binding=v['binding']
                    assert binding==v['binding']
                    received.append(command)
                now=t.utc()
                value={k:q[k] for k in ('domain','action','authorityId','storeId','nonce')}
                value.update(requestSha256=t.digest(q),issuedMs=now,expiresMs=now+1900,
                    result={'status':'PENDING','reservationSha256':t.digest(scope),'effectAuthorized':False})
                payload=t.canonical(value)
                body=t.canonical({'payload':b64(payload),'signature':b64(witness.sign(payload))})
                receipt_bytes.append(body);status=200
            except BaseException as ex:
                errors.put(ex);body=b'{}';status=500
            self.send_response(status);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)));self.send_header('Connection','close')
            self.end_headers();self.wfile.write(body);self.close_connection=True
    provider=ThreadingHTTPServer(('127.0.0.1',0),Provider)
    provider.daemon_threads=True
    provider.socket=cs['provider'][0].wrap_socket(provider.socket,server_side=True)
    pt=threading.Thread(target=provider.serve_forever,kwargs={'poll_interval':.05},daemon=True);pt.start()
    endpoint=f'https://127.0.0.1:{provider.server_port}/v1/lifecycle/ordinary-writer'
    args=(e,scope,cp,sp,t.NativeHostChannel(host_read,host_write))
    def build(rd,wr,pin):
        return mod.HostEffectComposition(*args,rd,wr,('127.0.0.1',0),cs['observer'][0],
             endpoint,cs['device'][0],pin)
    try:
        try:build(host_read,result_write,cs['provider'][2])
        except t.CustodyDenied:check(True,'alias_descriptor_rejected_before_transfer')
        else:raise AssertionError('alias accepted')
        try:build(product_read,result_write,wp.spki_sha256)
        except t.CustodyDenied:check(True,'provider_signer_pin_separation')
        else:raise AssertionError('pin alias accepted')
        comp=build(product_read,result_write,cs['provider'][2])
        check(type(comp.supervisor.native) is t.HostNativeWorker,'existing_native_host_worker_not_subprocess')
        check(type(comp.exchange) is t.PrivateEffectExchange and type(comp.observer) is t.CustodyServer,
              'existing_private_exchange_and_observer_composed')
        observer_port=comp.observer.server_port
        outcome=queue.Queue()
        def serve():
            try:outcome.put(comp.serve())
            except BaseException as ex:errors.put(ex)
        st=threading.Thread(target=serve,daemon=True);st.start()
        q={'domain':t.DOMAIN,'action':t.RESERVE,'authorityId':scope['authorityId'],
           'storeId':scope['storeId'],'nonce':'8'*64,'payload':{'scope':scope}}
        # A valid CA-issued but wrong peer is denied without poisoning owner.
        status,_=post(observer_port,cs['device'][0],cs['observer'][2],t.EFFECT_PATH,t.canonical({}))
        check(status==403 and comp.supervisor.state=='HELD','actual_mtls_wrong_principal_denied')
        os.write(product_write,t.canonical(q)+b'\n')
        results=queue.Queue()
        def read():
            with os.fdopen(result_read,'rb',buffering=0) as f:results.put(f.readline())
        threading.Thread(target=read,daemon=True).start()
        raw=results.get(timeout=15).rstrip(b'\r\n')
        if not errors.empty():raise errors.get()
        check(len(receipt_bytes)==1 and raw==receipt_bytes[0],'exact_signed_response_over_existing_private_pipe')
        value=t.signed_value(raw,wp)
        check(value['result']['effectAuthorized'] is False and comp.supervisor.state=='PENDING',
              'authenticated_reservation_status_not_effect')
        check(received==['BEGIN']+['STAGE']*len(t.STAGES)+['END'] and commands[-1]=='OBSERVED',
              'actual_mtls_observer_and_native_command_sequence')
        os.close(product_write);product_write=None
        end=outcome.get(timeout=10)
        check(end=={'status':'TRANSPORT_CLOSED_UNKNOWN','effectAuthorized':False,'settlementAuthorized':False}
              and comp.supervisor.state=='UNKNOWN','peer_eof_invalidates_without_settlement')
        try:comp.serve()
        except t.CustodyDenied:check(True,'one_shot_composition_replay_denied')
        else:raise AssertionError('replay accepted')
        if not errors.empty():raise errors.get()
        st.join(2);wt.join(2)
    finally:
        if product_write is not None:os.close(product_write)
        if comp is not None:comp.cancel()
        provider.shutdown();provider.server_close();pt.join(2)
        for fd in (product_read,result_write):
            try:os.close(fd)
            except OSError:pass

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:run(Path(tmp))
    print('NX_TRANSPORT_COMPOSE_TOTAL',checks,flush=True)
    raise SystemExit(0 if checks==10 else 2)
