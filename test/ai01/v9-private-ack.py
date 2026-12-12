"""V9 disposable Windows E2E. Independent Python provider holds its own
original process/Job and writer HANDLE, signs exact evidence only after
actual kernel correspondence. Separate Node ACK signer and native LAB host.
No SCM install, real provider DB or production NX_HOST_AUTHORITY_V1.
"""
import base64, ctypes as c, ctypes.wintypes as w, hashlib, json, os, subprocess, sys, tempfile, time, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption, load_pem_public_key

k=c.WinDLL('kernel32',use_last_error=True)
def api(name,ret,args):
    f=getattr(k,name);f.restype=ret;f.argtypes=args;return f
H=w.HANDLE;D=w.DWORD;B=w.BOOL
dup=api('DuplicateHandle',B,[H,H,H,c.POINTER(H),D,B,D])
current=api('GetCurrentProcess',H,[])
close=api('CloseHandle',B,[H])
jobcreate=api('CreateJobObjectW',H,[c.c_void_p,w.LPCWSTR])
assign=api('AssignProcessToJobObject',B,[H,H])
injob=api('IsProcessInJob',B,[H,H,c.POINTER(B)])
times=api('GetProcessTimes',B,[H,c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME)])
session=api('ProcessIdToSessionId',B,[D,c.POINTER(D)])
read=api('ReadFile',B,[H,c.c_void_p,D,c.POINTER(D),c.c_void_p])
seek=api('SetFilePointerEx',B,[H,c.c_longlong,c.c_void_p,D])
size=api('GetFileSizeEx',B,[H,c.POINTER(c.c_longlong)])
info=api('GetFileInformationByHandleEx',B,[H,c.c_int,c.c_void_p,D])
flags=api('GetHandleInformation',B,[H,c.POINTER(D)])
compare=c.WinDLL('kernelbase',use_last_error=True).CompareObjectHandles
compare.restype=B;compare.argtypes=[H,H]
class FileID(c.Structure):
    _fields_=[('volume',c.c_ulonglong),('identifier',c.c_ubyte*16)]
def check(x,name):
    if not x:raise RuntimeError(name+' Win32='+str(c.get_last_error()))
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf8')
def sha(x):return hashlib.sha256(x).hexdigest()
def b64(x):return base64.urlsafe_b64encode(x).rstrip(b'=').decode()
def envelope(value,key):
    raw=canon(value);return canon({'payload':b64(raw),'signature':b64(key.sign(raw))})
def public(key):return key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
def pin(key):return sha(key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
def send(proc,value):
    proc.stdin.write(json.dumps(value,separators=(',',':'))+'\n');proc.stdin.flush()
def rawsend(proc,value):
    proc.stdin.write(value+'\n');proc.stdin.flush()
def rawline(proc):
    x=proc.stdout.readline()
    if not x:raise RuntimeError('LAB_EOF pid='+str(proc.pid)+' exit='+str(proc.poll()))
    return x.rstrip('\r\n')
def line(proc):return json.loads(rawline(proc))
def duplicate(src,handle,dst):
    out=H();check(dup(src,handle,dst,c.byref(out),0,False,2),'duplicate');return out
def incarnation(proc):
    t=[w.FILETIME() for _ in range(4)];ss=D()
    check(times(int(proc._handle),*[c.byref(x) for x in t]) and session(proc.pid,c.byref(ss)),'incarnation')
    return ((t[0].dwHighDateTime<<32)|t[0].dwLowDateTime,ss.value)
def same_bytes(h,n,digest):
    z=c.c_longlong();check(size(h,c.byref(z)) and z.value==n,'provider extent')
    if not n:return b''
    buf=c.create_string_buffer(n);got=D()
    check(seek(h,0,None,0) and read(h,buf,n,c.byref(got),None) and got.value==n and sha(buf.raw)==digest,'provider exact bytes')
    return buf.raw

def run(root):
    addon=str(Path(sys.argv[1]).resolve());native=str(Path(sys.argv[2]).resolve());script=str(Path(sys.argv[3]).resolve());clock=str(Path(sys.argv[5]).resolve());clock_pin=sys.argv[6]
    check(sha(Path(clock).read_bytes())==clock_pin,'exact precise clock pin')
    procs=[];provider_original=None;j=jobcreate(None,None)
    check(j,'job')
    def spawn(cmd):
        p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=None,text=True,encoding='utf8',bufsize=1)
        procs.append(p);return p
    try:
        producer=spawn(['node','--import','tsx',script,'producer',clock,clock_pin])
        check(assign(j,int(producer._handle)),'assign original job')
        born,session_id=incarnation(producer)
        host=spawn([native])
        hp=duplicate(current(),int(producer._handle),int(host._handle))
        hj=duplicate(current(),j,int(host._handle))
        rawsend(host,f'{hp.value} {hj.value}')
        provider_key=Ed25519PrivateKey.generate();ack_key=Ed25519PrivateKey.generate()
        job_id=str(uuid.uuid4());request_id=str(uuid.uuid4());target=str(root/'target.bin')
        b={'ownerId':str(uuid.uuid4()),'projectId':'v9-lab','sourceDeviceId':str(uuid.uuid4()),'targetDeviceId':str(uuid.uuid4()),'id':job_id,
           'sourcePath':str(root/'source.bin'),'targetPath':target,'stagePath':target+'.nexowire-upload-'+job_id+'.part','sha256':sha(b''),'size':0}
        p={'kind':'publish','requestId':request_id,'sha256':b['sha256'],'epoch':1,'offset':0,'length':0,'dispatched':True}
        receipt={'jobId':job_id,'requestId':request_id,'epoch':1,'targetDeviceId':b['targetDeviceId'],'targetPath':target,'size':0,'sha256':b['sha256']}
        e={'operationSha256':sha(os.urandom(32)),'sessionBinding':sha(os.urandom(32)),'bindingSha256':sha(canon(b)),'intentSha256':sha(canon(p)),
           'signerPublicKeyPem':public(ack_key),'signerSpkiSha256':pin(ack_key)}
        rawsend(host,' '.join(e[k] for k in ('operationSha256','sessionBinding','bindingSha256','intentSha256')))
        parser=spawn([native,'--parse-only'])
        issuer=spawn(['node','--import','tsx',script,'issuer',clock,clock_pin])
        send(issuer,{'enrollment':{**e,'providerPublicKeyPem':public(provider_key),'providerSpkiSha256':pin(provider_key),
             'producerPid':producer.pid,'producerCreation100ns':str(born),'producerSession':session_id},
             'key':ack_key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()).decode()})
        check(line(issuer)=={'type':'ready'},'issuer ready before producer deadline')
        evidence_log={'enrollment':e,'providerPublicKeyPem':public(provider_key),'providerSpkiSha256':pin(provider_key),'steps':[]}
        send(producer,{'binding':b,'intent':p,'receipt':receipt,'enrollment':e,'file':str(root/(request_id+'.json')),'addon':addon})
        receipt_enrollment=line(producer);check(receipt_enrollment['type']=='receipt-enrollment','receipt signer enrollment')
        receipt_key=load_pem_public_key(receipt_enrollment['publicKeyPem'].encode());signed_receipt=receipt_enrollment['receipt']
        check({key:value for key,value in signed_receipt.items() if key!='proof'}==receipt,'receipt original scope')
        receipt_signing_bytes=canon(['nexowire.native-transfer.final.v1',b['ownerId'],b['projectId'],b['sourceDeviceId'],b['sourcePath'],b['targetDeviceId'],b['targetPath'],b['stagePath'],b['id'],b['size'],b['sha256'],receipt['jobId'],receipt['requestId'],receipt['epoch'],receipt['targetDeviceId'],receipt['targetPath'],receipt['size'],receipt['sha256']])
        receipt_key.verify(base64.urlsafe_b64decode(signed_receipt['proof']+'=='),receipt_signing_bytes)
        check(sha(receipt_key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) not in (pin(provider_key),pin(ack_key)),'independent receipt signer')
        evidence_log['receiptSignerPublicKeyPem']=receipt_enrollment['publicKeyPem'];evidence_log['binding']=b;evidence_log['intent']=p;evidence_log['receipt']=signed_receipt
        original_identity=None;adopted=None
        for step in ('CAPTURE','ADOPT','FINISH'):
            req=line(producer);check(req['type']=='request','producer request')
            raw=base64.b64decode(req['raw'],validate=True);q=json.loads(raw);identity=q['producer']
            check(raw==canon(q) and q['step']==step and q['operationSha256']==e['operationSha256'] and q['sessionBinding']==e['sessionBinding'] and q['bindingSha256']==e['bindingSha256'] and q['intentSha256']==e['intentSha256'],'provider operation')
            if step=='CAPTURE':
                rawsend(parser,raw.decode('ascii'));check(rawline(parser)=='PARSED '+sha(raw)+' UNBOUND_DENIED','native canonical digest')
                print('NX09_PASS native_parser_exact_canonical_digest',flush=True)
                print('NX09_PASS native_wire_unbound_dispatch_denied',flush=True)
                cases=[
                    ('whitespace',b' '+raw),
                    ('duplicate_key',raw.replace(b'"step":"CAPTURE"',b'"step":"CAPTURE","step":"CAPTURE"')),
                    ('extra_field',raw[:-1]+b',"unexpected":true}'),
                    ('wrong_version',raw.replace(b'original-receipt.v1',b'original-receipt.v2')),
                    ('leading_zero',raw.replace(b'"receiptBytes":0',b'"receiptBytes":00')),
                    ('overflow_handle',canon({**q,'producer':{**identity,'handle':'18446744073709551616'}})),
                    ('overflow_pid',canon({**q,'producer':{**identity,'pid':4294967296}})),
                    ('oversize',canon({**q,'step':'ADOPT','receiptBytes':8193,'receiptBytesSha256':'a'*64})),
                    ('zero_nonce',canon({**q,'nonce':'0'*64})),
                    ('capture_nonzero_bytes',canon({**q,'receiptBytes':1,'receiptBytesSha256':'a'*64})),
                    ('trailing_bytes',raw+b'x')
                ]
                for name,bad in cases:
                    rawsend(parser,bad.decode('ascii'));check(rawline(parser)=='DENIED','native parser '+name)
                    print('NX09_PASS native_parser_'+name,flush=True)
                parser.stdin.close();check(parser.wait(timeout=10)==0,'native parser exit')
            send(issuer,req);ask=line(issuer)
            check(ask['type']=='evidence' and base64.b64decode(ask['raw'],validate=True)==raw,'exact provider challenge')
            member=B();check(incarnation(producer)==(born,session_id) and identity['pid']==producer.pid and int(identity['creation100ns'])==born and identity['session']==session_id and injob(int(producer._handle),j,c.byref(member)) and member.value,'provider original process/job')
            slot=duplicate(int(producer._handle),int(identity['handle']),current())
            try:
                fid=FileID();f=D()
                check(info(slot,18,c.byref(fid),c.sizeof(fid)) and flags(slot,c.byref(f)) and not f.value&1 and int(identity['volumeSerial'])==fid.volume and bytes(fid.identifier).hex()==identity['fileId'],'provider original file identity')
                if step=='CAPTURE':
                    check(q['receiptBytes']==0,'empty capture');provider_original=slot;slot=None;original_identity=identity
                else:
                    check(identity==original_identity and compare(provider_original,slot),'provider same original object')
                actual=same_bytes(provider_original,q['receiptBytes'],q['receiptBytesSha256'])
                if step!='CAPTURE':
                    expected=json.dumps(signed_receipt,separators=(',',':'),ensure_ascii=False).encode('utf8')
                    check(actual==expected and json.loads(actual)==signed_receipt,'provider independently verified signed receipt bytes')
                if step=='ADOPT':adopted=(q['receiptBytes'],q['receiptBytesSha256'])
                if step=='FINISH':check(adopted==(q['receiptBytes'],q['receiptBytesSha256']),'provider finish same receipt')
            finally:
                if slot:close(slot)
            terminal=None;terminal_raw=None
            if step=='FINISH':
                # Independent disposable terminal proof bytes. This models
                # the provider continuation, NOT actual PG settlement.
                terminal_raw=envelope({'domain':'nexowire.lab.original-terminal.v1','operationSha256':q['operationSha256'],
                      'requestSha256':sha(raw),'receiptBytesSha256':q['receiptBytesSha256'],'producerSha256':sha(canon(identity))},provider_key)
                terminal=sha(terminal_raw)
            now=time.time_ns()//1_000_000
            proof=envelope({'domain':'nexowire.transfer.original-custody-evidence.v1','step':step,'operationSha256':q['operationSha256'],
                'sessionBinding':q['sessionBinding'],'requestSha256':sha(raw),'challenge':ask['challenge'],'producerSha256':sha(canon(identity)),
                'receiptBytes':q['receiptBytes'],'receiptBytesSha256':q['receiptBytesSha256'],'issuedMs':now,'expiresMs':now+1400,
                'terminalProofSha256':terminal,'effectAuthorized':False,'releaseAuthorized':False,'status':'ORIGINAL_CUSTODY_EVIDENCE'},provider_key)
            send(issuer,{'raw':base64.b64encode(proof).decode()})
            dispatch=line(issuer)
            check(dispatch['type']=='dispatch' and dispatch['q']==q and dispatch['requestSha256']==sha(raw) and dispatch['terminalProofSha256']==terminal,'verified provider before native dispatch')
            rawsend(host,raw.decode('ascii'));rawsend(host,terminal or '0'*64)
            check(rawline(host)=='LOCAL_CUSTODY_STATUS_ONLY '+sha(raw),'native original correspondence')
            send(issuer,{'status':'LOCAL_CUSTODY_STATUS_ONLY','requestSha256':sha(raw)})
            ack=line(issuer);check(ack['type']=='ack','issuer ACK')
            evidence_log['steps'].append({'request':req['raw'],'providerProof':base64.b64encode(proof).decode(),'ack':ack['raw'],
                'terminalProof':base64.b64encode(terminal_raw).decode() if terminal_raw else None,'challenge':ask['challenge']})
            send(producer,ack)
            print('NX09_PASS actual_addon_native_provider_'+step.lower(),flush=True)
        result=line(producer);check(result['type']=='finished' and (result['bytes'],result['sha'])==adopted and result['barriers']==1,'authenticated finish closes original addon')
        check(producer.wait(timeout=10)==0 and issuer.wait(timeout=10)==0,'producer/issuer exit')
        print('NX09_PASS authenticated_finish_actual_addon_close',flush=True)
        print('NX09_PASS actual_receipt_store_separate_signer_and_barrier',flush=True)
        same_bytes(provider_original,*adopted)
        time.sleep(.1);rawsend(host,'DRAIN');check(rawline(host)=='LAB_DRAIN_AND_RETAINED_BYTES' and host.wait(timeout=10)==0,'native retained bytes after producer drain')
        print('NX09_PASS independent_provider_and_native_retain_after_drain',flush=True)
        Path(sys.argv[4]).write_bytes(canon(evidence_log))
    finally:
        for proc in procs:
            if proc.poll() is None:proc.kill();proc.wait(timeout=10)
            if proc.stdin:proc.stdin.close()
            if proc.stdout:proc.stdout.close()
        if provider_original:close(provider_original)
        close(j)
with tempfile.TemporaryDirectory(prefix='nx09-lab-') as root:run(Path(root))
print('NX09_E2E_TOTAL 19',flush=True)
