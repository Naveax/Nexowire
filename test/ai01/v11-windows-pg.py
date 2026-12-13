"""V11 isolated Windows original HANDLE + exact AI03 V11 PostgreSQL chain. No SCM admission or production enrollment."""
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


precise=api('GetSystemTimePreciseAsFileTime',None,[c.POINTER(w.FILETIME)])
def now_ms():
    t=w.FILETIME();precise(c.byref(t))
    return (((t.dwHighDateTime<<32)|t.dwLowDateTime)-116444736000000000)//10000

def run(root,scenario):
    addon=str(Path(sys.argv[1]).resolve());native=str(Path(sys.argv[2]).resolve());script=str(Path(sys.argv[3]).resolve())
    clock=str(Path(sys.argv[5]).resolve());clock_pin=sys.argv[6]
    pgroot=str(Path(sys.argv[7]).resolve());primary=int(sys.argv[8]);external=int(sys.argv[9])
    check(sha(Path(clock).read_bytes())==clock_pin,'precise clock pin')
    check(Path(pgroot,'fixture.marker').read_text().strip()=='NX11_DISPOSABLE_ONLY','disposable PG marker')
    procs=[];provider_original=None;j=jobcreate(None,None)
    check(j,'job')
    def spawn(cmd):
        p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=None,text=True,encoding='utf8',bufsize=1)
        procs.append(p);return p
    def node(mode):return spawn(['node','--import','tsx',script,mode,clock,clock_pin])
    try:
        producer=node('producer');check(assign(j,int(producer._handle)),'assign original job')
        born,session_id=incarnation(producer)
        host=spawn([native]);hp=duplicate(current(),int(producer._handle),int(host._handle));hj=duplicate(current(),j,int(host._handle))
        rawsend(host,f'{hp.value} {hj.value}')
        provider_key=Ed25519PrivateKey.generate();ack_key=Ed25519PrivateKey.generate()
        worker=node('worker')
        send(worker,{'root':pgroot,'host':'127.0.0.1','primaryPort':primary,'externalPort':external,'scenario':scenario,
            'producerPid':producer.pid,'producerCreation100ns':str(born),'producerSession':session_id,
            'providerPublicKeyPem':public(provider_key),'providerSpki':pin(provider_key),'ackPublicKeyPem':public(ack_key),'ackSpki':pin(ack_key),
            'ackPrivateKeyPem':ack_key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()).decode()})
        enrolled=line(worker);check(enrolled['type']=='enrolled','PG worker original operation')
        b=enrolled['binding'];p=enrolled['intent'];receipt=enrolled['receipt'];e=enrolled['enrollment']
        check(e['bindingSha256']==sha(canon(b)) and e['intentSha256']==sha(canon(p)) and e['signerSpkiSha256']==pin(ack_key),'exact original scope')
        receipt_key=load_pem_public_key(enrolled['receiptSigner']['publicKeyPem'].encode())
        receipt_signing=canon(['nexowire.native-transfer.final.v1',b['ownerId'],b['projectId'],b['sourceDeviceId'],b['sourcePath'],b['targetDeviceId'],b['targetPath'],b['stagePath'],b['id'],b['size'],b['sha256'],receipt['jobId'],receipt['requestId'],receipt['epoch'],receipt['targetDeviceId'],receipt['targetPath'],receipt['size'],receipt['sha256']])
        receipt_key.verify(base64.urlsafe_b64decode(receipt['proof']+'=='),receipt_signing)
        check(len({pin(provider_key),pin(ack_key),enrolled['terminalSigner']['spkiSha256'],enrolled['receiptSigner']['spkiSha256']})==4,'distinct signer pins')
        rawsend(host,' '.join(e[k] for k in ('operationSha256','sessionBinding','bindingSha256','intentSha256')))
        send(producer,{'binding':b,'intent':p,'receipt':receipt,'enrollment':e,'file':str(root/(p['requestId']+'.json')),'addon':addon,'scenario':scenario})
        original_identity=None;adopted=None;terminal=None;steps=[];settled=None;worker_done=None
        for step in ('CAPTURE','ADOPT','FINISH'):
            req=line(producer);check(req['type']=='request','producer request')
            raw=base64.b64decode(req['raw'],validate=True);q=json.loads(raw);identity=q['producer']
            check(raw==canon(q) and q['step']==step and q['operationSha256']==e['operationSha256'] and q['sessionBinding']==e['sessionBinding'] and q['bindingSha256']==e['bindingSha256'] and q['intentSha256']==e['intentSha256'],'exact producer request')
            member=B();check(incarnation(producer)==(born,session_id) and identity['pid']==producer.pid and int(identity['creation100ns'])==born and identity['session']==session_id and injob(int(producer._handle),j,c.byref(member)) and member.value,'original process/job')
            slot=duplicate(int(producer._handle),int(identity['handle']),current())
            try:
                fid=FileID();f=D()
                check(info(slot,18,c.byref(fid),c.sizeof(fid)) and flags(slot,c.byref(f)) and not f.value&1 and int(identity['volumeSerial'])==fid.volume and bytes(fid.identifier).hex()==identity['fileId'],'original writer identity')
                if step=='CAPTURE':
                    check(q['receiptBytes']==0,'empty capture');provider_original=slot;slot=None;original_identity=identity
                else:
                    check(identity==original_identity and compare(provider_original,slot),'same original kernel object')
                actual=same_bytes(provider_original,q['receiptBytes'],q['receiptBytesSha256'])
                if step!='CAPTURE':
                    expected=json.dumps(receipt,separators=(',',':'),ensure_ascii=False).encode('utf8')
                    check(actual==expected and json.loads(actual)==receipt,'signed receipt actual bytes')
                if step=='ADOPT':adopted=(q['receiptBytes'],q['receiptBytesSha256'])
                if step=='FINISH':check(adopted==(q['receiptBytes'],q['receiptBytesSha256']),'same receipt on finish')
            finally:
                if slot:close(slot)
            send(worker,req);ask=line(worker)
            check(ask['type']=='evidence' and base64.b64decode(ask['raw'],validate=True)==raw,'independent request challenge')
            now=now_ms()
            proof=envelope({'domain':'nexowire.transfer.original-custody-evidence.v1','step':step,'operationSha256':q['operationSha256'],
                'sessionBinding':q['sessionBinding'],'requestSha256':sha(raw),'challenge':ask['challenge'],'producerSha256':sha(canon(identity)),
                'receiptBytes':q['receiptBytes'],'receiptBytesSha256':q['receiptBytesSha256'],'issuedMs':now,'expiresMs':now+1400,
                'terminalProofSha256':terminal if step=='FINISH' else None,'effectAuthorized':False,'releaseAuthorized':False,'status':'ORIGINAL_CUSTODY_EVIDENCE'},provider_key)
            send(worker,{'raw':base64.b64encode(proof).decode()})
            dispatch=line(worker)
            if step=='FINISH' and scenario=='restore':
                check(dispatch['type']=='denied' and dispatch['dispatches']==2 and dispatch['settlements']==1 and dispatch['prepares']==1 and dispatch['unknown'],'restore denial before native FINISH')
                worker_done=dispatch
                rawsend(host,'UNKNOWN');check(rawline(host)=='LAB_UNKNOWN_RETAINED NO_FINISH','native retains without FINISH')
                send(producer,{'type':'denied'});steps.append({'request':req['raw'],'providerProof':base64.b64encode(proof).decode(),'ack':None})
                break
            check(dispatch['type']=='dispatch' and base64.b64decode(dispatch['raw'],validate=True)==raw and dispatch['requestSha256']==sha(raw),'exact native dispatch')
            terminal_raw=None
            if step=='FINISH':
                terminal_raw=bytes.fromhex(dispatch['proof']);check(len(terminal_raw)==64 and sha(terminal_raw)==terminal==dispatch['proofSha'],'original terminal proof bytes')
            else:check(dispatch['proof'] is None and dispatch['proofSha'] is None,'no premature proof')
            rawsend(host,raw.decode('ascii'));rawsend(host,terminal if step=='FINISH' else '0'*64);rawsend(host,dispatch['proof'] if step=='FINISH' else '-')
            check(rawline(host)=='LOCAL_CUSTODY_STATUS_ONLY '+sha(raw),'native raw hash and original correspondence')
            same_bytes(provider_original,q['receiptBytes'],q['receiptBytesSha256'])
            send(worker,{'status':'LOCAL_CUSTODY_STATUS_ONLY','requestSha256':sha(raw)})
            ack=line(worker);check(ack['type']=='ack','signed ACK')
            steps.append({'request':req['raw'],'providerProof':base64.b64encode(proof).decode(),'ack':ack['raw'],
                'terminalProof':base64.b64encode(terminal_raw).decode() if terminal_raw else None,'delivered':not (step=='FINISH' and scenario=='lost')})
            if step=='FINISH' and scenario=='lost':
                send(worker,{'type':'delivery-lost'});worker_done=line(worker)
                check(worker_done['type']=='worker-complete' and worker_done['unknown'] and worker_done['dispatches']==3,'issuer sticky unknown after lost ACK')
                rawsend(host,'UNKNOWN');check(rawline(host)=='LAB_UNKNOWN_RETAINED PROOF','native retains exact proof on lost ACK')
                send(producer,{'type':'denied'})
            else:
                send(producer,ack)
                if step=='FINISH':worker_done=line(worker);check(worker_done['type']=='worker-complete' and worker_done['dispatches']==3 and not worker_done['unknown'],'positive finish')
            if step=='ADOPT':
                adopted_event=line(producer);check(adopted_event['type']=='adopted' and (adopted_event['receiptBytes'],adopted_event['receiptBytesSha256'])==adopted,'authenticated ADOPT delivery before settlement')
                send(worker,adopted_event);settled=line(worker)
                check(settled['type']=='settled' and settled['prepares']==settled['settlements']==settled['permits']==1,'one primary settlement')
                terminal=settled['proofSha'];send(producer,{'type':'settled'})
        outcome=line(producer)
        if scenario=='positive':
            check(outcome['type']=='finished','actual addon closes after verified ACK')
            check(worker_done['observations']==6,'two repeated observations plus FINISH pre/post')
        else:
            check(outcome=={'type':'unknown','addonStillLive':True},'actual addon retained on denial')
            slot=duplicate(int(producer._handle),int(original_identity['handle']),current())
            try:check(compare(provider_original,slot),'original producer HANDLE still live after failure')
            finally:close(slot)
            send(producer,{'type':'dispose-fixture'})
        check(worker_done['prepares']==worker_done['settlements']==1,'no repeated settlement')
        check(producer.wait(timeout=15)==0 and worker.wait(timeout=15)==0,'isolated producer and worker exit')
        same_bytes(provider_original,*adopted)
        time.sleep(.1);rawsend(host,'DRAIN');check(rawline(host)=='LAB_DRAIN_AND_RETAINED_BYTES' and host.wait(timeout=10)==0,'retained native bytes after drain')
        Path(sys.argv[4],scenario+'.json').write_bytes(canon({'scenario':scenario,'enrollment':e,'binding':b,'intent':p,'receipt':receipt,
            'receiptSigner':enrolled['receiptSigner'],'terminalSigner':enrolled['terminalSigner'],'providerPublicKeyPem':public(provider_key),
            'settlement':settled,'result':worker_done,'steps':steps}))
        print('NX11_PASS actual_windows_pg_'+scenario,flush=True)
        print('NX11_PASS exact_once_settlement_'+scenario,flush=True)
        print('NX11_PASS original_handle_retained_'+scenario,flush=True)
        if scenario=='restore':print('NX11_PASS restored_primary_before_finish_denied_no_native_dispatch',flush=True)
        if scenario=='lost':print('NX11_PASS lost_finish_ack_retains_original_and_proof',flush=True)
        if scenario=='positive':
            print('NX11_PASS repeated_fresh_readonly_observation',flush=True)
            print('NX11_PASS exact_raw_terminal_proof_native_hash',flush=True)
        print('NX11_PASS valid_format_wrong_confirmation_denied_'+scenario,flush=True)
    finally:
        for proc in procs:
            if proc.poll() is None:proc.kill();proc.wait(timeout=10)
            if proc.stdin:proc.stdin.close()
            if proc.stdout:proc.stdout.close()
        if provider_original:close(provider_original)
        close(j)
for scenario in ('positive','restore','lost'):
    with tempfile.TemporaryDirectory(prefix='nx11-lab-') as root:run(Path(root),scenario)
print('NX11_TOTAL 16',flush=True)
