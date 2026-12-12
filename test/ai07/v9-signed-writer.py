# Real Windows kernel custody across the exact producer + signed ACK verifier.
# Disposable signer and pipes are LAB only, no independent terminal provider.
import ctypes as c, ctypes.wintypes as w, json, subprocess, sys, tempfile, os, hashlib, time
k=c.WinDLL('kernel32',use_last_error=True)
def api(name,ret,args):
    f=getattr(k,name);f.restype=ret;f.argtypes=args;return f
H=w.HANDLE;D=w.DWORD;B=w.BOOL
dup=api('DuplicateHandle',B,[H,H,H,c.POINTER(H),D,B,D])
cmp=c.WinDLL('kernelbase',use_last_error=True).CompareObjectHandles
cmp.restype=B;cmp.argtypes=[H,H]
current=api('GetCurrentProcess',H,[])
close=api('CloseHandle',B,[H])
jobcreate=api('CreateJobObjectW',H,[c.c_void_p,w.LPCWSTR])
assign=api('AssignProcessToJobObject',B,[H,H])
injob=api('IsProcessInJob',B,[H,H,c.POINTER(B)])
times=api('GetProcessTimes',B,[H,c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME)])
session=api('ProcessIdToSessionId',B,[D,c.POINTER(D)])
read=api('ReadFile',B,[H,c.c_void_p,D,c.POINTER(D),c.c_void_p])
seek=api('SetFilePointerEx',B,[H,c.c_longlong,c.c_void_p,D])
def send(p,x):p.stdin.write(x+'\n');p.stdin.flush()
def line(p):
    x=p.stdout.readline().strip()
    if not x:raise RuntimeError('child EOF '+p.stderr.read())
    return x
def duplicate(p,remote):
    h=H()
    if not dup(int(p._handle),remote,current(),c.byref(h),0,False,2):raise RuntimeError('duplicate '+str(c.get_last_error()))
    return h
def contents(h):
    buf=c.create_string_buffer(8193);n=D()
    assert seek(h,0,None,0) and read(h,buf,8193,c.byref(n),None)
    return buf.raw[:n.value]
def signed(signer,raw):
    send(signer,raw);return line(signer)
def check(v,name):
    if not v:raise RuntimeError(name)
def same_remote(p,remote,held):
    d=duplicate(p,remote)
    try:return bool(cmp(d,held))
    finally:close(d)
cases=0
for mode in ['success','lost_capture','lost_adopt','lost_finish','late_finish','receiver_death']:
    with tempfile.TemporaryDirectory(prefix='nx07-v9-') as root:
        base=['node','--import','tsx',sys.argv[1]]
        signer=subprocess.Popen(base+['--signer'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8')
        p=subprocess.Popen(base+[sys.argv[2],root,mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8')
        j=jobcreate(None,None);held=None
        try:
            check(j and assign(j,int(p._handle)),'job assign')
            send(p,line(signer))
            raw=line(p);q=json.loads(raw);i=q['producer'];remote=int(i['handle'])
            t=[w.FILETIME() for _ in range(4)];ss=D();member=B()
            check(q['step']=='CAPTURE' and i['pid']==p.pid and times(int(p._handle),*[c.byref(x) for x in t]) and int(i['creation100ns'])==((t[0].dwHighDateTime<<32)|t[0].dwLowDateTime) and session(p.pid,c.byref(ss)) and ss.value==i['session'] and injob(int(p._handle),j,c.byref(member)) and member.value,'producer identity')
            held=duplicate(p,remote);check(same_remote(p,remote,held) and contents(held)==b'','creation before write')
            if mode!='lost_capture':
                send(p,signed(signer,raw));raw=line(p);q=json.loads(raw)
                check(q['step']=='ADOPT' and q['producer']==i and same_remote(p,remote,held),'adopt original')
                data=contents(held);check(len(data)==q['receiptBytes'] and hashlib.sha256(data).hexdigest()==q['receiptBytesSha256'],'adopt bytes')
                if mode=='receiver_death':
                    p.kill();p.wait(timeout=10);check(contents(held)==data,'death retains original bytes')
                elif mode!='lost_adopt':
                    send(p,signed(signer,raw));v=json.loads(line(p));check(v['event']=='ADOPTED' and v['barriers']==1 and v['bytesSha']==hashlib.sha256(data).hexdigest() and same_remote(p,remote,held),'adopt ack retains writer')
                    raw=line(p);q=json.loads(raw);check(q['step']=='FINISH' and q['producer']==i and same_remote(p,remote,held) and contents(held)==data,'finish still held')
                    if mode in ('success','late_finish'):
                        if mode=='late_finish':time.sleep(0.15)
                        send(p,signed(signer,raw))
            if mode!='receiver_death':
                v=json.loads(line(p))
                if mode=='success':
                    check(v['event']=='FINISHED' and v['calls']==3 and contents(held)==data,'signed fixture finish explicit close')
                else:
                    expected={'lost_capture':1,'lost_adopt':2,'lost_finish':3,'late_finish':3}[mode]
                    check(v['event']=='UNKNOWN' and v['calls']==expected and same_remote(p,remote,held),'unknown retains original')
                    check(contents(held)==(b'' if mode=='lost_capture' else data),'unknown retained bytes')
                p.kill();p.wait(timeout=10)
            check(contents(held)==(b'' if mode=='lost_capture' else data),'retained host object after exit')
            cases+=1;print('NX07_V9_PASS '+mode,flush=True)
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=10)
            if signer.poll() is None:signer.kill();signer.wait(timeout=10)
            if held:close(held)
            if j:close(j)
print('NX07_V9_TOTAL '+str(cases),flush=True)
