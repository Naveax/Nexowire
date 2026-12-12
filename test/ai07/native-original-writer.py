# Real Windows process, Job, original Node CRT slot and kernel handle tests.
# stdin/stdout is a disposable fixture only, NOT the production transport.
import ctypes as c, ctypes.wintypes as w, json, subprocess, sys, tempfile, os
k=c.WinDLL('kernel32',use_last_error=True)
def api(name,ret,args):
    f=getattr(k,name);f.restype=ret;f.argtypes=args;return f
H=w.HANDLE; D=w.DWORD; B=w.BOOL
dup=api('DuplicateHandle',B,[H,H,H,c.POINTER(H),D,B,D])
compare=c.WinDLL('kernelbase',use_last_error=True).CompareObjectHandles
compare.restype=B;compare.argtypes=[H,H]
current=api('GetCurrentProcess',H,[])
close=api('CloseHandle',B,[H])
jobcreate=api('CreateJobObjectW',H,[c.c_void_p,w.LPCWSTR])
assign=api('AssignProcessToJobObject',B,[H,H])
injob=api('IsProcessInJob',B,[H,H,c.POINTER(B)])
create=api('CreateFileW',H,[w.LPCWSTR,D,D,c.c_void_p,D,D,H])
times=api('GetProcessTimes',B,[H,c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME)])
session=api('ProcessIdToSessionId',B,[D,c.POINTER(D)])
read=api('ReadFile',B,[H,c.c_void_p,D,c.POINTER(D),c.c_void_p])
seek=api('SetFilePointerEx',B,[H,c.c_longlong,c.c_void_p,D])
invalid=c.c_void_p(-1).value
count=0
def check(ok,label):
    global count
    if not ok: raise RuntimeError(label+': '+str(c.get_last_error()))
    count+=1;print('NX07_NATIVE_PASS '+label,flush=True)
def send(p,x): p.stdin.write(x+'\n');p.stdin.flush()
def line(p):
    x=p.stdout.readline().strip()
    if not x: raise RuntimeError('Node EOF '+p.stderr.read())
    return x
def duplicate(p,remote):
    h=H()
    if not dup(int(p._handle),remote,current(),c.byref(h),0,False,2): raise RuntimeError('duplicate '+str(c.get_last_error()))
    return h
with tempfile.TemporaryDirectory(prefix='nx07-writer-') as root:
    name=os.path.join(root,'receipt.json')
    p=subprocess.Popen(['node',sys.argv[1],sys.argv[2],name],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    handles=[];j=jobcreate(None,None)
    try:
        if not j or not assign(j,int(p._handle)): raise RuntimeError('Job assign '+str(c.get_last_error()))
        send(p,'CREATE');a=json.loads(line(p));remote=int(a['handle'])
        t=[w.FILETIME() for _ in range(4)];ss=D();member=B()
        check(a['pid']==p.pid and times(int(p._handle),*[c.byref(x) for x in t]) and int(a['creation100ns'])==((t[0].dwHighDateTime<<32)|t[0].dwLowDateTime) and session(p.pid,c.byref(ss)) and ss.value==a['session'] and injob(int(p._handle),j,c.byref(member)) and member.value,'original_process_incarnation_job_session')
        original=duplicate(p,remote);handles.append(original)
        second=duplicate(p,remote);handles.append(second)
        check(compare(original,second),'creation_time_same_kernel_object_before_write')
        # Read-only reopen may share original writer access but is a different object.
        reopen=create(name,0x80000000,7,None,3,0x80,None)
        if reopen==invalid: raise RuntimeError('read probe '+str(c.get_last_error()))
        handles.append(reopen)
        check(not compare(original,reopen),'same_path_reopen_not_original')
        for access in [0x40000000,0x00010000]:
            x=create(name,access,7,None,3,0x80,None)
            if x!=invalid: close(x);raise RuntimeError('unexpected competing writer/delete')
        check(True,'competing_write_delete_denied')
        send(p,'WRITE');check(line(p)=='WRITTEN','actual_node_write_sync_readback')
        later=duplicate(p,remote);handles.append(later)
        check(compare(original,later),'post_write_original_slot_correspondence')
        send(p,'LOST_ACK');check(line(p)=='RETAINED','lost_response_keeps_original_node_slot')
        lost=duplicate(p,remote);handles.append(lost)
        check(compare(original,lost),'lost_response_keeps_same_kernel_object')
        p.kill();p.wait(timeout=10)
        buf=c.create_string_buffer(64);n=D()
        check(seek(original,0,None,0) and read(original,buf,64,c.byref(n),None) and buf.raw[:n.value]==b'canonical receipt fixture','host_duplicate_retains_original_after_receiver_death')
        print('NX07_NATIVE_TOTAL '+str(count),flush=True)
    finally:
        if p.poll() is None:p.kill();p.wait(timeout=10)
        for x in handles:close(x)
        if j:close(j)
