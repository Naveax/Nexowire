"""Actual same-host Python/precise native Node wall clock. No sleep, retries,
or timestamps modified. Each sample is bracketed by provider clock."""
import json,subprocess,time
from pathlib import Path
p=subprocess.Popen(['node',str(Path(__file__).with_suffix('.cjs'))],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
try:
    old=[];native=[];outside=0
    for _ in range(4000):
        a=time.time_ns()//1000000;p.stdin.write(str(a)+'\n');p.stdin.flush()
        x=json.loads(p.stdout.readline());b=time.time_ns()//1000000
        old.append(x['old']-a);native.append(x['now']-a)
        if not a<=x['now']<=b:outside+=1
    p.stdin.close();assert p.wait(timeout=10)==0
    print('NX_PRECISE_CLOCK '+json.dumps({'samples':len(native),'oldFutureIssued':sum(v<0 for v in old),'oldMinMs':min(old),'oldMaxMs':max(old),'nativeFutureIssued':sum(v<0 for v in native),'nativeMinMs':min(native),'nativeMaxMs':max(native),'nativeOutsideBracket':outside}),flush=True)
    assert outside==0 and min(native)>=0
finally:
    if p.poll() is None:p.kill();p.wait()
