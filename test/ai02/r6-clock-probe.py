"""Cross-process same-host clock measurement; no artificial latency or retry.
The provider clock is exactly Python time.time_ns()//1_000_000.
Node samples between Python send/receive timestamps, so negative gaps can
prove Date.now precedes the provider's earlier sample, not just IPC jitter.
"""
import json,platform,subprocess,sys,time
from pathlib import Path
def summary(xs):
    s=sorted(xs)
    return {'min':s[0],'median':s[len(s)//2],'p95':s[int((len(s)-1)*.95)],'max':s[-1]}
def resolution(f):
    prev=f();end=time.perf_counter_ns()+250_000_000;steps=[]
    while time.perf_counter_ns()<end:
        n=f()
        if n>prev:steps.append(n-prev)
        prev=n
    return summary(steps)
def main():
    p=subprocess.Popen(['node',str(Path(__file__).with_suffix('.cjs'))],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
    try:
        info=json.loads(p.stdout.readline());lo=[];hi=[];width=[];future=0;ahead=0;examples=[]
        for _ in range(4000):
            a=time.time_ns()//1_000_000
            p.stdin.write(str(a)+'\n');p.stdin.flush()
            r=json.loads(p.stdout.readline())
            b=time.time_ns()//1_000_000
            if b<a:raise RuntimeError('probe wall clock stepped backwards')
            n=r['nodeMs'];lo.append(n-b);hi.append(n-a);width.append(b-a)
            if n<a:
                future+=1
                if len(examples)<5:examples.append({'providerIssuedMs':a,'nodeNowMs':n,'providerAfterMs':b,'oldFreshness':'FUTURE_ISSUED'})
            if n>b:ahead+=1
        p.stdin.close();assert p.wait(timeout=10)==0
        print('NX_CLOCK_PROBE '+json.dumps({'platform':platform.platform(),'python':sys.version,'pythonTimeClock':vars(time.get_clock_info('time')),'pythonRawPositiveStepsNs':resolution(time.time_ns),'pythonMsPositiveSteps':resolution(lambda:time.time_ns()//1_000_000),'node':info,'samples':len(lo),'nodeMinusProviderLowerMs':summary(lo),'nodeMinusProviderUpperMs':summary(hi),'roundTripMs':summary(width),'futureIssuedObserved':future,'nodeAheadObserved':ahead,'examples':examples}),flush=True)
    finally:
        if p.poll() is None:p.kill();p.wait()
if __name__=='__main__':main()
