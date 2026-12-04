"""Targeted R9 native host negatives. No fixed-file write or installer mutation."""
import ctypes,http.client,importlib.util,os,sys,unittest
from ctypes import wintypes
from pathlib import Path
from provider import canonical
from test_provider import read
REPO=Path(os.environ['NX_REPO'])
spec=importlib.util.spec_from_file_location('host_relay_base',REPO/'test/ai01/protected-supervisor-r9-host-relay.py')
base=importlib.util.module_from_spec(spec);sys.modules[spec.name]=base;spec.loader.exec_module(base)
mod=base.mod
class Cases(base.Cases):
    def test_foreign_observer_certificate(self):
        before=read(self.j)
        q=self.request(mod.RESERVE,{'scope':self.scope})
        # The authenticated device certificate is not the independent observer.
        con=http.client.HTTPSConnection('127.0.0.1',self.custody.server_port,context=self.client('client'),timeout=3)
        try:
            raw=canonical({'domain':mod.EFFECT_DOMAIN,'command':'BEGIN','request':q,'principal':self.fp,'stage':None,'observerNonce':'a'*64})
            con.request('POST',mod.EFFECT_PATH,body=raw,headers={'Content-Type':'application/json'})
            reply=con.getresponse();self.assertEqual(reply.status,403);reply.read()
        finally:con.close()
        self.assertEqual(read(self.j),before);self.assertEqual(self.sup.state,'HELD')
        self.assert_artifacts_held()
        _,result=self.exchange(q);self.assertIs(result['effectAuthorized'],False)
        self.assertEqual(self.sup.state,'PENDING')
        print('NX_R9_HOST_NEG foreign_actual_mtls_observer_rejected_without_poison PASS',flush=True)
    def test_native_host_death_after_commit(self):
        q=self.issued_pipe();original=self.remote.observe;reached=[]
        k=ctypes.WinDLL('kernel32',use_last_error=True)
        k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
        k.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD];k.WaitForSingleObject.restype=wintypes.DWORD
        k.CloseHandle.argtypes=[wintypes.HANDLE];k.CloseHandle.restype=wintypes.BOOL
        worker=k.OpenProcess(0x00100000,False,self.sup.native.pid);self.assertTrue(worker)
        try:
            self.assertEqual(k.WaitForSingleObject(worker,0),258)
            def observe(request,principal,command,stage):
                if request['action']==mod.CONSUME_EFFECT and stage=='BEFORE_CONFIRM':
                    reached.append(stage);self.host.kill();self.host.wait(timeout=3)
                return original(request,principal,command,stage)
            self.remote.observe=observe
            self.send(canonical(q));self.await_state('UNKNOWN')
            self.assertEqual(reached,['BEFORE_CONFIRM'])
            self.assertEqual(k.WaitForSingleObject(worker,5000),0)
            self.assert_burned_no_action();self.assertIsNone(self.sup._slot)
            self.assertFalse(self.sup._pipe_ack)
            for p,_ in self.artifacts:
                with p.open('r+b'):pass
            self.check_target(self.before)
            print('NX_R9_HOST_NEG actual_host_job_death_after_commit_consumed_preserved PASS',flush=True)
        finally:k.CloseHandle(worker)
if __name__=='__main__':
    names=['test_foreign_observer_certificate','test_native_host_death_after_commit']
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Cases(n) for n in names)).wasSuccessful())
