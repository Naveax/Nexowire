"""New R8 client promotion gap case; previous R7/R8 tests are NOT run."""
import importlib.util,sys,unittest,copy
from pathlib import Path
from provider import canonical,dh,parse,b64,unb64
from test_provider import read,h
from test_r8_recovery import REG,DEVICE_DOMAIN,READ_REBOOT,STATUS,SETTLE,ms
spec=importlib.util.spec_from_file_location('r8_client_base',Path(__file__).with_name('r8-reboot-client.py'))
mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod;spec.loader.exec_module(mod)
class Promotion(mod.Client):
    def test_new_promotion_gap(self):
        v=self.reserve(self.fp2);d=self.decision(v,self.fp2)
        rr=self.node('register',v,d)['currentRegistration'];self.activate_lab(self.fp2,rr)
        self.node('history_settle',v,d);settled=read(self.j)
        self.owner={**self.owner,'directoryHead':h('lab promoted head')};entries=[]
        for principal in (self.fp1,self.fp2):
            entry=next(e for e in self.entries if principal in e['principals'])
            prior=parse(unb64(entry['registrationDecision']['payload']))
            reg={**prior,**self.owner,'generation':'2','previousRegistrationSha256':dh(prior),'issuedMs':ms(),'expiresMs':ms()+20000}
            raw=canonical(reg);decision={'payload':b64(raw),'signature':b64(self.operator.sign(REG.encode()+b'\0'+raw))}
            current={**self.routes[principal][0],**self.owner,'directoryGeneration':'2','registrationSha256':dh(reg)}
            if principal==self.fp1:current['generation']='2';root_decision=decision
            self.activate_lab(principal,current);entries.append({**entry,'registrationDecision':decision,'runtimeRegistration':current,'principals':[principal]})
        entries.sort(key=lambda e:e['runtimeRegistration']['deviceId'])
        self.rpc_multi(self.dp,'/v1/directory/registration',self.q(REG,'REGISTER',decision=root_decision),self.admin)
        old=read(self.dj);root_sha=old[2]['registrationSha256'];d2=self.decision(v,self.fp2,rr)
        self.assertTrue(self.node('register_denied',v,d2,prior=d)['denied'])
        self.assertTrue(self.node('register_denied',v,{**d2,'promotionRootSha256':h('wrong root')},prior=d)['denied'])
        self.assertEqual(read(self.dj),old)
        d2['promotionRootSha256']=root_sha
        rr2=self.node('register',v,d2,prior=d)['currentRegistration']
        self.assertEqual(self.node('read',v,d2)['currentRegistration'],rr2)
        self.writer_rpc(self.fp2,STATUS,self.status(v,rr2),503)
        self.register_set(self.make_set(entries,'2',dh(self.setrec)),503)
        self.assertEqual(read(self.j),settled)
        print('R8_CLIENT_PROMOTION_GAP_EXACT_ROOT PASS',flush=True)
if __name__=='__main__':
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Promotion('test_new_promotion_gap')])).wasSuccessful())
