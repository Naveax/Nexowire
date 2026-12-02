"""AI07 exact read-only frozen/terminal ancestry actions in existing witness.
No pending-job mutation, proof minting, history reconstruction, native effect,
or new ledger. Two-device mapping must be independently signed and current.
"""
import contextlib
from provider import *
from runtime_routes import signed,fresh
DOMAIN='nexowire.lifecycle.transfer-pending.provider.v1'
MAPPING='nexowire.provider.transfer-device-mapping.v1'
ACTIONS={'READ_FROZEN_PENDING_JOB_STATE','READ_PENDING_TERMINAL_CLAIM'}
CH_FIELDS='domain authorityId storeId jobId requestId jobSha256 claimSha256 terminalHead terminalSha256 head devices binding intent claimId claimEpoch claimLeaseHash intentSha256 jobEpoch jobLeaseHash outcome confirmedOffset stageCreated jobState ownerAccountId ownerEpoch directoryHead frozenWitnessSha256 nonce operatorEvidenceSha256'
MAP_FIELDS='tenantId authorityId storeId deviceId installationLineageId installationId enrollmentId registrationSha256'

def ancestor(j,current,ch):
    # Journal.change owns BEGIN IMMEDIATE on the same DB. This independent
    # local read sees committed history only, not an uncommitted append.
    with contextlib.closing(j.connect()) as db:
        need(j.latest(db)[2]==current)
        rows=[parse(raw) for (raw,) in db.execute('SELECT state FROM journal ORDER BY seq')]
    matched=None;prior=None
    for x in rows:
        validate_witness_state(x,j.a,j.s)
        if prior is not None and x['head']!=prior['head']:
            lt=x.get('legacyHistory');vt=x.get('transition')
            if lt is not None and prior.get('legacyPending')==lt:
                ld,p,n=legacy_transition(lt,j.a,j.s);need(prior['head']==p and x['head']==n and x['state']=='FROZEN' and x.get('legacyPending') is None and x['transitionSha256']==ld)
                if lt['kind']=='TRANSFER_CLAIM' and lt['rowId']==ch['requestId'] and ld==ch['terminalSha256'] and lt['nextHash']==ch['terminalHead'] and lt['jobSha256']==ch['jobSha256'] and lt['outcome']==ch['outcome']:
                    need(matched is None);matched=lt
            elif vt is not None and prior.get('transition')==vt and prior['state']=='PENDING' and x['state']=='COMMITTED':
                need(transition(vt,j.a,j.s)==x['transitionSha256'] and prior['head']==vt['previous'] and x['head']==vt['next'])
            elif matched is not None:
                # Unknown successor codec must never be treated as ancestry.
                raise Denied('UNSUPPORTED_TERMINAL_ANCESTRY')
        prior=x
    need(matched is not None and prior==current);return matched

class PendingJobReadback:
    def __init__(self,j,durable,directory_key):self.j=j;self.durable=durable;self.directory_key=directory_key
    def run(self,q,path,principal,finalize):
        need(path=='/v1/lifecycle/transition' and exact(q,'domain action authorityId storeId nonce payload') and q['domain']==DOMAIN and q['action'] in ACTIONS);a,s=self.j.a,self.j.s;act=q['action'];p=q['payload'];need(exact(p,'' if act=='READ_FROZEN_PENDING_JOB_STATE' else 'challenge'))
        def operation(old,hold):
            validate_witness_state(old,a,s);rr=self.durable.directory(hold);need(old['state']=='FROZEN' and old['active'] is None and old['owner']==hold.owner and old.get('legacyPending') is None and not old.get('legacyUnknown') and not ordinary_pending(old) and (old['transition'] is None or old['head']==old['transition']['next']))
            if act=='READ_FROZEN_PENDING_JOB_STATE':return None,{'authorityId':a,'storeId':s,'head':old['head'],'state':'FROZEN',**hold.owner,'frozenWitnessSha256':old['transitionSha256'],'expiresMs':ms()+1500}
            c=p['challenge'];need(exact(c,CH_FIELDS) and c['domain']=='nexowire.lifecycle.transfer-pending-job.mutation.v1' and c['authorityId']==a and c['storeId']==s and c['head']==old['head'] and c['frozenWitnessSha256']==old['transitionSha256'] and all(c[k]==hold.owner[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')))
            need(all(uid(c[k]) for k in ('jobId','requestId','claimId')) and all(digest(c[k]) for k in ('jobSha256','claimSha256','terminalHead','terminalSha256','claimLeaseHash','intentSha256','jobLeaseHash','nonce','operatorEvidenceSha256')) and c['jobState']=='ACTIVE' and c['outcome'] in ('APPLIED','NO_EFFECT') and isinstance(c['devices'],list) and len(c['devices'])==2 and all(uid(d) for d in c['devices']) and len(set(c['devices']))==2)
            need(isinstance(c['binding'],dict) and c['binding'].get('id')==c['jobId'] and [c['binding'].get('sourceDeviceId'),c['binding'].get('targetDeviceId')]==c['devices'] and isinstance(c['intent'],dict) and c['intent'].get('requestId')==c['requestId'])
            v=signed(getattr(hold,'pending_job_mapping',None),self.directory_key);expected={'domain':MAPPING,'decision':'EXACT_DEVICE_MAPPING_ONLY','tenantId':self.durable.tenant,'authorityId':a,'storeId':s,'challengeSha256':dh(c),'registrationSha256':rr['registrationSha256'],**hold.owner}
            need(exact(v,' '.join([*expected,'devices','issuedMs','expiresMs'])) and all(v[k]==x for k,x in expected.items()));fresh(v,ms()+5000);maps=v['devices'];need(isinstance(maps,list) and len(maps)==2)
            for m,d in zip(maps,c['devices'],strict=True):need(exact(m,MAP_FIELDS) and m['deviceId']==d and m['tenantId']==self.durable.tenant and m['authorityId']==a and m['storeId']==s and all(uid(m[k]) for k in ('installationLineageId','installationId','enrollmentId')) and digest(m['registrationSha256']))
            need(all(maps[0][k]!=maps[1][k] for k in ('deviceId','installationLineageId','installationId','enrollmentId')) and any(all(m[k]==rr[k] for k in ('deviceId','installationLineageId','installationId','enrollmentId','registrationSha256')) for m in maps))
            t=ancestor(self.j,old,c);d,_,n=legacy_transition(t,a,s);need(ms()<v['expiresMs']);return None,{'challengeSha256':dh(c),'currentHead':old['head'],'terminal':t,'receipt':{'state':'FROZEN_APPENDED','transitionSha256':d,'head':n}}
        return self.j.change(act,q,principal,self.durable.adapter,operation,finalize)
