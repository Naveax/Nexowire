"""Additive AI02 runtime wire routes, same directory journal and custody CAS.
Independent policy must supply exact archived evidence. No synthetic proof,
private signing key, local fallback, effect ACK or native writer operation.
Separate response signer profiles are explicitly provisioned by the operator.
"""
from provider import *
from cryptography.exceptions import InvalidSignature
from binding import verify_original_envelope, validate_runtime_registration, REGISTERED, REG_FIELDS, FIELDS, ORIGINAL
ADMISSION='nexowire.lifecycle.runtime-admission.v1'
PROOF='nexowire.lifecycle.boundary.provider.v1'
CONSENT='nexowire.provider.original-consent-attestation.v1'
NATIVE='nexowire.provider.native-fence-observation.v1'
CHALLENGE='nexowire.lifecycle.boundary-evidence.v1'
WRITERS=('PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY')
REGISTRATION='directoryId directoryGeneration restoreEpoch registrationSha256 installationId enrollmentId grantOwnerId deviceEpoch'.split()
ACK='ackSpkiSha256 ackServiceIdentity ackRegistrationReceiptSha256 ackCustodyReceiptSha256'.split()
OWNER='ownerAccountId ownerEpoch directoryHead'.split()
DIR_FIELDS='directoryId directoryGeneration restoreEpoch registrationSha256 ownerAccountId ownerEpoch directoryHead deviceId installationId installationLineageId enrollmentId resourceId bootId sessionEpoch generation'.split()
ACTIONS={'directory':{'VERIFY_ORIGINAL_AUTHORIZATION','READ_V3_DIRECTORY_PROOF','READ_V3_WRITER_PROOF'},'writer':{'READ_V3_WRITER_PROOF'},'ack':{'ATTEST_SIGNER_CUSTODY'}}

def signed(env,key):
    try:
        need(exact(env,'payload signature'));raw=unb64(env['payload']);sig=unb64(env['signature'],64);need(len(sig)==64);key.verify(sig,raw);return parse(raw)
    except (InvalidSignature,ValueError,TypeError,KeyError):raise Denied('SIGNED_EVIDENCE_DENIED') from None
def fresh(v,cap):
    now=ms();need(integer(v.get('issuedMs')) and integer(v.get('expiresMs')) and v['issuedMs']<=now<v['expiresMs']<=cap and v['expiresMs']-v['issuedMs']<=5000);return v['expiresMs']
def subset(v,keys):return {k:v[k] for k in keys}
def validate_config(c):
    v=c['runtime'];need(c['role']=='directory' and exact(v,'mode writer consentKey nativeEvidenceKey directoryKey ackIdentity'+(' installerObserver' if 'installerObserver' in v else '')) and v['mode'] in ACTIONS)
    mode=v['mode'];need(v['writer']==('OWNER_DIRECTORY' if mode=='directory' else None) if mode!='writer' else v['writer'] in WRITERS[:-1])
    pins=[c['signer']['spkiSha256'],c['tls']['serverSpkiSha256'],c['registrationOperator']['spkiSha256'],c['originalAuthorizationSigner']['spkiSha256']]
    for name in ('consentKey','nativeEvidenceKey','directoryKey'):
        need(exact(v[name],'publicKeyPem spkiSha256'));pub(v[name]['publicKeyPem'],v[name]['spkiSha256'])
    pins += [v['consentKey']['spkiSha256'],v['nativeEvidenceKey']['spkiSha256']]
    if mode=='directory':need(v['directoryKey']==c['signer'])
    else:pins.append(v['directoryKey']['spkiSha256'])
    a=v['ackIdentity'];need(exact(a,' '.join(ACK)) and all(digest(a[k]) for k in ACK if k!='ackServiceIdentity') and isinstance(a['ackServiceIdentity'],str) and bool(re.fullmatch(r'[A-Za-z0-9_.:@/-]{1,128}',a['ackServiceIdentity'])))
    if mode=='ack':need(a['ackSpkiSha256']==c['signer']['spkiSha256'])
    else:pins.append(a['ackSpkiSha256'])
    need(len(pins)==len(set(pins)))
    allowed=ACTIONS[mode] | ({'REGISTER','CURRENT_REGISTRATION'} if mode=='directory' else set())
    if 'installerObserver' in v:
        from installer_observer_route import config_observer, ACTION
        config_observer(c,pins);allowed.add(ACTION)
    return allowed

class RuntimeRoutes:
    def __init__(self,c,j,registration_key,signer,adapter):
        validate_config(c);self.c=c;self.j=j;self.regkey=registration_key;self.signer=signer;self.adapter=adapter;self.cfg=c['runtime'];self.tenant=getattr(getattr(adapter,'upstream',adapter),'instance',{}).get('tenantId');need(uid(self.tenant))
        self.consent=pub(self.cfg['consentKey']['publicKeyPem'],self.cfg['consentKey']['spkiSha256']);self.native=pub(self.cfg['nativeEvidenceKey']['publicKeyPem'],self.cfg['nativeEvidenceKey']['spkiSha256']);self.directory=pub(self.cfg['directoryKey']['publicKeyPem'],self.cfg['directoryKey']['spkiSha256'])
    def run(self,q,path,principal,finalize):
        need(exact(q,'domain action authorityId storeId nonce payload'));act=q['action'];p=q['payload'];mode=self.cfg['mode'];need(act in ACTIONS[mode]);a,s=self.j.a,self.j.s
        if act=='VERIFY_ORIGINAL_AUTHORIZATION':need(q['domain']==ADMISSION and path=='/v1/lifecycle/owner-directory' and exact(p,'authorization scope'))
        elif act=='ATTEST_SIGNER_CUSTODY':need(q['domain']==ADMISSION and path=='/v1/lifecycle/ack' and exact(p,'scopeSha256 head admissionReceipt admissionReceiptSha256 admissionExpiresMs '+' '.join(ACK)))
        else:need(q['domain']==PROOF and path==('/v1/lifecycle/owner-directory' if act=='READ_V3_DIRECTORY_PROOF' else '/v1/lifecycle/writer-evidence') and exact(p,'challenge scope authorizationEvidence'+(' writer' if act=='READ_V3_WRITER_PROOF' else '')))
        def operation(old,hold):
            # Verify the actual durable registration and independently authenticated
            # current mapping. Registration validity window is for the operator
            # decision, not a perpetual grant; current consent remains mandatory.
            if getattr(hold,'selected_entry',None) is not None:
                from multi_device import device_entry_record
                reg,op,rr=device_entry_record(hold.selected_entry);need(rr==hold.runtime_registration and reg['issuerSpkiSha256']==self.c['originalAuthorizationSigner']['spkiSha256'])
            else:
                reg=old.get('registration');op=old.get('operatorDecision');need(isinstance(reg,dict) and exact(op,'payload signature'))
                raw_reg=unb64(op['payload'],16000);self.regkey.verify(unb64(op['signature'],64),REG.encode()+b'\0'+raw_reg);need(parse(raw_reg)==reg and old['registrationSha256']==dh(reg))
                rr=getattr(hold,'runtime_registration',None);need(isinstance(rr,dict));validate_runtime_registration(rr,self.c['instanceScope'],hold.owner);need(rr['registrationSha256']==dh(reg) and rr['directoryGeneration']==reg['generation'] and all(rr[k]==reg[k] for k in ('authorityId','storeId','deviceId','installationLineageId','ownerAccountId','ownerEpoch','directoryHead','directoryId','restoreEpoch','installationId','enrollmentId')) and reg['issuerSpkiSha256']==self.c['originalAuthorizationSigner']['spkiSha256'])
            # Independently fetched actual witness journal row. Anchor its exact
            # digest against the external peer checkpoint while THIS hold is live.
            row=getattr(hold,'witness_journal_row',None);need(exact(row,'sequence previous digest state') and seq(row['sequence'],True) and digest(row['previous']) and digest(row['digest']))
            w=row['state'];validate_witness_state(w,a,s);need(row['digest']==dh(['nexowire.provider.journal.v1','witness',a,s,row['sequence'],row['previous'],sha(canonical(w))]));hold.verify_peer({'sequence':row['sequence'],'hash':row['digest']})
            need(w['state']=='COMMITTED' and w['owner']==hold.owner and w['active'] is None and not ordinary_pending(w))
            original=getattr(hold,'original_authorization',None);need(isinstance(original,bytes));envelope=parse(original);signed_scope=parse(unb64(envelope['payload'],8192))['scope'];scope={**signed_scope,'envelopeSha256':sha(original)}
            if act!='ATTEST_SIGNER_CUSTODY':need(p['scope']==scope and unb64(p['authorization' if act=='VERIFY_ORIGINAL_AUTHORIZATION' else 'authorizationEvidence'],8192)==original)
            verify_original_envelope(original,scope,rr,self.c['originalAuthorizationSigner'])
            # Separate independently signed archived consent provenance. A
            # valid original authorization signature alone cannot pass.
            consent=signed(getattr(hold,'original_consent',None),self.consent);expected={'domain':CONSENT,'decision':'ORIGINAL_CONSENT_VERIFIED','tenantId':self.tenant,'scopeSha256':dh(scope),'envelopeSha256':scope['envelopeSha256'],'bindingSha256':scope['bindingSha256'],'registrationSha256':rr['registrationSha256'],'registrationProvenanceSha256':dh(op),**self.cfg['ackIdentity']}
            need(exact(consent,' '.join([*expected,'ownerConsentSha256','issuedMs','expiresMs'])) and all(consent[k]==v for k,v in expected.items()) and digest(consent['ownerConsentSha256']) and consent['ownerConsentSha256']!='0'*64);expiry=fresh(consent,scope['deadlineMs'])
            expiry=min(expiry,ms()+1500)
            approval={'decision':'ADMISSION_EVIDENCE_ONLY','scopeSha256':dh(scope),'envelopeSha256':scope['envelopeSha256'],'bindingSha256':scope['bindingSha256'],**subset(rr,REGISTRATION+OWNER),**self.cfg['ackIdentity']}
            if act=='VERIFY_ORIGINAL_AUTHORIZATION':return None,{**approval,'issuedMs':ms(),'expiresMs':expiry}
            if act=='ATTEST_SIGNER_CUSTODY':
                need(p['scopeSha256']==dh(scope) and p['head']==w['head'] and subset(p,ACK)==self.cfg['ackIdentity'] and p['admissionReceiptSha256']==dh(p['admissionReceipt']))
                receipt=signed(p['admissionReceipt'],self.directory);need(exact(receipt,'domain action authorityId storeId nonce requestSha256 issuedMs expiresMs result') and receipt['domain']==ADMISSION and receipt['action']=='VERIFY_ORIGINAL_AUTHORIZATION' and receipt['authorityId']==a and receipt['storeId']==s and digest(receipt['nonce']))
                rq={'domain':ADMISSION,'action':'VERIFY_ORIGINAL_AUTHORIZATION','authorityId':a,'storeId':s,'nonce':receipt['nonce'],'payload':{'authorization':b64(original),'scope':scope}};need(receipt['requestSha256']==dh(rq))
                outer=fresh(receipt,ms()+5000);r=receipt['result'];need(exact(r,' '.join([*approval,'issuedMs','expiresMs'])) and all(r[k]==v for k,v in approval.items()));e=fresh(r,min(outer,scope['deadlineMs']));need(p['admissionExpiresMs']==e)
                return None,{'decision':'CUSTODY_ATTESTATION_ONLY',**subset(p,['scopeSha256','head','admissionReceiptSha256','admissionExpiresMs']+ACK),'issuedMs':ms(),'expiresMs':min(expiry,e)}
            c=p['challenge'];need(exact(c,'domain authorityId storeId scopeSha256 head nonce') and c['domain']==CHALLENGE and c['authorityId']==a and c['storeId']==s and c['scopeSha256']==dh(scope) and c['head']==w['head'] and seq(c['head']['sequence'],True) and digest(c['nonce']))
            common={'requestSha256':dh(c),'nonce':c['nonce'],'authorityId':a,'storeId':s,'scopeSha256':dh(scope)}
            if act=='READ_V3_DIRECTORY_PROOF':
                result={'domain':'nexowire.lifecycle.owner-directory.v1',**common,**subset(rr,DIR_FIELDS),'originalSignerSpkiSha256':scope['signerSpkiSha256'],'state':'ACTIVE'}
            else:
                need(p['writer']==self.cfg['writer']);v=signed(getattr(hold,'native_observation',None),self.native)
                base={'domain':NATIVE,**common,'tenantId':self.tenant,'writer':p['writer'],'head':c['head'],'directoryHead':scope['directoryHead'],'resourceId':scope['resourceId'],'deviceId':scope['deviceId'],'installationLineageId':scope['installationLineageId'],'bootId':scope['bootId'],'sessionEpoch':scope['sessionEpoch'],'generation':scope['generation']}
                need(exact(v,' '.join([*base,'state','nativeFenceSha256','evidenceSha256','issuedMs','expiresMs'])) and all(v[k]==x for k,x in base.items()) and v['state'] in ('FENCED','DRAINED') and all(digest(v[k]) and v[k]!='0'*64 for k in ('nativeFenceSha256','evidenceSha256')));expiry=min(expiry,fresh(v,scope['deadlineMs']))
                result={'domain':'nexowire.lifecycle.writer-fence.v1',**common,**subset(v,['writer','state','head','directoryHead','nativeFenceSha256','evidenceSha256'])}
            return None,{**result,'issuedMs':ms(),'expiresMs':expiry}
        def finish(result):
            need(ms()<result['expiresMs'])
            if act.startswith('READ_V3_'):
                raw=canonical(result);sig=self.adapter.sign(raw);need(isinstance(sig,bytes) and len(sig)==64);self.signer.verify(sig,raw);need(ms()<result['expiresMs']);result={'payload':b64(raw),'signature':b64(sig)}
            out=finalize(result)
            # Original expiry remains controlling even if outer signing is slow.
            if act.startswith('READ_V3_'):need(ms()<parse(unb64(result['payload']))['expiresMs'])
            else:need(ms()<result['expiresMs'])
            return out
        return self.j.change(act,q,principal,self.adapter,operation,finish)
