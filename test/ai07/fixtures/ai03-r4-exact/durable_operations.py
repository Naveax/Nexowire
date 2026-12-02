"""Review-only durable writer reservation and one-use consume ACK issuance.
Same witness Journal.change and external checkpoint CAS, no extra ledger.
Independent registered evidence and remote signer transport are mandatory.
Wire contract is additive and requires AI01/AI02 review; no effect integration.
"""
import contextlib,http.client,ssl,threading,socket,time
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from provider import *
from binding import validate_runtime_registration,verify_original_envelope
from runtime_routes import WRITERS,signed,fresh,subset
WRITER='nexowire.lifecycle.ordinary-writer.provider.v1'
ISSUE='nexowire.lifecycle.consume-ack-issuance.provider.v1'
ACK_DOMAIN='nexowire.recovery.consume-ack.v1'
WRITER_EVIDENCE='nexowire.provider.ordinary-writer-evidence.v1'
ACK_EVIDENCE='nexowire.provider.consume-ack-evidence.v1'
WRITER_SCOPE='tenantId authorityId storeId ownerAccountId ownerEpoch directoryHead directoryId directoryGeneration restoreEpoch registrationSha256 deviceId installationLineageId resourceId bootId sessionEpoch generation fileIdentitySha256 writer operationId operationNonce intentSha256 head'.split()
ACTIONS={WRITER:{'RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER'},ISSUE:{'ISSUE_COMMITTED_ACK'}}

def config_check(c):
    v=c['durableOperations'];need(c['role']=='witness' and exact(v,'directoryOperatorKey writerKeys ackEvidenceKey ackSigner') and isinstance(v['writerKeys'],dict) and set(v['writerKeys'])==set(WRITERS))
    keys=[v['directoryOperatorKey'],v['ackEvidenceKey'],*v['writerKeys'].values()];pins=[c['signer']['spkiSha256'],c['tls']['serverSpkiSha256'],c['originalAuthorizationSigner']['spkiSha256']]
    for k in keys:need(exact(k,'publicKeyPem spkiSha256'));pub(k['publicKeyPem'],k['spkiSha256']);pins.append(k['spkiSha256'])
    ack=v['ackSigner'];need(exact(ack,'publicKeyPem spkiSha256 endpoint caFile certificateFile keyFile serverSpkiSha256'));pub(ack['publicKeyPem'],ack['spkiSha256']);pins.extend([ack['spkiSha256'],ack['serverSpkiSha256']]);need(digest(ack['serverSpkiSha256']) and len(pins)==len(set(pins)))
    # No private ACK signer key: keyFile is mTLS client credential only.
    u=urlsplit(ack['endpoint']);need(u.scheme=='https' and u.hostname and u.port and u.path=='/v1/lifecycle/sign-reserved-ack' and not(u.username or u.password or u.query or u.fragment))
    for f in ('caFile','certificateFile','keyFile'):need(Path(ack[f]).is_absolute() and Path(ack[f]).is_file())
    return set().union(*ACTIONS.values())

class RemoteAckSigner:
    def __init__(self,c):
        u=urlsplit(c['endpoint']);self.host=u.hostname;self.port=u.port;self.path=u.path;self.pin=c['serverSpkiSha256'];self.key=pub(c['publicKeyPem'],c['spkiSha256']);self.tls=ssl.create_default_context(cafile=c['caFile']);self.tls.minimum_version=self.tls.maximum_version=ssl.TLSVersion.TLSv1_3;self.tls.load_cert_chain(c['certificateFile'],c['keyFile'])
    def sign_reserved(self,request,ack):
        raw=canonical(request);need(len(raw)<=MAX);start=time.monotonic()
        with contextlib.closing(http.client.HTTPSConnection(self.host,self.port,context=self.tls,timeout=.75)) as con:
            con.connect();need(con.sock.version()=='TLSv1.3');cert=x509.load_der_x509_certificate(con.sock.getpeercert(binary_form=True));need(sha(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==self.pin)
            sock=con.sock
            def expire():
                with contextlib.suppress(OSError):sock.shutdown(socket.SHUT_RDWR)
            timer=threading.Timer(1.25,expire);timer.daemon=True;timer.start()
            try:
                con.request('POST',self.path,body=raw,headers={'Content-Type':'application/json','Connection':'close'});res=con.getresponse();need(res.status==200 and res.getheader('Content-Type')=='application/json' and not res.getheader('Transfer-Encoding') and not res.getheader('Content-Encoding'));out=parse(res.read(MAX+1))
            finally:timer.cancel()
        need(time.monotonic()-start<2 and ms()<ack['expiresMs']);need(signed(out,self.key)==ack);return out

class DurableOperations:
    def __init__(self,c,j,adapter):
        config_check(c);self.c=c;self.j=j;self.adapter=adapter;self.cfg=c['durableOperations'];self.tenant=getattr(getattr(adapter,'upstream',adapter),'instance',{}).get('tenantId');need(uid(self.tenant));self.regkey=pub(self.cfg['directoryOperatorKey']['publicKeyPem'],self.cfg['directoryOperatorKey']['spkiSha256']);self.writerkeys={k:pub(v['publicKeyPem'],v['spkiSha256']) for k,v in self.cfg['writerKeys'].items()};self.ackkey=pub(self.cfg['ackEvidenceKey']['publicKeyPem'],self.cfg['ackEvidenceKey']['spkiSha256']);self.signer=RemoteAckSigner(self.cfg['ackSigner'])
    def directory(self,hold):
        x=peer_journal(hold,self.j.a,self.j.s,'directory');r=x.get('registration');op=x.get('operatorDecision');need(isinstance(r,dict) and exact(op,'payload signature'));raw=unb64(op['payload'],16000);self.regkey.verify(unb64(op['signature'],64),REG.encode()+b'\0'+raw);need(parse(raw)==r and x['registrationSha256']==dh(r));rr=getattr(hold,'runtime_registration',None);need(isinstance(rr,dict));validate_runtime_registration(rr,self.c['instanceScope'],hold.owner);need(rr['registrationSha256']==dh(r) and rr['directoryGeneration']==r['generation'] and all(rr[k]==r[k] for k in ('authorityId','storeId','deviceId','installationLineageId','ownerAccountId','ownerEpoch','directoryHead','directoryId','restoreEpoch','installationId','enrollmentId')));return rr
    def run(self,q,path,principal,finalize):
        a,s=self.j.a,self.j.s;need(exact(q,'domain action authorityId storeId nonce payload') and q['domain'] in ACTIONS and q['action'] in ACTIONS[q['domain']]);act=q['action'];p=q['payload'];evidence=None
        if q['domain']==WRITER:need(path=='/v1/lifecycle/ordinary-writer' and exact(p,'scope'+(' reservationSha256 outcome terminalEvidenceSha256' if act=='SETTLE_ORDINARY_WRITER' else '')))
        else:need(path=='/v1/lifecycle/ack-issuance' and exact(p,'transition ack'));t=p['transition'];d=transition(t,a,s);need(t['kind']=='CONSUME')
        def operation(old,hold):
            nonlocal evidence
            validate_witness_state(old,a,s);rr=self.directory(hold);need(old['state']=='COMMITTED' and old['owner']==hold.owner and old.get('legacyPending') is None and not old.get('legacyUnknown'));x=dict(old)
            if q['domain']==WRITER:
                v=p['scope'];need(exact(v,' '.join(WRITER_SCOPE)) and v['tenantId']==self.tenant and v['writer'] in WRITERS and v['head']==old['head'] and old['active'] is None)
                need(all(v[k]==rr[k] for k in ('authorityId','storeId','ownerAccountId','ownerEpoch','directoryHead','directoryId','directoryGeneration','restoreEpoch','registrationSha256','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','generation')) and uid(v['operationId']) and all(digest(v[k]) and v[k]!='0'*64 for k in ('operationNonce','intentSha256','fileIdentitySha256')) and v['fileIdentitySha256']==getattr(hold,'enrolled_file_identity_sha256',None))
                receipt=getattr(hold,'ordinary_writer_evidence',None);ev=signed(receipt,self.writerkeys[v['writer']]);base={'domain':WRITER_EVIDENCE,'decision':'RESERVE_HELD_WRITER' if act=='RESERVE_ORDINARY_WRITER' else 'SETTLE_HELD_WRITER','scopeSha256':dh(v),'nonce':q['nonce'],'requestSha256':dh(q)}
                if act=='SETTLE_ORDINARY_WRITER':base.update(reservationSha256=p['reservationSha256'],outcome=p['outcome'],terminalEvidenceSha256=p['terminalEvidenceSha256'])
                need(exact(ev,' '.join([*base,'issuedMs','expiresMs'])) and all(ev[k]==val for k,val in base.items()));expiry=fresh(ev,ms()+5000)
                if act=='RESERVE_ORDINARY_WRITER':need(not ordinary_pending(old));rec={'scope':v,'reservationSha256':dh(v),'status':'PENDING','outcome':None,'terminalEvidenceSha256':None}
                else:
                    rec=old.get('ordinaryWriter');need(rec is not None and rec['status'] in ('PENDING','UNKNOWN') and rec['scope']==v and rec['reservationSha256']==p['reservationSha256'] and p['outcome'] in ('APPLIED','NO_EFFECT') and digest(p['terminalEvidenceSha256']) and p['terminalEvidenceSha256']!='0'*64);rec={**rec,'status':'SETTLED','outcome':p['outcome'],'terminalEvidenceSha256':p['terminalEvidenceSha256']}
                x['ordinaryWriter']={**rec,'proofSha256':dh(receipt),'proofExpiresMs':expiry};return x,{'status':rec['status'],'reservationSha256':rec['reservationSha256'],'effectAuthorized':False}
            need(not ordinary_pending(old) and old['active']==t and old['transition']==t and old['transitionSha256']==d and old['head']==t['next'])
            scope=t['scope'];verify_original_envelope(getattr(hold,'original_authorization',None),scope,rr,self.c['originalAuthorizationSigner']);ack=p['ack'];need(exact(ack,'domain scope leaseId head state issuedMs expiresMs') and ack['domain']==ACK_DOMAIN and ack['scope']==scope and ack['leaseId']==t['leaseId'] and ack['head']==t['next'] and ack['state']=='CONSUMED');expiry=fresh(ack,scope['deadlineMs'])
            evidence=getattr(hold,'ack_commit_evidence',None);ev=signed(evidence,self.ackkey);base={'domain':ACK_EVIDENCE,'decision':'EXACT_CONSUME_COMMITTED_AND_FENCE_HELD','tenantId':self.tenant,'consumeSha256':d,'ackSha256':dh(ack),'nonce':q['nonce'],'requestSha256':dh(q),'registrationSha256':rr['registrationSha256']}
            need(exact(ev,' '.join([*base,'pgCommitSha256','nativeFenceSha256','originalConsentSha256','issuedMs','expiresMs'])) and all(ev[k]==v for k,v in base.items()) and all(digest(ev[k]) and ev[k]!='0'*64 for k in ('pgCommitSha256','nativeFenceSha256','originalConsentSha256')));proof_expiry=fresh(ev,scope['deadlineMs']);need(ack['expiresMs']<=proof_expiry);expiry=min(expiry,proof_expiry)
            x['ackIssuance']={'consumeSha256':d,'ackSha256':dh(ack),'requestNonce':q['nonce'],'proofSha256':dh(evidence),'expiresMs':expiry}
            return x,{'ack':ack,'issuance':x['ackIssuance']}
        def finish(result):
            if act!='ISSUE_COMMITTED_ACK':return finalize(result)
            # Journal COMMIT and external confirmation happened before this
            # single outbound signer call. Any failure burns this attempt.
            need(ms()<result['issuance']['expiresMs']);request={'domain':ISSUE,'action':'SIGN_RESERVED_ACK','authorityId':a,'storeId':s,'nonce':q['nonce'],'payload':{**result,'evidence':evidence}}
            signature=self.signer.sign_reserved(request,result['ack']);need(ms()<result['issuance']['expiresMs']);return finalize({'status':'ACK_ISSUED_ONCE','ack':signature,'issuanceSha256':dh(result['issuance'])})
        return self.j.change(act,q,principal,self.adapter,operation,finish)
