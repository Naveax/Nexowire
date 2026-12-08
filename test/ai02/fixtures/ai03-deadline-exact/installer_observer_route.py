"""Only the existing MANUAL writer-evidence read route. No listener, signing key,
mutation, or new ledger. The existing external gate supplies the enrolled
independent observer; absent actual provisioning this action is denied.
"""
import time, contextlib
from provider import *
from binding import validate_runtime_registration, INSTANCE_FIELDS
from cryptography import x509
from installer_correspondence_observer import InstallerCorrespondenceObserver
from durable_operations import WRITER_SCOPE
ACTION='READ_INSTALLER_OBSERVER_CORRESPONDENCE'
DOMAIN='nexowire.lifecycle.boundary.provider.v1'
PATH='/v1/lifecycle/writer-evidence'
REG_FIELDS='authorityId storeId ownerAccountId ownerEpoch directoryHead directoryId directoryGeneration restoreEpoch registrationSha256 deviceId installationLineageId resourceId bootId sessionEpoch generation'.split()

def config_observer(c,known_pins):
    # Other deployment pins (other writers, witness, effect, client TLS) come
    # from trusted configuration, not a request. This does not provision them.
    v=c['runtime'];o=v['installerObserver'];need(c['role']=='directory' and v['mode']=='writer' and v['writer']=='MANUAL')
    need(exact(o,'publicKeyPem spkiSha256 forbiddenSpkiSha256') and isinstance(o['forbiddenSpkiSha256'],list) and 1<=len(o['forbiddenSpkiSha256'])<=128 and all(digest(k) and k!='0'*64 for k in o['forbiddenSpkiSha256']))
    pub(o['publicKeyPem'],o['spkiSha256']);need(o['spkiSha256'] not in [*known_pins,*o['forbiddenSpkiSha256']]);return o

def run_observer(runtime,q,path,principal,certificate,finalize,cancelled,deadline_ns,*,pre_sign_deadline_ns):
    cfg=runtime.cfg;need('installerObserver' in cfg and cfg['mode']=='writer' and cfg['writer']=='MANUAL')
    o=cfg['installerObserver'];pin=o['spkiSha256']
    client_key=x509.load_der_x509_certificate(certificate).public_key();need(sha(client_key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))!=pin)
    need(path==PATH and exact(q,'domain action authorityId storeId nonce payload') and q['domain']==DOMAIN and q['action']==ACTION and q['nonce']!='0'*64)
    p=q['payload'];need(exact(p,'writer scope challenge observerSpkiSha256') and p['writer']=='MANUAL' and p['observerSpkiSha256']==pin)
    s=p['scope'];need(exact(s,' '.join(WRITER_SCOPE)) and s['writer']=='MANUAL' and s['tenantId']==runtime.tenant and s['authorityId']==runtime.j.a and s['storeId']==runtime.j.s)
    def live():need(not cancelled() and time.monotonic_ns()<deadline_ns)
    live();observer=None
    stack=contextlib.ExitStack()
    def operation(old,hold):
        nonlocal observer
        live();need(not getattr(hold,'reboot_recovery_registration',None))
        rr=getattr(hold,'runtime_registration',None);need(isinstance(rr,dict))
        if getattr(hold,'selected_entry',None) is not None:
            from multi_device import device_entry_record, MultiDeviceGate
            need(isinstance(runtime.adapter,MultiDeviceGate))
            reg,op,current=device_entry_record(hold.selected_entry);need(current==rr and hold.selected_entry['fileIdentitySha256']==s['fileIdentitySha256'])
            validate_runtime_registration(rr,{k:reg[k] for k in INSTANCE_FIELDS},hold.owner)
        else:
            need('multiDevice' not in runtime.c)
            validate_runtime_registration(rr,runtime.c['instanceScope'],hold.owner)
            reg=old.get('registration');op=old.get('operatorDecision');need(isinstance(reg,dict) and exact(op,'payload signature'))
            raw=unb64(op['payload'],16000);runtime.regkey.verify(unb64(op['signature'],64),REG.encode()+b'\0'+raw)
            need(parse(raw)==reg and old['registrationSha256']==dh(reg)==rr['registrationSha256'] and rr['directoryGeneration']==reg['generation'] and all(rr[k]==reg[k] for k in ('authorityId','storeId','deviceId','installationLineageId','ownerAccountId','ownerEpoch','directoryHead','directoryId','restoreEpoch','installationId','enrollmentId')))
        need(reg['issuerSpkiSha256']==runtime.c['originalAuthorizationSigner']['spkiSha256'] and all(s[k]==rr[k] for k in REG_FIELDS) and s['fileIdentitySha256']==getattr(hold,'enrolled_file_identity_sha256',None))
        w=peer_journal(hold,runtime.j.a,runtime.j.s,'witness');validate_witness_state(w,runtime.j.a,runtime.j.s)
        need(w['state']=='COMMITTED' and w['owner']==hold.owner and w['head']==s['head'] and w['active'] is None and not ordinary_pending(w) and w.get('pendingJob') is None and w.get('legacyPending') is None and not w.get('legacyUnknown'))
        observer=getattr(hold,'installer_correspondence_observer',None)
        need(type(observer) is InstallerCorrespondenceObserver and observer._pin==pin and observer._peer==principal and parse(observer._enrolled)['scope']==s)
        live();inner=stack.enter_context(observer.observe(canonical(p['challenge']),principal,cancelled,outer_deadline_ns=deadline_ns,outer_nonce=q['nonce'],outer_request_sha=dh(q),pre_sign_deadline_ns=pre_sign_deadline_ns));return None,inner
    def finish(inner):
        live();out=finalize(inner)
        # Complete the native post-outer-sign check before releasing CAS.
        stack.close();live();return out
    with stack:
        out=runtime.j.change(ACTION,q,principal,runtime.adapter,operation,finish,live_guard=lambda stage:live())
    live();inner=parse(unb64(parse(out)['payload']))['result'];need(ms()<parse(inner['payload'].encode('ascii'))['expiresMs']);return out
