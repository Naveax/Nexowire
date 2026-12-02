"""Verification-only bindings for the existing V3 provider.

No registration authority, signer, effect ACK, native callback or fallback.
The caller of these checks must obtain the registration and archived envelope
from the independently authenticated provider, not from Agent request fields.
"""
from provider import *

ORIGINAL='nexowire.recovery.original-authorization.v1'
REGISTERED='authorityId storeId ownerAccountId ownerEpoch directoryHead deviceId installationLineageId resourceId bootId sessionEpoch generation'.split()
IDS='authorityId storeId ownerAccountId deviceId installationLineageId resourceId bootId sessionEpoch authorizationId attemptId requestId'.split()
HASHES='directoryHead transactionSha256 challenge requestSha256 bindingSha256 signerSpkiSha256'.split()
FIELDS=IDS+HASHES+['ownerEpoch','generation','purpose','deadlineMs']
REG_IDS='directoryId restoreEpoch installationId enrollmentId grantOwnerId deviceEpoch'.split()
REG_FIELDS=REGISTERED+REG_IDS+['directoryGeneration','registrationSha256']


def verify_original_envelope(raw, expected_scope, registration_record, issuer_pin, *, now=None):
    """AI02 8e865765 exact envelope verification. Non-authorizing.

    Verification is not admission: external ownership, archived consent, native
    exclusion, pending CAS and restore continuity must still be established.
    """
    now=ms() if now is None else now
    need(integer(now) and isinstance(raw,bytes) and 32<=len(raw)<=8192)
    need(exact(issuer_pin,'publicKeyPem spkiSha256'))
    key=pub(issuer_pin['publicKeyPem'],issuer_pin['spkiSha256'])
    env=parse(raw);need(exact(env,'payload signature'))
    payload=unb64(env['payload'],8192);sig=unb64(env['signature'],64)
    need(len(sig)==64);key.verify(sig,payload)
    signed=parse(payload);need(exact(signed,'domain scope') and signed['domain']==ORIGINAL)
    scope=signed['scope'];need(exact(scope,' '.join(FIELDS)))
    need(all(uid(scope[k]) for k in IDS) and all(digest(scope[k]) for k in HASHES))
    need(seq(scope['ownerEpoch'],True) and seq(scope['generation'],True))
    need(scope['purpose'] in ('rollback','coordinated-uninstall') and integer(scope['deadlineMs']) and 0<scope['deadlineMs']-now<=30000)
    need(scope['signerSpkiSha256']==issuer_pin['spkiSha256'])
    need(exact(registration_record,' '.join(REG_FIELDS)))
    need(all(uid(registration_record[k]) for k in REG_IDS) and seq(registration_record['directoryGeneration'],True) and digest(registration_record['registrationSha256']))
    need(all(scope[k]==registration_record[k] for k in REGISTERED))
    expected={**scope,'envelopeSha256':sha(raw)}
    need(expected_scope==expected)
    return {'status':'ORIGINAL_ENVELOPE_SIGNATURE_MATCHED','scopeSha256':dh(expected),'envelopeSha256':sha(raw),'authorityGranted':False,'consentVerified':False,'effectAuthorized':False}


INSTANCE_FIELDS='authorityId storeId deviceId installationLineageId'.split()

def instance_scope(record):
    need(exact(record,' '.join(INSTANCE_FIELDS)) and all(uid(record[k]) for k in INSTANCE_FIELDS))
    return dict(record)


def check_instance_record(value,expected):
    # Do not infer lineage from installation ID or tenant from owner string.
    need(isinstance(value,dict) and all(value.get(k)==expected[k] for k in INSTANCE_FIELDS))


def validate_runtime_registration(r,scope,owner):
    check_instance_record(r,scope)
    need(exact(r,' '.join(REG_FIELDS)))
    need(all(uid(r[k]) for k in REG_IDS+['resourceId','bootId','sessionEpoch','ownerAccountId']))
    need(all(seq(r[k],True) for k in ('ownerEpoch','generation','directoryGeneration')) and digest(r['registrationSha256']) and digest(r['directoryHead']))
    need(identity(owner)=={k:r[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')})


class BoundGate:
    """Additional instance isolation within the existing external hold.

    This wrapper does not implement the upstream hold, checkpoint CAS or signer.
    The upstream registration must already be independently authenticated.
    """
    def __init__(self,upstream,scope,issuer_pin):
        self.upstream=upstream;self.scope=instance_scope(scope)
        need(exact(issuer_pin,'publicKeyPem spkiSha256'));pub(issuer_pin['publicKeyPem'],issuer_pin['spkiSha256'])
        self.issuer_pin=dict(issuer_pin)
    @contextlib.contextmanager
    def hold(self,role,a,s,action,principal,request,checkpoint,state):
        need(a==self.scope['authorityId'] and s==self.scope['storeId'])
        t=request.get('transition')
        if isinstance(t,dict) and 'scope' in t:check_instance_record(t['scope'],self.scope)
        if role=='directory' and action=='REGISTER':
            # Signature and generation are verified by Directory.run itself.
            check_instance_record(parse(unb64(request['decision']['payload'],16000)),self.scope)
        if role=='witness':
            for name in ('transition','active'):
                prior=state.get(name)
                if prior is not None:check_instance_record(prior['scope'],self.scope)
        else:
            prior=state.get('registration')
            if prior is not None:check_instance_record(prior,self.scope)
        with self.upstream.hold(role,a,s,action,principal,request,checkpoint,state) as custody:
            # This record is obtained from upstream custody, not the request.
            r=getattr(custody,'runtime_registration',None)
            check_instance_record(r,self.scope)
            validate_runtime_registration(r,self.scope,custody.owner)
            if role=='directory' and action=='CURRENT_REGISTRATION':
                # An old valid local registration is not the current externally
                # authenticated registration, even if its instance scope matches.
                need(prior is not None and state['registrationSha256']==dh(prior)==r['registrationSha256'])
                for k in ('directoryId','restoreEpoch','installationId','enrollmentId','ownerAccountId','ownerEpoch','directoryHead'):need(prior[k]==r[k])
                need(prior['generation']==r['directoryGeneration'])
            # Check the durable original, not an authorization reissued from
            # the requested scope. No signature result is exposed to the Agent.
            if role=='witness' and action in ('PREPARE_PENDING','COMPARE_APPEND') and t['kind']=='CONSUME':
                verify_original_envelope(getattr(custody,'original_authorization',None),t['scope'],r,self.issuer_pin)
            yield custody
    def sign(self,raw):
        return self.upstream.sign(raw)
    @contextlib.contextmanager
    def bootstrap(self,role,a,s,approval):
        # Preserve explicit operator bootstrap only with independent registered
        # mapping and actual external custody; never synthesize a genesis.
        need(role in ('witness','directory') and a==self.scope['authorityId'] and s==self.scope['storeId'])
        need(isinstance(approval,bytes) and 32<=len(approval)<=MAX and callable(getattr(self.upstream,'bootstrap',None)))
        with self.upstream.bootstrap(role,a,s,approval) as custody:
            validate_runtime_registration(getattr(custody,'runtime_registration',None),self.scope,custody.owner)
            if role=='witness':need(custody.initial_state['owner']==custody.owner)
            yield custody
