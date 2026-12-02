"""Detached V3 witness storage and authenticated service component.
No effect ACK, native operation, grant issuer, or default trust provider.
"""
import base64, binascii, contextlib, hashlib, json, re, sqlite3, time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, ec

CANONICAL='5d03f105b5a67960f3a7d3468cf03a1fe061c7c2'
AI02='5bee84db121bc6ec1fa16a859d2d1429e7cf2700'
MAX=32768
READ='nexowire.lifecycle.witness.readback.v1'
MUT='nexowire.lifecycle.witness.transition.v1'
LEG='nexowire.lifecycle.legacy-terminal.provider.v1'
REG='nexowire.owner-directory.registration.operator.v1'
UUID=re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
HEX=re.compile(r'[0-9a-f]{64}')
ZERO='00000000-0000-0000-0000-000000000000'
class Denied(Exception): pass
def need(x):
    if not x: raise Denied('PROVIDER_DENIED')
def uid(x): return isinstance(x,str) and bool(UUID.fullmatch(x)) and x!=ZERO
def digest(x): return isinstance(x,str) and bool(HEX.fullmatch(x))
def seq(x,positive=False): return isinstance(x,str) and bool(re.fullmatch(r'0|[1-9][0-9]{0,18}',x)) and int(x)<=9223372036854775807 and (not positive or x!='0')
def ms(): return time.time_ns()//1000000
def integer(x): return type(x) is int and 0<=x<=9007199254740991
def exact(x,keys): return isinstance(x,dict) and set(x)==set(keys.split())
def canonical(x):
    # V3 wire fields are ASCII; reject floats and non-ASCII rather than
    # silently produce bytes different from JSON.stringify / UTF-16 sorting.
    def check(v):
        if isinstance(v,str): need(v.isascii() and all(32<=ord(c)<=126 or c in '\n\r\t' for c in v))
        elif isinstance(v,dict):
            for k,z in v.items(): check(k);check(z)
        elif isinstance(v,list):
            for z in v: check(z)
        else: need(v is None or type(v) is bool or integer(v))
    check(x)
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
def sha(x): return hashlib.sha256(x).hexdigest()
def dh(x): return sha(canonical(x))
def parse(raw):
    need(isinstance(raw,bytes) and len(raw)<=MAX)
    try:obj=json.loads(raw)
    except (ValueError,UnicodeError):raise Denied('CANONICAL_JSON_DENIED') from None
    need(canonical(obj)==raw);return obj

def b64(x): return base64.urlsafe_b64encode(x).decode().rstrip('=')
def unb64(x,limit=MAX):
    need(isinstance(x,str) and bool(re.fullmatch(r'[A-Za-z0-9_-]+',x)))
    try:v=base64.urlsafe_b64decode(x+'='*((-len(x))%4))
    except (ValueError,binascii.Error):raise Denied('BASE64_DENIED') from None
    need(len(v)<=limit and b64(v)==x);return v

def pub(pem,pin,kind='ed25519'):
    need(isinstance(pem,str) and bool(re.fullmatch(r'-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*',pem)) and digest(pin))
    k=serialization.load_pem_public_key(pem.encode())
    need(isinstance(k,ed25519.Ed25519PublicKey) if kind=='ed25519' else isinstance(k,ec.EllipticCurvePublicKey) and isinstance(k.curve,ec.SECP256R1))
    need(sha(k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==pin)
    return k

def head(v):
    need(exact(v,'sequence hash') and seq(v['sequence']) and digest(v['hash']));return v

def identity(v):
    need(exact(v,'ownerAccountId ownerEpoch directoryHead') and uid(v['ownerAccountId']) and seq(v['ownerEpoch'],True) and digest(v['directoryHead']));return v

def operator(t):
    x=t['scope'] if t['kind']=='CONSUME' else t['operator']
    return {k:x[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')}

def transition(t,a,s):
    need(isinstance(t,dict) and t.get('kind') in ('CONSUME','TERMINAL'))
    kind=t['kind'];need(exact(t,'kind scope leaseId previous next'+(' originalConsume terminal operator' if kind=='TERMINAL' else '')))
    v=t['scope'];need(exact(v,'authorityId storeId ownerAccountId ownerEpoch directoryHead deviceId installationLineageId resourceId bootId sessionEpoch generation purpose transactionSha256 authorizationId attemptId requestId challenge requestSha256 bindingSha256 envelopeSha256 signerSpkiSha256 deadlineMs'))
    need(v['authorityId']==a and v['storeId']==s and uid(t['leaseId']))
    for k in ('ownerAccountId','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','authorizationId','attemptId','requestId'): need(uid(v[k]))
    for k in ('directoryHead','transactionSha256','challenge','requestSha256','bindingSha256','envelopeSha256','signerSpkiSha256'): need(digest(v[k]))
    need(seq(v['ownerEpoch'],True) and seq(v['generation'],True) and integer(v['deadlineMs']) and v['purpose'] in ('rollback','coordinated-uninstall'))
    prev=head(t['previous']);nxt=head(t['next']);need(int(nxt['sequence'])==int(prev['sequence'])+1)
    body=[kind,v,t['leaseId']]
    if kind=='TERMINAL':
        orig=head(t['originalConsume']);term=t['terminal'];identity(t['operator'])
        need(int(orig['sequence'])<=int(prev['sequence']) and exact(term,'outcome evidenceSha256') and term['outcome'] in ('APPLIED','NO_EFFECT') and digest(term['evidenceSha256']))
        body += [orig,term,t['operator']]
    need(nxt['hash']==dh(['nexowire.lifecycle.transition.v1',prev['sequence'],prev['hash'],nxt['sequence'],body]))
    return dh(['nexowire.lifecycle.pending.v1',t])

SCHEMA='''CREATE TABLE journal(seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, state BLOB NOT NULL) STRICT;
CREATE TRIGGER journal_no_update BEFORE UPDATE ON journal BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER journal_no_delete BEFORE DELETE ON journal BEGIN SELECT RAISE(ABORT,'immutable'); END;'''
class Journal:
    """Single durable witness journal OR directory journal, never the PG recovery ledger.
    No auto-init, no reset, no deletion. External checkpoint/custody required on every service operation.
    """
    def __init__(self,path,role,a,s):
        need(role in ('witness','directory') and uid(a) and uid(s));self.path=Path(path).resolve();self.role=role;self.a=a;self.s=s
    def connect(self):
        need(self.path.is_file());db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=1,isolation_level=None)
        try:
            need(db.execute('PRAGMA journal_mode').fetchone()[0]=='wal');db.execute('PRAGMA synchronous=FULL');need(db.execute('PRAGMA synchronous').fetchone()[0]==2)
            db.execute('PRAGMA busy_timeout=1000');db.execute('PRAGMA trusted_schema=OFF');return db
        except BaseException: db.close();raise
    def initialize(self,state):
        # Protected operator bootstrap only, called after independent gate accepts
        # existing genesis / migration. Never invoked from HTTP or startup.
        need(not self.path.exists() and self.path.parent.is_dir())
        import os
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        db=sqlite3.connect(self.path,isolation_level=None)
        try:
            need(db.execute('PRAGMA journal_mode=WAL').fetchone()[0]=='wal');db.execute('PRAGMA synchronous=FULL');db.executescript(SCHEMA)
            db.execute('BEGIN IMMEDIATE');self.write(db,None,state);db.execute('COMMIT')
        finally: db.close()
    def latest(self,db):
        # Verify whole chain on every operation (bounded small service; no pruning).
        # Detect accidental corruption, NOT restoration of an entire valid prefix.
        last=None
        for n,prev,h,raw in db.execute('SELECT seq,previous,digest,state FROM journal ORDER BY seq'):
            need(n==(1 if last is None else last[0]+1) and prev==('0'*64 if last is None else last[1]))
            need(h==dh(['nexowire.provider.journal.v1',self.role,self.a,self.s,str(n),prev,sha(raw)]));last=(n,h,parse(raw))
        need(last is not None);return last
    def write(self,db,last,state):
        n=1 if last is None else last[0]+1;prev='0'*64 if last is None else last[1];raw=canonical(state);need(len(raw)<=MAX)
        h=dh(['nexowire.provider.journal.v1',self.role,self.a,self.s,str(n),prev,sha(raw)])
        db.execute('INSERT INTO journal VALUES (?,?,?,?)',(n,prev,h,raw));return n,h,state
    def change(self,action,request,principal,gate,fn,finalize=None):
        """Gate must hold independent restore/current directory/authorization CAS across local commit.
        Its acknowledge hook must durably confirm exact new journal checkpoint before response.
        Never treat a failed or missing hook as authorization. No default gate.
        """
        need(request.get('authorityId')==self.a and request.get('storeId')==self.s and request.get('action')==action and digest(request.get('nonce')))
        with contextlib.closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE');last=self.latest(db)
            try:
                with gate.hold(self.role,self.a,self.s,action,principal,request,{'sequence':str(last[0]),'hash':last[1]},last[2]) as custody:
                    need(custody is not None and callable(getattr(custody,'committed',None)) and callable(getattr(custody,'prepare',None)))
                    state,result=fn(last[2],custody)
                    if self.role=='witness' and action=='PREPARE_PENDING' and request['transition']['kind']=='CONSUME':
                        scope=request['transition']['scope']
                        for (raw,) in db.execute('SELECT state FROM journal'):
                            old=parse(raw);t=old.get('transition')
                            if t and t['kind']=='CONSUME':
                                prior=t['scope'];need(all(prior[k]!=scope[k] for k in ('transactionSha256','authorizationId','attemptId','requestId')) and t['leaseId']!=request['transition']['leaseId'])
                    if action in ('RESERVE_ORDINARY_WRITER','ISSUE_COMMITTED_ACK'):
                        # Existing immutable journal is the replay tombstone.
                        for (raw,) in db.execute('SELECT state FROM journal'):
                            prior=parse(raw)
                            if action=='RESERVE_ORDINARY_WRITER':
                                old=prior.get('ordinaryWriter');new=state['ordinaryWriter']
                                if old is not None:
                                    need(all(old['scope'][k]!=new['scope'][k] for k in ('operationId','operationNonce','intentSha256')))
                            else:
                                old=prior.get('ackIssuance');new=state['ackIssuance']
                                if old is not None:need(old['consumeSha256']!=new['consumeSha256'])
                    if action in ('RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER'):need(ms()<state['ordinaryWriter']['proofExpiresMs'])
                    if action=='ISSUE_COMMITTED_ACK':need(ms()<state['ackIssuance']['expiresMs'])
                    end=last if state is None else self.write(db,last,state)
                    if state is not None:
                        custody.prepare({'sequence':str(end[0]),'hash':end[1]})
                        if action in ('PREPARE_PENDING','COMPARE_APPEND') and request['transition']['kind']=='CONSUME':need(ms()<request['transition']['scope']['deadlineMs'])
                        if action in ('PREPARE_FROZEN_TERMINAL','APPEND_FROZEN_TERMINAL'):need(ms()<state['legacyProofExpiresMs'])
                        if action=='REGISTER':need(ms()<state['registration']['expiresMs'])
                        if action in ('RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER'):need(ms()<state['ordinaryWriter']['proofExpiresMs'])
                        if action=='ISSUE_COMMITTED_ACK':need(ms()<state['ackIssuance']['expiresMs'])
                    db.execute('COMMIT') # durable before any reply/signature
                    custody.committed({'sequence':str(end[0]),'hash':end[1]})
                    # Keep the external hold until the exact response has been signed.
                    # A failed/late signer leaves the committed record intact.
                    return result if finalize is None else finalize(result)
            except BaseException:
                if db.in_transaction: db.execute('ROLLBACK')
                raise

def peer_journal(custody,a,s,role):
    row=getattr(custody,role+'_journal_row',None)
    need(exact(row,'sequence previous digest state') and seq(row['sequence'],True) and digest(row['previous']) and digest(row['digest']))
    need(row['digest']==dh(['nexowire.provider.journal.v1',role,a,s,row['sequence'],row['previous'],sha(canonical(row['state']))]))
    need(callable(getattr(custody,'verify_peer',None)))
    custody.verify_peer({'sequence':row['sequence'],'hash':row['digest']});return row['state']

def ordinary_pending(x):
    return x.get('ordinaryWriter') is not None and x['ordinaryWriter']['status'] in ('PENDING','UNKNOWN')

class Witness:
    def __init__(self,j,legacy_keys=None): self.j=j;self.legacy_keys=legacy_keys
    def snapshot(self,x,owner=None):
        if x['state']=='UNANCHORED': owner={'ownerAccountId':None,'ownerEpoch':None,'directoryHead':(owner or x['owner'])['directoryHead']}
        return {'authorityId':self.j.a,'storeId':self.j.s,'head':x['head'],'state':x['state'],'transitionSha256':x['transitionSha256'],**(owner or x['owner']),'issuedMs':ms(),'expiresMs':ms()+2000}
    def run(self,q,principal,gate,finalize=None):
        action=q['action'];a,s=self.j.a,self.j.s
        if action=='READBACK': need(exact(q,'authorityId storeId action nonce domain') and q['domain']==READ)
        elif action in ('PREPARE_PENDING','COMPARE_APPEND','FREEZE_UNKNOWN'):
            need(exact(q,'authorityId storeId action nonce domain transition transitionSha256'+(' reason' if action=='FREEZE_UNKNOWN' else '')) and q['domain']==MUT)
            t=q['transition'];d=transition(t,a,s);need(d==q['transitionSha256'])
            if action=='FREEZE_UNKNOWN': need(isinstance(q['reason'],str) and bool(re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}',q['reason'])))
        elif action=='READ_FROZEN':
            need(exact(q,'authorityId storeId action nonce domain local operatorEvidence') and q['domain']==MUT);head(q['local']);need(len(unb64(q['operatorEvidence'],8192))>=32)
        else: raise Denied('PROVIDER_ACTION_UNAVAILABLE')
        def operation(old,custody):
            validate_witness_state(old,a,s)
            # Current directory identity is supplied by the independently held
            # gate, not copied from the Agent request. Freeze may use old identity.
            own=identity(custody.owner) if action!='FREEZE_UNKNOWN' else old['owner']
            x=dict(old)
            if action=='READBACK': return None,{'snapshot':self.snapshot(old,own)}
            need(not ordinary_pending(old))
            if action=='READ_FROZEN':
                t0=old['transition'];need(old.get('legacyPending') is None and old.get('legacyHistory') is None and old['state']=='FROZEN' and t0 is not None and old['head']==t0['next'] and q['local'] in (t0['previous'],t0['next']) and old['transitionSha256']==transition(t0,a,s));return None,{'snapshot':self.snapshot(old,own),'transition':t0}
            if action!='FREEZE_UNKNOWN':
                need(own==operator(t));need(t['kind']=='TERMINAL' or 0<t['scope']['deadlineMs']-ms()<=30000)
                # A genuine gate must validate original authorization, exact
                # native fence, generation and terminal evidence for THIS action.
            if action=='PREPARE_PENDING':
                need(old['state']=='COMMITTED' and old['head']==t['previous'])
                active=old['active']
                if t['kind']=='CONSUME': need(active is None)
                else: need(active is not None and active['scope']==t['scope'] and active['leaseId']==t['leaseId'] and active['next']==t['originalConsume'])
                x.update(state='PENDING',transition=t,transitionSha256=d,owner=own)
            elif action=='COMPARE_APPEND':
                need(old['state']=='PENDING' and old['transitionSha256']==d and old['transition']==t and old['head']==t['previous'])
                x.update(state='COMMITTED',head=t['next'],owner=own,active=t if t['kind']=='CONSUME' else None)
            else:
                # No new unknown attempt manufactured from caller data. Lost
                # prepare with no durable record is denied; client stays UNKNOWN.
                need(old['transition']==t and old['transitionSha256']==d and old['head'] in (t['previous'],t['next']) and old['state'] in ('PENDING','COMMITTED','FROZEN'))
                x.update(state='FROZEN')
            return x,{'snapshot':self.snapshot(x)}
        return self.j.change(action,q,principal,gate,operation,finalize)

# Registration metadata only: no grant, challenge, consent, or V3 directory proof.
# Operator-signed decision is required independently of TLS principal. This
# additive registration endpoint is not a replacement for AI02 V3 proof routes.
def registration(r,a,s):
    need(exact(r,'authorityId storeId directoryId generation restoreEpoch directoryHead ownerAccountId ownerEpoch grantGeneration revokeEpoch deviceId installationId installationLineageId enrollmentId issuerPublicKeyPem issuerSpkiSha256 authenticatorPublicKeyPem authenticatorSpkiSha256 rpId credentialId windowsUserSid previousRegistrationSha256 issuedMs expiresMs'))
    need(r['authorityId']==a and r['storeId']==s)
    for k in ('directoryId','restoreEpoch','ownerAccountId','deviceId','installationId','installationLineageId','enrollmentId'):need(uid(r[k]))
    need(seq(r['generation'],True) and int(r['generation'])<=9007199254740991 and seq(r['ownerEpoch'],True) and int(r['ownerEpoch'])<=9007199254740991 and digest(r['previousRegistrationSha256']) and digest(r['directoryHead']) and integer(r['grantGeneration']) and r['grantGeneration']>0 and integer(r['revokeEpoch']))
    # PEM strings are encoded with literal LF; canonical JSON escapes them.
    pub(r['issuerPublicKeyPem'],r['issuerSpkiSha256']);pub(r['authenticatorPublicKeyPem'],r['authenticatorSpkiSha256'],'ec')
    need(r['issuerSpkiSha256']!=r['authenticatorSpkiSha256'] and isinstance(r['rpId'],str) and len(r['rpId'])<=253 and bool(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+',r['rpId'])) and bool(re.fullmatch(r'S-1-[0-9]+(?:-[0-9]+)+',r['windowsUserSid'])) and len(unb64(r['credentialId'],1024))>0)
    need(integer(r['issuedMs']) and integer(r['expiresMs']) and r['issuedMs']<=ms()<r['expiresMs'] and 0<r['expiresMs']-r['issuedMs']<=30000)
    return r

class Directory:
    def __init__(self,j,registration_key): self.j=j;self.key=registration_key
    def run(self,q,principal,gate,finalize=None):
        a,s=self.j.a,self.j.s;action=q['action']
        need(q['domain']==REG)
        if action=='REGISTER':
            need(exact(q,'authorityId storeId domain action nonce decision') and exact(q['decision'],'payload signature'))
            raw=unb64(q['decision']['payload'],16000);sig=unb64(q['decision']['signature'],64)
            self.key.verify(sig,REG.encode()+b'\0'+raw);r=registration(parse(raw),a,s)
        elif action=='CURRENT_REGISTRATION': need(exact(q,'authorityId storeId domain action nonce'))
        else:raise Denied('PROVIDER_ACTION_UNAVAILABLE')
        def operation(old,custody):
            if action=='CURRENT_REGISTRATION':
                need(old['registration'] is not None);return None,{'registration':old['registration'],'registrationSha256':old['registrationSha256'],'operatorDecision':old['operatorDecision'],'authorityGranted':False}
            # The external adapter holds the same authority/store as the
            # witness. Actual peer row is required for rotation on this path.
            if callable(getattr(custody,'verify_peer',None)):
                peer=peer_journal(custody,a,s,'witness');validate_witness_state(peer,a,s)
                need(peer['state'] in ('COMMITTED','UNANCHORED') and peer['active'] is None and not ordinary_pending(peer))
            prior=old['registration'];need(r['previousRegistrationSha256']==old['registrationSha256'])
            need(int(r['generation'])==(1 if prior is None else int(prior['generation'])+1))
            if prior is not None:
                need(r['directoryId']==prior['directoryId'] and r['deviceId']==prior['deviceId'] and r['installationLineageId']==prior['installationLineageId'] and int(r['ownerEpoch'])>=int(prior['ownerEpoch']))
                changed=any(r[k]!=prior[k] for k in ('ownerAccountId','installationId','enrollmentId','issuerSpkiSha256','authenticatorSpkiSha256','credentialId','rpId','windowsUserSid','restoreEpoch'))
                need(r['directoryHead']!=prior['directoryHead'])
                if changed: need(int(r['ownerEpoch'])>int(prior['ownerEpoch']))
                if r['ownerEpoch']==prior['ownerEpoch']:need(r['grantGeneration']>=prior['grantGeneration'] and r['revokeEpoch']>=prior['revokeEpoch'])
            need(ms()<r['expiresMs'])
            new={'registration':r,'registrationSha256':dh(r),'operatorDecision':q['decision']}
            return new,{'registrationSha256':new['registrationSha256'],'generation':r['generation'],'authorityGranted':False}
        return self.j.change(action,q,principal,gate,operation,finalize)

# Same frozen witness journal and existing legacy terminal digest, never a
# second authority. This storage layer does not verify native proof bundles;
# the mandatory custody gate must perform the independently authenticated
# proof and atomic owner-directory checks before either commit.
LEG_BOUND='authorityId storeId kind rowId originalSha256 jobSha256 originalState previousSequence previousHash'.split()
LEG_TAIL='outcome evidenceSha256 ownerAccountId ownerEpoch directoryHead frozenWitnessSha256'.split()
LEG_STATES={'HELPER_LEASE':('ACTIVE','COMMITTED'),'CORE_CLAIM':('RESERVED','COMMITTED'),'TRANSFER_CLAIM':('ACTIVE','UNKNOWN','SETTLED','SEALED')}
def legacy_transition(t,a,s):
    need(exact(t,' '.join(LEG_BOUND+['nextHash']+LEG_TAIL)))
    need(t['authorityId']==a and t['storeId']==s and t['kind'] in LEG_STATES and t['originalState'] in LEG_STATES[t['kind']] and uid(t['rowId']) and uid(t['ownerAccountId']) and seq(t['ownerEpoch'],True) and seq(t['previousSequence']))
    for k in ('originalSha256','jobSha256','previousHash','nextHash','evidenceSha256','directoryHead','frozenWitnessSha256'):need(digest(t[k]))
    need(t['outcome'] in ('APPLIED','NO_EFFECT') and not(t['kind']=='TRANSFER_CLAIM' and t['originalState']=='ACTIVE' and t['outcome']=='NO_EFFECT') and (t['kind']=='TRANSFER_CLAIM' or t['jobSha256']=='0'*64))
    n=str(int(t['previousSequence'])+1);need(seq(n))
    prev={'sequence':t['previousSequence'],'hash':t['previousHash']};nxt={'sequence':n,'hash':t['nextHash']}
    need(t['nextHash']==sha('|'.join(['nexowire.lifecycle.legacy-terminal.v1']+[t[k] for k in LEG_BOUND]+[n]+[t[k] for k in LEG_TAIL]).encode('ascii')))
    return dh(['nexowire.lifecycle.legacy-terminal.pending.v1',t]),prev,nxt

def legacy_run(w,q,principal,gate,finalize=None):
    a,s=w.j.a,w.j.s;action=q['action'];p=q['payload']
    need(exact(q,'domain action authorityId storeId nonce payload') and q['domain']==LEG)
    actions={'READ_FROZEN_TERMINAL_STATE':'','PREPARE_FROZEN_TERMINAL':'transition challenge proofs operatorEvidence','APPEND_FROZEN_TERMINAL':'transition','FREEZE_TERMINAL_UNKNOWN':'transition','READ_FROZEN_TERMINAL_COMMIT':'transition','READ_FROZEN_TERMINAL_HISTORY':'local kind rowId operatorEvidence'}
    need(action in actions and exact(p,actions[action]))
    if 'transition' in p: t=p['transition'];d,prev,nxt=legacy_transition(t,a,s)
    if 'operatorEvidence' in p:need(len(unb64(p['operatorEvidence'],8192))>=32)
    if action=='PREPARE_FROZEN_TERMINAL': validate_legacy_challenge(p,t,prev)
    if action=='READ_FROZEN_TERMINAL_HISTORY':head(p['local']);need(p['kind'] in LEG_STATES and uid(p['rowId']))
    def operation(old,custody):
        validate_witness_state(old,a,s);need(old['state']=='FROZEN');x=dict(old);lp=old.get('legacyPending');lh=old.get('legacyHistory');unknown=old.get('legacyUnknown',False)
        own=old['owner'] if action=='FREEZE_TERMINAL_UNKNOWN' else identity(custody.owner)
        def clean():
            need(lp is None and not unknown and (old['transition'] is None or old['head']==old['transition']['next']))
        def snap():return {'authorityId':a,'storeId':s,'head':old['head'],'state':'FROZEN',**own,'frozenWitnessSha256':old['transitionSha256'],'expiresMs':ms()+1500}
        def receipt(z,state,h):return {'state':state,'transitionSha256':z,'head':h}
        if action=='READ_FROZEN_TERMINAL_STATE':clean();return None,snap()
        if action=='PREPARE_FROZEN_TERMINAL':
            clean();need(old['head']==prev and old['transitionSha256']==t['frozenWitnessSha256'] and own=={k:t[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')})
            expiry=verify_legacy_proofs(p,t,w.legacy_keys,getattr(custody,'directory_registration',None))
            # Actual gate verifies mutation-only consent and exact permanent
            # original fences, and must retain proof validity through append.
            x.update(legacyPending=t,legacyUnknown=False,owner=own,legacyProofSha256=dh(p['proofs']),legacyProofExpiresMs=expiry);return x,receipt(d,'FROZEN_PENDING',prev)
        if action=='APPEND_FROZEN_TERMINAL':
            need(lp==t and not unknown and old.get('legacyProofSha256')==t['evidenceSha256'] and integer(old.get('legacyProofExpiresMs')) and ms()<old['legacyProofExpiresMs'] and old['head']==prev and own=={k:t[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')})
            x.update(legacyPending=None,legacyHistory=t,legacyUnknown=False,head=nxt,transitionSha256=d,transition=None,owner=own)
            return x,receipt(d,'FROZEN_APPENDED',nxt)
        if action=='FREEZE_TERMINAL_UNKNOWN':
            need((lp==t and old['head']==prev) or (lh==t and old['head']==nxt and old['transitionSha256']==d))
            x.update(legacyUnknown=True);return x,receipt(d,'FROZEN_UNKNOWN',old['head'])
        if action=='READ_FROZEN_TERMINAL_COMMIT':
            need(lp is None and lh==t and old['head']==nxt and old['transitionSha256']==d);return None,receipt(d,'FROZEN_APPENDED',nxt)
        need(lp is None and lh is not None);ld,lprev,lnext=legacy_transition(lh,a,s)
        need(old['head']==lnext and old['transitionSha256']==ld and p['local'] in (lprev,lnext) and p['kind']==lh['kind'] and p['rowId']==lh['rowId'])
        return None,{'snapshot':snap(),'transition':lh,'receipt':receipt(ld,'FROZEN_APPENDED',lnext)}
    return w.j.change(action,q,principal,gate,operation,finalize)

def validate_witness_state(x,a,s):
    need(isinstance(x,dict) and set(x).issubset({'state','head','transitionSha256','transition','owner','active','legacyPending','legacyHistory','legacyUnknown','legacyProofSha256','legacyProofExpiresMs','ordinaryWriter','ackIssuance'}) and {'state','head','transitionSha256','transition','owner','active'}.issubset(x))
    identity(x['owner']);need(x['state'] in ('UNANCHORED','COMMITTED','PENDING','FROZEN'))
    if x['state']=='UNANCHORED':need(x['head'] is None and x['transitionSha256'] is None and x['transition'] is None and x['active'] is None)
    else:head(x['head']);need(digest(x['transitionSha256']))
    if x['transition'] is not None:
        t=x['transition'];need(transition(t,a,s)==x['transitionSha256'] and x['head'] in (t['previous'],t['next']))
        if x['state']=='PENDING':need(x['head']==t['previous'])
        if x['state']=='COMMITTED':need(x['head']==t['next'])
    if x['active'] is not None:need(x['active']['kind']=='CONSUME');transition(x['active'],a,s)
    for key in ('legacyPending','legacyHistory'):
        if x.get(key) is not None:need(x['state']=='FROZEN');legacy_transition(x[key],a,s)
    if x.get('legacyHistory') is not None:
        d,_,n=legacy_transition(x['legacyHistory'],a,s);need(x['head']==n and x['transitionSha256']==d)
    if x['state']=='PENDING':need(x['transition'] is not None)
    if x.get('ordinaryWriter') is not None:
        v=x['ordinaryWriter'];need(exact(v,'scope reservationSha256 status proofSha256 proofExpiresMs outcome terminalEvidenceSha256') and isinstance(v['scope'],dict) and v['reservationSha256']==dh(v['scope']) and v['status'] in ('PENDING','UNKNOWN','SETTLED') and digest(v['proofSha256']) and integer(v['proofExpiresMs']))
        if v['status']=='SETTLED':need(v['outcome'] in ('APPLIED','NO_EFFECT') and digest(v['terminalEvidenceSha256']))
        else:need(v['outcome'] is None and v['terminalEvidenceSha256'] is None and x['state']=='COMMITTED' and x['active'] is None)
    if x.get('ackIssuance') is not None:
        v=x['ackIssuance'];need(exact(v,'consumeSha256 ackSha256 requestNonce proofSha256 expiresMs') and all(digest(v[k]) for k in ('consumeSha256','ackSha256','requestNonce','proofSha256')) and integer(v['expiresMs']))

# Transport-only nonauthorizing server. All production trust is external;
# no private signing key material accepted by the service config.


def legacy_proof_expiry(proofs):
    # This is only a structural expiry fence. The external custody gate must
    # verify all signatures against separately registered participant pins,
    # exact requests, current directory registration and actual held fences.
    times=[]
    for env in [proofs['directory'],*proofs['observations']]:
        need(exact(env,'payload signature') and len(unb64(env['signature'],64))==64)
        p=parse(unb64(env['payload']));need(exact(p,'domain action authorityId storeId nonce requestSha256 issuedMs expiresMs result'))
        need(p['domain']==LEG and digest(p['nonce']) and digest(p['requestSha256']) and integer(p['issuedMs']) and integer(p['expiresMs']) and p['issuedMs']<=ms()<p['expiresMs'] and p['expiresMs']-p['issuedMs']<=5000)
        times.append(p['expiresMs'])
    return min(times)

def validate_legacy_challenge(p,t,prev):
    c=p['challenge'];proofs=p['proofs'];need(exact(c,'domain authorityId storeId kind rowId head originalSha256 jobSha256 devices originalState ownerAccountId ownerEpoch directoryHead frozenWitnessSha256 nonce'))
    need(c['domain']=='nexowire.lifecycle.legacy-terminal.mutation.v1' and c['head']==prev and digest(c['nonce']))
    for k in ('authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'):need(c[k]==t[k])
    devices=c['devices'];need(isinstance(devices,list) and len(devices)==(2 if t['kind']=='TRANSFER_CLAIM' else 1) and all(uid(x) for x in devices) and len(set(devices))==len(devices))
    need(exact(proofs,'directory observations') and isinstance(proofs['observations'],list) and len(proofs['observations'])==(1 if t['kind']=='CORE_CLAIM' else 2) and dh(proofs)==t['evidenceSha256'])
    legacy_proof_expiry(proofs)


TERMINAL_WRITERS={'CORE_CLAIM':['CORE_WRITER'],'HELPER_LEASE':['HELPER_RUNTIME','HELPER_DEPLOYMENT'],'TRANSFER_CLAIM':['TRANSFER_SOURCE','TRANSFER_TARGET']}
def verify_legacy_proofs(p,t,keys,registration_record):
    # Existing AI02 signed outer receipt format. Cryptographic verification
    # does NOT establish physical truth; custody must recheck actual exclusion.
    need(isinstance(keys,dict) and registration_record is not None)
    c=p['challenge'];proofs=p['proofs'];a=t['authorityId'];s=t['storeId'];now=ms()
    def signed_result(env,key,action,payload):
        raw=unb64(env['payload']);key.verify(unb64(env['signature'],64),raw);r=parse(raw)
        need(r['domain']==LEG and r['action']==action and r['authorityId']==a and r['storeId']==s)
        expected={'domain':LEG,'action':action,'authorityId':a,'storeId':s,'nonce':r['nonce'],'payload':payload}
        need(r['requestSha256']==dh(expected) and r['issuedMs']<=now<r['expiresMs'] and r['expiresMs']-r['issuedMs']<=5000)
        return r['result'],r['expiresMs']
    d,de=signed_result(proofs['directory'],keys['directory'],'VERIFY_TERMINAL_MUTATION',{'challenge':c,'operatorEvidence':p['operatorEvidence']})
    need(exact(d,'decision challengeSha256 directoryId directoryGeneration restoreEpoch registrationSha256 ownerAccountId ownerEpoch directoryHead devices expiresMs') and d['decision']=='TERMINAL_MUTATION_ONLY' and d['challengeSha256']==dh(c) and d['devices']==c['devices'])
    for k in ('directoryId','directoryGeneration','restoreEpoch','registrationSha256','ownerAccountId','ownerEpoch','directoryHead'):need(d[k]==registration_record[k])
    need({k:d[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')}=={k:t[k] for k in ('ownerAccountId','ownerEpoch','directoryHead')})
    need(integer(d['expiresMs']) and now<d['expiresMs']<=de);expiry=d['expiresMs']
    for i,(writer,env) in enumerate(zip(TERMINAL_WRITERS[t['kind']],proofs['observations'],strict=True)):
        device=c['devices'][i if t['kind']=='TRANSFER_CLAIM' else 0]
        v,e=signed_result(env,keys[writer],'READ_ORIGINAL_FENCE',{'challenge':c,'writer':writer,'deviceId':device})
        need(exact(v,'challengeSha256 writer deviceId permanentlyFenced outcome evidenceSha256 expiresMs') and v['challengeSha256']==dh(c) and v['writer']==writer and v['deviceId']==device and v['permanentlyFenced'] is True and v['outcome']==t['outcome'] and digest(v['evidenceSha256']) and integer(v['expiresMs']) and now<v['expiresMs']<=e)
        expiry=min(expiry,v['expiresMs'])
    return expiry
