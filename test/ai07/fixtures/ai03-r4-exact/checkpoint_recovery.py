"""Offline exact-state recovery for the existing external checkpoint CAS.
No network route, no TTL, no grant/ACK, no rollback or witness rewrite.
Requires an independently pinned operator key and actual operator quiescence
of old provider, native writers and signer; the signature is an attestation,
not a physical fencing implementation. No pending-old automatic abort.
"""
import contextlib
from provider import canonical, parse, exact, uid, digest, need, sha, pub, unb64, ms, integer, Journal
from external_checkpoint import scope, cp, key, slot, ROLES
DOMAIN='nexowire.provider.checkpoint-recovery.v1'
FIELDS='domain scope role holdTokenSha256 holderSha256 confirmed committed pending observed quiescenceSha256 issuedMs expiresMs decision'

def recover_exact(store,journal,envelope,operator_pin):
    need(exact(envelope,'payload signature'))
    raw=unb64(envelope['payload']);sig=unb64(envelope['signature'],64)
    need(len(sig)==64 and exact(operator_pin,'publicKeyPem spkiSha256'))
    pub(operator_pin['publicKeyPem'],operator_pin['spkiSha256']).verify(sig,DOMAIN.encode()+b'\0'+raw)
    q=parse(raw);need(exact(q,FIELDS) and q['domain']==DOMAIN and q['decision']=='RECOVER_CHECKPOINT_ONLY')
    s=scope(q['scope']);role=q['role'];need(role in ROLES and (journal.a,journal.s,journal.role)==(*key(s),role))
    need(all(digest(q[k]) for k in ('holdTokenSha256','holderSha256','quiescenceSha256')) and q['quiescenceSha256']!='0'*64)
    need(type(q['confirmed']) is bool and integer(q['issuedMs']) and integer(q['expiresMs']) and 0<q['expiresMs']-q['issuedMs']<=30000 and q['issuedMs']<=ms()<q['expiresMs'])
    old=cp(q['committed']);pending=None if q['pending'] is None else cp(q['pending']);observed=cp(q['observed'])
    # Local journal lock is held across the external CAS. The operator must
    # independently fence all old processes and restore paths before signing.
    with contextlib.closing(journal.connect()) as local:
        local.execute('BEGIN IMMEDIATE')
        try:
            n,h,_=journal.latest(local);need((n,h)==observed)
            with store.txn() as db:
                a=db.execute('SELECT tenant,token,holder,role,device,lineage,confirmed FROM authority WHERE authority=? AND store=?',key(s)).fetchone()
                row=db.execute('SELECT seq,hash,pending_seq,pending_hash FROM checkpoint WHERE authority=? AND store=? AND role=? AND device=? AND lineage=?',slot(s,role)).fetchone()
                need(a is not None and a[0]==s['tenantId'] and digest(a[1]) and sha(a[1].encode('ascii'))==q['holdTokenSha256'] and a[2:]==(q['holderSha256'],role,s['deviceId'],s['installationLineageId'],int(q['confirmed'])))
                need(row==(*old,*(pending or (None,None))))
                if pending is not None:
                    # A valid old prefix cannot distinguish rollback from restore.
                    # Only the exact PREPARE successor actually present is accepted.
                    need(not q['confirmed'] and observed==pending and pending[0]==old[0]+1)
                    need(db.execute('UPDATE checkpoint SET seq=?,hash=?,pending_seq=NULL,pending_hash=NULL WHERE authority=? AND store=? AND role=? AND device=? AND lineage=? AND seq=? AND hash=? AND pending_seq=? AND pending_hash=?',(*pending,*slot(s,role),*old,*pending)).rowcount==1)
                else:need(observed==old)
                need(q['issuedMs']<=ms()<q['expiresMs'])
                need(db.execute('UPDATE authority SET token=NULL,holder=NULL,role=NULL,device=NULL,lineage=NULL,confirmed=0 WHERE authority=? AND store=? AND token=? AND holder=? AND confirmed=?',(*key(s),a[1],a[2],a[6])).rowcount==1)
            return {'status':'CHECKPOINT_RECOVERED_ONLY','checkpoint':q['observed'],'authorizationGranted':False,'effectAuthorized':False}
        finally:
            if local.in_transaction:local.execute('ROLLBACK')

if __name__=='__main__':
    # Offline-only operator invocation. No generated signatures or private keys.
    import argparse,json
    from pathlib import Path
    from external_checkpoint import CheckpointStore
    p=argparse.ArgumentParser();p.add_argument('--config',required=True);p.add_argument('--approval',required=True);a=p.parse_args()
    c=json.loads(Path(a.config).read_text());need(exact(c,'checkpointDatabase journalDatabase scope role recoveryOperator'))
    s=scope(c['scope']);need(c['role'] in ROLES and all(Path(c[k]).is_absolute() for k in ('checkpointDatabase','journalDatabase')))
    approval=Path(a.approval);need(approval.is_file() and approval.stat().st_size<=32768)
    env=parse(approval.read_bytes());q=parse(unb64(env['payload']));need(q['scope']==s and q['role']==c['role'])
    print(canonical(recover_exact(CheckpointStore(c['checkpointDatabase']),Journal(c['journalDatabase'],c['role'],*key(s)),env,c['recoveryOperator'])).decode())
