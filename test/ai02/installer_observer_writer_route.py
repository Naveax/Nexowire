"""AI02 acceptance-only proposed adapter for AI03 existing runtime route.
No listener, signer, ledger, mutation, new endpoint or authority creation.
Actual AI03 InstallerCorrespondenceObserver remains byte-identical.
Production owner must mount with existing ACL/registration and native custody.
"""
import time
from provider import canonical,parse,need,exact,ms
from installer_correspondence_observer import InstallerCorrespondenceObserver,nz
ACTION='READ_INSTALLER_OBSERVER_CORRESPONDENCE'
DOMAIN='nexowire.lifecycle.boundary.provider.v1'
PATH='/v1/lifecycle/writer-evidence'

def read_installer_correspondence(q,path,principal,observer,*,current_scope,cancelled,finalize):
    # Called only by authenticated existing Application.handle after principal
    # ACL check, with current_scope from independent protected registration.
    start=time.monotonic_ns();need(path==PATH and isinstance(observer,InstallerCorrespondenceObserver))
    need(exact(q,'domain action authorityId storeId nonce payload') and q['domain']==DOMAIN and q['action']==ACTION and nz(q['nonce']))
    p=q['payload'];need(exact(p,'writer scope challenge observerSpkiSha256') and p['writer']=='MANUAL')
    e=parse(observer._enrolled);s=e['scope']
    need(principal==observer._peer and p['observerSpkiSha256']==observer._pin and p['scope']==s and current_scope()==s)
    need(q['authorityId']==s['authorityId'] and q['storeId']==s['storeId'])
    deadline=e['preparation']['scheduledForwardExpiresAtMs']
    def stopped():return cancelled() or time.monotonic_ns()-start>=2500000000 or ms()>=deadline
    need(not stopped())
    result=observer.observe(canonical(p['challenge']),principal,stopped)
    need(not stopped() and current_scope()==s)
    # Existing outer signer / envelope is supplied by Application.handle.
    # No new signer or additional permit. Never extend inner expiry.
    inner=parse(result['payload'].encode('ascii'));need(ms()<inner['expiresMs'])
    out=finalize(result)
    need(not stopped() and ms()<inner['expiresMs'] and current_scope()==s)
    return out
