import {createHash,createPublicKey,randomBytes,verify} from 'node:crypto';
import {assertRecoveryRuntimeClock,validateRecoveryRuntimeFreshness,type RuntimeClock} from './recovery-runtime-clock.js';
import {runCancellableReadOnlyObservation} from './recovery-legacy-admission.js';
import {verifyInstallerOrdinaryIntent,type InstallerOriginalBinding,type InstallerEnrolledOriginal} from './installer-ordinary-intent.js';
import type {OrdinaryWriterOperation} from './recovery-provider-runtime-admission.js';
import type {ApprovedHelperRollbackReview} from './protected-helper-rollback-guard.js';

// Existing independently enrolled rollback observer key, not a new signer.
// This domain only binds correspondence of two different digest domains.
// It neither proves native custody locally nor supplies an execution permit.
const DOMAIN='nexowire.installer.ledger-sqlite-correspondence.v1';
const deny=():never=>{throw Error('INSTALLER_OBSERVER_CORRESPONDENCE_DENIED');};
const hash=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!=='0'.repeat(64);
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v)&&v!=='00000000-0000-0000-0000-000000000000';
const exact=(v:unknown,k:readonly string[]):v is Record<string,unknown>=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
function sorted(v:unknown):unknown{return Array.isArray(v)?v.map(sorted):v!==null&&typeof v==='object'?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,sorted(x)])):v;}
const canonical=(v:unknown)=>JSON.stringify(sorted(v));
const sha=(v:string|Uint8Array)=>createHash('sha256').update(v).digest('hex');
const positive=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>0;
const falseFields=['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'] as const;
const digestFields=['intentSha256','releaseSetSha256','policySha256','ledgerEvidenceSha256','sqliteBaselineSha256','targetRuntimeManifestSha256','rollbackRuntimeManifestSha256','releasePublisherSpkiSha256','acceptedReleaseManifestSha256','scheduledForwardSha256'] as const;
const reviewFields=['status','attemptId',...digestFields,'releaseAuthorityId','acceptedReleaseSequence','targetReleaseSequence','scheduledForwardExpiresAtMs',...falseFields] as const;

export interface InstallerObserverCorrespondenceChallenge {
  readonly domain:typeof DOMAIN;
  readonly nonce:string;
  readonly authorityId:string;
  readonly storeId:string;
  readonly deviceId:string;
  readonly operation:OrdinaryWriterOperation;
  readonly originalBinding:InstallerOriginalBinding;
  readonly preparation:Readonly<Record<string,unknown>>;
  readonly approvedStateSha256:string;
  readonly sqliteRecords:number;
}
export type InstallerObserverCorrespondenceRequest=(
  challenge:Readonly<InstallerObserverCorrespondenceChallenge>,signal:AbortSignal
)=>Promise<unknown>;
export interface InstallerObserverCorrespondenceInput {
  readonly binding:InstallerOriginalBinding;
  readonly original:InstallerEnrolledOriginal;
  readonly operation:OrdinaryWriterOperation;
  /** AI05 exact preparation projection, independently enrolled baseline below. */
  readonly preparation:unknown;
}
export interface InstallerObserverCorrespondenceConfig {
  readonly authorityId:string;
  readonly storeId:string;
  readonly deviceId:string;
  readonly observerPublicKeyPem:string;
  readonly approved:ApprovedHelperRollbackReview;
  readonly clock:RuntimeClock;
  readonly requestProof:InstallerObserverCorrespondenceRequest;
}

/** Authenticated, bounded read-only observation. Caller must provision the
 * existing observer through the protected composition. Its actual live
 * observation implementation, held files and permanent fence are external.
 * Never compare ledgerEvidenceSha256 to sqliteBaselineSha256, derive either
 * from the other, return the raw signature, or cache this status as a permit. */
export async function observeInstallerLedgerSqliteCorrespondence(config:InstallerObserverCorrespondenceConfig,input:InstallerObserverCorrespondenceInput,signal?:AbortSignal){
  signal?.throwIfAborted();
  const clock=assertRecoveryRuntimeClock(config.clock),start=clock.sample();
  if(![config.authorityId,config.storeId,config.deviceId].every(uuid)||typeof config.requestProof!=='function'||
    typeof config.observerPublicKeyPem!=='string'||!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/.test(config.observerPublicKeyPem))return deny();
  const observer=createPublicKey(config.observerPublicKeyPem);
  if(observer.asymmetricKeyType!=='ed25519')return deny();
  const observerPin=sha(observer.export({type:'spki',format:'der'}));
  const binding=Object.freeze({...input.binding}),operation=Object.freeze({...input.operation,head:Object.freeze({...input.operation.head})});
  verifyInstallerOrdinaryIntent(binding,operation,input.original);
  const p=input.preparation;
  if(!exact(p,reviewFields)||p.status!=='INSTALLER_PRODUCT_EVIDENCE_REVIEWED_STATUS_ONLY'||
    !digestFields.every(k=>hash(p[k]))||!falseFields.every(k=>p[k]===false)||
    p.attemptId!==binding.attemptId||p.intentSha256!==operation.intentSha256||
    p.releaseSetSha256!==binding.releaseSetSha256||p.policySha256!==binding.policySha256||
    p.ledgerEvidenceSha256!==binding.ledgerEvidenceSha256||
    !uuid(p.releaseAuthorityId)||p.releasePublisherSpkiSha256===observerPin||
    !positive(p.acceptedReleaseSequence)||!positive(p.targetReleaseSequence)||p.targetReleaseSequence!==p.acceptedReleaseSequence+1||
    p.acceptedReleaseManifestSha256!==p.rollbackRuntimeManifestSha256||
    !positive(p.scheduledForwardExpiresAtMs)||p.scheduledForwardExpiresAtMs<=start.wallMs)return deny();
  const preparation=Object.freeze({...p}),approved=config.approved,review=approved?.runtime;
  if(!review||!hash(approved.approvedStateSha256)||!hash(approved.sqliteTreeSha256)||
    !Number.isSafeInteger(approved.sqliteRecords)||approved.sqliteRecords<0||
    review.reader!=='sqlite-only'||review.schemaVersion!==1||
    review.manifestSha256!==p.rollbackRuntimeManifestSha256||review.releaseSequence!==p.acceptedReleaseSequence||
    approved.sqliteTreeSha256!==p.sqliteBaselineSha256)return deny();
  const deadline=p.scheduledForwardExpiresAtMs,requestProof=config.requestProof;
  const challenge=Object.freeze({domain:DOMAIN,nonce:randomBytes(32).toString('hex'),authorityId:config.authorityId,
    storeId:config.storeId,deviceId:config.deviceId,operation,originalBinding:binding,preparation,
    approvedStateSha256:approved.approvedStateSha256,sqliteRecords:approved.sqliteRecords});
  const requestSha256=sha(canonical(challenge));
  const timeout=Math.min(2500,deadline-start.wallMs);
  try{
    const reply=await runCancellableReadOnlyObservation(active=>requestProof(challenge,active),timeout,signal);
    signal?.throwIfAborted();
    if(!exact(reply,['payload','proof'])||typeof reply.payload!=='string'||Buffer.byteLength(reply.payload)>8192||
      typeof reply.proof!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(reply.proof))return deny();
    const bytes=Buffer.from(reply.payload),sig=Buffer.from(reply.proof,'base64url');
    if(sig.length!==64||sig.toString('base64url')!==reply.proof||!verify(null,bytes,observer,sig))return deny();
    const v:unknown=JSON.parse(reply.payload);
    const expected={domain:DOMAIN,decision:'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_STATUS_ONLY',nonce:challenge.nonce,requestSha256,
      observerSpkiSha256:observerPin,observedLedgerEvidenceSha256:binding.ledgerEvidenceSha256,
      observedSqliteBaselineSha256:preparation.sqliteBaselineSha256,observedApprovedStateSha256:challenge.approvedStateSha256,
      effectAuthorized:false};
    if(!exact(v,[...Object.keys(expected),'nativeObservationSha256','issuedMs','expiresMs'])||
      canonical(v)!==reply.payload||!Object.entries(expected).every(([k,x])=>v[k]===x)||
      !hash(v.nativeObservationSha256)||!positive(v.issuedMs)||v.issuedMs<start.wallMs)return deny();
    const time=clock.checked(start),expiry=validateRecoveryRuntimeFreshness(v,time.now,deadline,time.expiryNow);
    if(expiry-v.issuedMs>2500)return deny();
    signal?.throwIfAborted();
    if(expiry<=clock.checked(start).expiryNow)return deny();
    return Object.freeze({status:'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_MATCHED_STATUS_ONLY' as const,
      requestSha256,observerSpkiSha256:observerPin,observationSha256:sha(bytes),ledgerEvidenceSha256:binding.ledgerEvidenceSha256,
      sqliteBaselineSha256:preparation.sqliteBaselineSha256,expiresMs:expiry,
      reservationStarted:false as const,activationAuthorized:false as const,rollbackAuthorized:false as const,
      effectAuthorized:false as const,writerQuiescenceVerified:false as const,productionApproved:false as const});
  }catch{return deny();}
}
