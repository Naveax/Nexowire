import {createHash,createPublicKey,verify,type KeyObject} from 'node:crypto';
import {verifyNativeTransferReceipt} from '../agent/native-transfer-publisher.js';
import {reviewTransferDiscovery,type TransferDiscoveryInput} from './transfer-operation-intent.js';
import {transferNativeClaimDigest,type TransferNativeClaim} from './protected-transfer-authority.js';
import type {LargeTransferBinding,LargeTransferIntent,LargeTransferLease,LargeTransferFinalReceipt} from '../mcp/durable-large-transfer.js';

// Only authenticated evidence correspondence. No issuer, filesystem effect,
// provider session, replay ledger, settlement or execution authorization.
// Expectations MUST come from independently authenticated owner enrollment
// and the actual original transaction, not an MCP/Hub request.
type Envelope=Readonly<{payload:string;signature:string}>;
type Signer=Readonly<{publicKeyPem:string;spkiSha256:string}>;
export type TransferEvidenceScope=Readonly<{authorityId:string;storeId:string;tenantId:string;deviceId:string;registrationSha256:string;principalSha256:string;nativeIdentitySha256:string;participantSignerSpkiSha256:string;head:Readonly<{sequence:string;hash:string}>}>;
export type SourceExpectation=Readonly<{
 scope:TransferEvidenceScope;operationId:string;operationNonce:string;operationIntentSha256:string;
 kind:'DISCOVERY'|'RANGE'|'VERIFY'|'EMPTY'|'RECOVERY_PREFIX';sourcePath:string;
 jobId:string|null;epoch:number|null;leaseSha256:string|null;
 versionSha256:string;size:number;offset:number;length:number;sha256:string;
 prefixSha256:string|null;pendingSha256:string|null;extent:number|null;maxHashBytes:number|null;
}>;
const sha=(v:string|Buffer)=>createHash('sha256').update(v).digest('hex');
const hex=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const nonzero=(v:unknown):v is string=>hex(v)&&v!=='0'.repeat(64);
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v)&&v!=='00000000-0000-0000-0000-000000000000';
const size=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0;
const deny=():never=>{throw Error('TRANSFER_CUSTODY_EVIDENCE_DENIED');};
const exact=(v:unknown,ks:readonly string[])=>{if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).length!==ks.length||!ks.every(k=>Object.hasOwn(v,k)))deny();};
function key(s:Signer){
 if(!s||!nonzero(s.spkiSha256)||typeof s.publicKeyPem!=='string'||s.publicKeyPem.length>4096)return deny();
 const k=createPublicKey(s.publicKeyPem);
 if(k.type!=='public'||k.asymmetricKeyType!=='ed25519'||sha(k.export({type:'spki',format:'der'}))!==s.spkiSha256)return deny();return k;
}
function scope(s:TransferEvidenceScope){
 if(!s||![s.authorityId,s.storeId,s.tenantId,s.deviceId].every(uuid)||![s.registrationSha256,s.principalSha256,s.nativeIdentitySha256,s.participantSignerSpkiSha256,s.head?.hash].every(nonzero)||
 typeof s.head.sequence!=='string'||!/^(0|[1-9][0-9]{0,18})$/.test(s.head.sequence)||BigInt(s.head.sequence)>9223372036854775807n)return deny();
 return [s.authorityId,s.storeId,s.tenantId,s.deviceId,s.registrationSha256,s.principalSha256,s.nativeIdentitySha256,s.participantSignerSpkiSha256,s.head.sequence,s.head.hash];
}
function signed(e:Envelope,k:KeyObject,expected:readonly unknown[],now:number){
 exact(e,['payload','signature']);
 if(!size(now)||now<1||typeof e.payload!=='string'||e.payload.length>32768||!/^[A-Za-z0-9_-]+$/.test(e.payload)||
 typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))return deny();
 const p=Buffer.from(e.payload,'base64url'),sig=Buffer.from(e.signature,'base64url');
 if(p.toString('base64url')!==e.payload||sig.toString('base64url')!==e.signature||sig.length!==64||!verify(null,p,k,sig))return deny();
 const v:unknown=JSON.parse(p.toString('utf8'));
 if(!Array.isArray(v)||v.length!==expected.length+2||!p.equals(Buffer.from(JSON.stringify(v)))||
 JSON.stringify(v.slice(0,-2))!==JSON.stringify(expected))return deny();
 const issued:unknown=v[v.length-2],expires:unknown=v[v.length-1];
 if(!size(issued)||!size(expires)||issued>now||expires<=now||expires-issued>2000)return deny();
 return sha(p);
}
/** Exact source result, including original operation challenge and actual
 * source file-version reference. Freshness uses owner's checked clock.
 * Native producer must independently sign while its handle is still held;
 * this consumer cannot attest that a HANDLE is live or reserve an operation. */
export function verifyTransferSourceEvidence(e:Envelope,s:Signer,x:SourceExpectation,now:number){
 if(s.spkiSha256!==x.scope.participantSignerSpkiSha256||!uuid(x.operationId)||!nonzero(x.operationNonce)||!nonzero(x.operationIntentSha256)||!nonzero(x.versionSha256)||
 !size(x.size)||!size(x.offset)||!size(x.length)||x.offset>x.size||x.length>x.size-x.offset||!hex(x.sha256)||
 typeof x.sourcePath!=='string'||x.sourcePath.length<1||x.sourcePath.length>4096)return deny();
 if(x.kind==='DISCOVERY'){
  if(x.jobId!==null||x.epoch!==null||x.leaseSha256!==null||!size(x.maxHashBytes)||x.maxHashBytes<1||x.size>x.maxHashBytes)return deny();
 }else if(x.maxHashBytes!==null||!uuid(x.jobId)||!size(x.epoch)||x.epoch<1||!nonzero(x.leaseSha256))return deny();
 if(x.kind==='RANGE'){
  if(x.length<1||x.length>65536)return deny();
 }else if(!['DISCOVERY','VERIFY','EMPTY','RECOVERY_PREFIX'].includes(x.kind)||x.offset!==0||x.length!==x.size||x.size===0&&x.sha256!==sha(''))return deny();
 if(x.kind==='EMPTY'&&(x.size!==0||x.sha256!==sha('')))return deny();
 if(x.kind==='RECOVERY_PREFIX'){
  if(!size(x.extent)||x.extent>x.size||!hex(x.prefixSha256)||x.extent===0&&x.prefixSha256!==sha('')||x.pendingSha256!==null&&!hex(x.pendingSha256))return deny();
 }else if(x.extent!==null||x.prefixSha256!==null||x.pendingSha256!==null)return deny();
 const evidenceSha256=signed(e,key(s),['nexowire.transfer.source-evidence.v1','TRANSFER_SOURCE',scope(x.scope),s.spkiSha256,
 x.kind,x.operationId,x.operationNonce,x.operationIntentSha256,x.sourcePath,x.jobId,x.epoch,x.leaseSha256,
 x.versionSha256,x.size,x.offset,x.length,x.sha256,x.prefixSha256,x.pendingSha256,x.extent,x.maxHashBytes],now);
 return Object.freeze({status:'TRANSFER_SOURCE_EVIDENCE_MATCHED_ONLY' as const,evidenceSha256,effectAuthorized:false as const,settlementAuthorized:false as const});
}
export type TargetExpectation=Readonly<{
 scope:TransferEvidenceScope;operationNonce:string;operationIntentSha256:string;
 binding:LargeTransferBinding;lease:LargeTransferLease;intent:LargeTransferIntent;claim:TransferNativeClaim;
 sourceEvidenceSha256:string;sourceVersionSha256:string;targetReceiptSignerSpkiSha256:string;namespaceIdentitySha256:string;receiptNamespaceIdentitySha256:string;
 stageIdentitySha256:string|null;targetReadbackSha256:string|null;
}>;
function target(x:TargetExpectation,s:Signer){
 const {binding:b,lease:l,intent:p,claim:c}=x;
 if(s.spkiSha256!==x.scope.participantSignerSpkiSha256||!nonzero(x.targetReceiptSignerSpkiSha256)||s.spkiSha256===x.targetReceiptSignerSpkiSha256||x.scope.deviceId!==b.targetDeviceId||b.sourceDeviceId===b.targetDeviceId||!uuid(c.claimId)||c.jobId!==b.id||c.requestId!==p.requestId||c.epoch!==l.epoch||
 p.epoch!==l.epoch||p.dispatched!==true||c.intentSha256!==transferNativeClaimDigest(b,l,p)||
 !nonzero(x.operationNonce)||!nonzero(x.operationIntentSha256)||!nonzero(x.sourceEvidenceSha256)||!nonzero(x.sourceVersionSha256)||!nonzero(x.namespaceIdentitySha256)||
 !nonzero(x.receiptNamespaceIdentitySha256)||x.namespaceIdentitySha256===x.receiptNamespaceIdentitySha256)return deny();
 if(p.kind==='write'){
  if(x.targetReadbackSha256!==null||(p.offset===0?x.stageIdentitySha256!==null:!nonzero(x.stageIdentitySha256)))return deny();
 }else if(p.kind!=='publish'||!nonzero(x.stageIdentitySha256)||!nonzero(x.targetReadbackSha256))return deny();
 return [scope(x.scope),s.spkiSha256,x.operationNonce,x.operationIntentSha256,b.id,p.requestId,c.claimId,c.intentSha256,l.epoch,sha(l.token),
 b.stagePath,b.targetPath,p.kind,p.offset,p.length,p.sha256,x.sourceEvidenceSha256,x.sourceVersionSha256,x.targetReceiptSignerSpkiSha256,x.namespaceIdentitySha256,x.receiptNamespaceIdentitySha256,x.stageIdentitySha256,x.targetReadbackSha256];
}
/** Signed pre-effect observation, not a permit. Absent target and receipt
 * names must be protected by the actual native namespace owner. */
export function verifyTransferTargetBefore(e:Envelope,s:Signer,x:TargetExpectation,now:number){
 const evidenceSha256=signed(e,key(s),['nexowire.transfer.target-before.v1','TRANSFER_TARGET',target(x,s),'TARGET_ABSENT','RECEIPT_ABSENT'],now);
 return Object.freeze({status:'TRANSFER_TARGET_BEFORE_MATCHED_ONLY' as const,evidenceSha256,effectAuthorized:false as const,settlementAuthorized:false as const});
}
/** Publication binds the ORIGINAL persisted Ed25519 receipt and the same
 * stage identity after no-replace link/unlink, plus both flush barriers.
 * Caller must read persistedReceipt from existing ProtectedTransferReceiptStore
 * under native custody, not from a Hub-provided reply. No receipt is created. */
export function verifyTransferPublicationEvidence(e:Envelope,s:Signer,receiptSigner:Signer,x:TargetExpectation,
 receipt:LargeTransferFinalReceipt,persistedReceipt:LargeTransferFinalReceipt,now:number){
 const t=target(x,s),p=x.intent,b=x.binding;
 if(p.kind!=='publish'||receiptSigner.spkiSha256!==x.targetReceiptSignerSpkiSha256||s.spkiSha256===receiptSigner.spkiSha256)return deny();
 const fields=['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'] as const;
 exact(receipt,fields);exact(persistedReceipt,fields);
 if(receipt.requestId!==p.requestId||receipt.epoch!==p.epoch||!fields.every(k=>receipt[k]===persistedReceipt[k])||
 !verifyNativeTransferReceipt(b,receipt,key(receiptSigner)))return deny();
 const receiptSha256=sha(JSON.stringify(fields.map(k=>receipt[k])));
 const evidenceSha256=signed(e,key(s),['nexowire.transfer.target-publication.v1','TRANSFER_TARGET',t,x.stageIdentitySha256,
 'STAGE_ABSENT','TARGET_SAME_FILE','TARGET_FLUSHED','ORIGINAL_RECEIPT_FLUSHED',receiptSigner.spkiSha256,receiptSha256],now);
 return Object.freeze({status:'TRANSFER_PUBLICATION_EVIDENCE_MATCHED_ONLY' as const,evidenceSha256,receiptSha256,effectAuthorized:false as const,settlementAuthorized:false as const});
}


/** Source receipt is not a target permit. Check the source challenge against
 * the independently retained source operation, then match the same job,
 * current lease and exact target bytes. Same-head only: crossing an anchor
 * transition requires owner-verified history, not an inequality on sequence. */
export function verifyTransferTargetSourceEvidence(e:Envelope,s:Signer,source:SourceExpectation,targetInput:TargetExpectation,now:number,contentBase64?:string){
 const x=targetInput,b=x.binding,p=x.intent,l=x.lease;
 if(source.scope.authorityId!==x.scope.authorityId||source.scope.storeId!==x.scope.storeId||source.scope.tenantId!==x.scope.tenantId||
 source.scope.head.sequence!==x.scope.head.sequence||source.scope.head.hash!==x.scope.head.hash||
 source.scope.deviceId!==b.sourceDeviceId||source.scope.deviceId===x.scope.deviceId||
 source.scope.registrationSha256===x.scope.registrationSha256||source.scope.principalSha256===x.scope.principalSha256||
 s.spkiSha256===x.scope.participantSignerSpkiSha256||s.spkiSha256===x.targetReceiptSignerSpkiSha256||
 source.operationId===p.requestId||source.operationNonce===x.operationNonce||source.jobId!==b.id||
 source.epoch!==l.epoch||source.leaseSha256!==sha(l.token)||source.sourcePath!==b.sourcePath||source.size!==b.size||source.versionSha256!==x.sourceVersionSha256)return deny();
 if(p.kind==='write'){
  if(source.kind!==(p.length===0?'EMPTY':'RANGE')||source.offset!==p.offset||source.length!==p.length||source.sha256!==p.sha256)return deny();
 }else if(p.kind!=='publish'||source.kind!=='VERIFY'||source.offset!==0||source.length!==b.size||source.sha256!==b.sha256)return deny();
 const v=verifyTransferSourceEvidence(e,s,source,now);
 if(v.evidenceSha256!==x.sourceEvidenceSha256)return deny();
 // A signed digest alone is not proof of the bytes used by the writer.
 // The exact immutable transport value may be checked here; old review-only
 // callers without payload remain status-only, never payload-verified.
 if(contentBase64!==undefined){
  if(p.kind!=='write'||typeof contentBase64!=='string'||contentBase64.length!==4*Math.ceil(p.length/3))return deny();
  const bytes=Buffer.from(contentBase64,'base64');
  if(bytes.length!==p.length||bytes.toString('base64')!==contentBase64||sha(bytes)!==source.sha256||sha(bytes)!==p.sha256)return deny();
 }
 return Object.freeze({...v,rangePayloadVerified:p.kind==='write'&&contentBase64!==undefined});
}

export type StageReadbackExpectation=Readonly<{
 scope:TransferEvidenceScope;operationId:string;operationNonce:string;operationIntentSha256:string;
 binding:LargeTransferBinding;lease:LargeTransferLease;namespaceIdentitySha256:string;stageIdentitySha256:string;
 extent:number;sha256:string;sourceEvidenceSha256:string;
}>;
/** Stage hash is observed independently, not a target write/publish receipt. */
export function verifyTransferStageReadback(e:Envelope,s:Signer,x:StageReadbackExpectation,now:number){
 const b=x.binding,l=x.lease;
 if(s.spkiSha256!==x.scope.participantSignerSpkiSha256||x.scope.deviceId!==b.targetDeviceId||!uuid(b.id)||
 !uuid(x.operationId)||!nonzero(x.operationNonce)||!nonzero(x.operationIntentSha256)||
 !nonzero(x.namespaceIdentitySha256)||!nonzero(x.stageIdentitySha256)||!nonzero(x.sourceEvidenceSha256)||
 !size(b.size)||!size(x.extent)||x.extent>b.size||!hex(x.sha256)||x.extent===0&&x.sha256!==sha('')||!size(l.epoch)||l.epoch<1||
 typeof l.token!=='string'||!/^[A-Za-z0-9_-]{32,256}$/.test(l.token))return deny();
 const evidenceSha256=signed(e,key(s),['nexowire.transfer.stage-readback.v1','TRANSFER_TARGET',scope(x.scope),s.spkiSha256,
 x.operationId,x.operationNonce,x.operationIntentSha256,b.id,b.stagePath,l.epoch,sha(l.token),x.namespaceIdentitySha256,x.stageIdentitySha256,
 x.extent,x.sha256,x.sourceEvidenceSha256],now);
 return Object.freeze({status:'TRANSFER_STAGE_READBACK_MATCHED_ONLY' as const,evidenceSha256,effectAuthorized:false as const,settlementAuthorized:false as const});
}

/** A first write (including empty) must create a fresh stage in the held
 * namespace. A continuation must keep the original stage identity. */
export function verifyTransferTargetWriteEvidence(e:Envelope,s:Signer,x:TargetExpectation,stageAfterSha256:string,now:number){
 const t=target(x,s),p=x.intent;
 if(p.kind!=='write'||!nonzero(stageAfterSha256)||x.stageIdentitySha256!==null&&x.stageIdentitySha256!==stageAfterSha256)return deny();
 const evidenceSha256=signed(e,key(s),['nexowire.transfer.target-write.v1','TRANSFER_TARGET',t,stageAfterSha256,
 p.offset+p.length,'TARGET_ABSENT','RECEIPT_ABSENT','FILE_FLUSHED',p.offset===0?'STAGE_NAMESPACE_FLUSHED':'EXISTING_STAGE'],now);
 return Object.freeze({status:'TRANSFER_TARGET_WRITE_EVIDENCE_MATCHED_ONLY' as const,evidenceSha256,effectAuthorized:false as const,settlementAuthorized:false as const});
}

/** All evidence must be cryptographically checked; this is still NOT an
 * execution grant. Separate native scope/session and PG claim custody apply. */
export function verifyTransferTargetBeforeBundle(input:Readonly<{
 target:TargetExpectation;targetSigner:Signer;before:Envelope;source:SourceExpectation;sourceSigner:Signer;sourceEvidence:Envelope;
 stage:null|Readonly<{expected:StageReadbackExpectation;evidence:Envelope}>;
}>,now:number,contentBase64?:string){
 const {target:x,targetSigner:s,source,sourceSigner,sourceEvidence,stage}=input;
 const v=verifyTransferTargetSourceEvidence(sourceEvidence,sourceSigner,source,x,now,contentBase64);
 if(x.intent.kind==='publish'){
  if(stage===null)return deny();
  const t=stage.expected,b=x.binding;
  if(JSON.stringify(scope(t.scope))!==JSON.stringify(scope(x.scope))||t.binding.id!==b.id||t.binding.stagePath!==b.stagePath||
    t.binding.size!==b.size||t.binding.sha256!==b.sha256||t.lease.epoch!==x.lease.epoch||t.lease.token!==x.lease.token||
    t.namespaceIdentitySha256!==x.namespaceIdentitySha256||t.stageIdentitySha256!==x.stageIdentitySha256||
    t.extent!==b.size||t.sha256!==b.sha256||t.sourceEvidenceSha256!==v.evidenceSha256||
    t.operationId===x.intent.requestId||t.operationNonce===x.operationNonce)return deny();
  if(verifyTransferStageReadback(stage.evidence,s,t,now).evidenceSha256!==x.targetReadbackSha256)return deny();
 }else if(stage!==null)return deny();
 const before=verifyTransferTargetBefore(input.before,s,x,now);
 return Object.freeze({status:'TRANSFER_TARGET_BUNDLE_MATCHED_ONLY' as const,sourceEvidenceSha256:v.evidenceSha256,
 targetBeforeSha256:before.evidenceSha256,rangePayloadVerified:v.rangePayloadVerified,effectAuthorized:false as const,settlementAuthorized:false as const});
}


/** Recovery compares a source prefix (including only the exact sealed
 * pending extent) with a separately signed target readback. Even matching
 * bytes are not a terminal outcome and never clear the pending pointer. */
export function verifyTransferRecoveryPrefixEvidence(input:Readonly<{
 source:SourceExpectation;sourceSigner:Signer;sourceEvidence:Envelope;
 stage:StageReadbackExpectation;stageSigner:Signer;stageEvidence:Envelope;
}>,now:number){
 const {source:x,sourceSigner:s,stage:t,stageSigner:k}=input,b=t.binding,l=t.lease;
 if(x.kind!=='RECOVERY_PREFIX'||x.scope.authorityId!==t.scope.authorityId||x.scope.storeId!==t.scope.storeId||
 x.scope.tenantId!==t.scope.tenantId||x.scope.head.sequence!==t.scope.head.sequence||x.scope.head.hash!==t.scope.head.hash||
 x.scope.deviceId!==b.sourceDeviceId||x.scope.deviceId===t.scope.deviceId||x.scope.registrationSha256===t.scope.registrationSha256||
 x.scope.principalSha256===t.scope.principalSha256||s.spkiSha256===k.spkiSha256||x.operationId===t.operationId||x.operationNonce===t.operationNonce||
 x.jobId!==b.id||x.epoch!==l.epoch||x.leaseSha256!==sha(l.token)||x.sourcePath!==b.sourcePath||x.size!==b.size||x.sha256!==b.sha256||
 x.extent!==t.extent||x.prefixSha256!==t.sha256)return deny();
 const v=verifyTransferSourceEvidence(input.sourceEvidence,s,x,now);
 if(v.evidenceSha256!==t.sourceEvidenceSha256)return deny();
 const readback=verifyTransferStageReadback(input.stageEvidence,k,t,now);
 return Object.freeze({status:'TRANSFER_RECOVERY_PREFIX_MATCHED_ONLY' as const,sourceEvidenceSha256:v.evidenceSha256,
 stageEvidenceSha256:readback.evidenceSha256,effectAuthorized:false as const,settlementAuthorized:false as const});
}


/** Match pre-job discovery to the exact proposed binding. This does not
 * create a job or authorize acquire; the existing owner transaction remains
 * the only place for grant and job creation. No invented job in discovery. */
export function verifyTransferDiscoveryBinding(e:Envelope,s:Signer,x:SourceExpectation,
 original:TransferDiscoveryInput,b:LargeTransferBinding,now:number){
 const v=reviewTransferDiscovery(original),o=v.operationCandidate,src=original.source;
 if(x.kind!=='DISCOVERY'||x.scope.authorityId!==original.authorityId||x.scope.storeId!==original.storeId||
 x.scope.tenantId!==original.tenantId||x.scope.deviceId!==original.scope.sourceDeviceId||
 x.scope.registrationSha256!==src.registration.registrationSha256||x.scope.principalSha256!==src.principalSha256||
 x.scope.nativeIdentitySha256!==src.nativeIdentitySha256||x.scope.participantSignerSpkiSha256!==src.participantSignerSpkiSha256||
 x.scope.head.sequence!==o.head.sequence||x.scope.head.hash!==o.head.hash||
 x.operationId!==o.operationId||x.operationNonce!==o.operationNonce||x.operationIntentSha256!==o.intentSha256||
 x.maxHashBytes!==original.maxHashBytes||x.sourcePath!==original.sourcePath||
 !uuid(b.id)||b.ownerId!==original.scope.ownerId||b.projectId!==original.scope.projectId||
 b.sourceDeviceId!==original.scope.sourceDeviceId||b.targetDeviceId!==original.scope.targetDeviceId||
 b.sourcePath!==original.sourcePath||b.targetPath!==original.targetPath||b.stagePath!==b.targetPath+'.nexowire-upload-'+b.id+'.part'||
 b.stagePath.length>4096||b.size!==x.size||b.sha256!==x.sha256)return deny();
 const proof=verifyTransferSourceEvidence(e,s,x,now);
 return Object.freeze({status:'TRANSFER_DISCOVERY_BINDING_MATCHED_ONLY' as const,evidenceSha256:proof.evidenceSha256,
 versionSha256:x.versionSha256,runtimeAuthorized:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
}
