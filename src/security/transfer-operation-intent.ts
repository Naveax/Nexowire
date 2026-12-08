import {createHash,createPublicKey} from 'node:crypto';
import path from 'node:path';
import {transferNativeClaimDigest,type TransferNativeClaim} from './protected-transfer-authority.js';
import type {LargeTransferBinding,LargeTransferLease,LargeTransferIntent,LargeTransferScope} from '../mcp/durable-large-transfer.js';
import type {DispatchStoreConnection} from '../agent/postgres-broker-dispatch-authority.js';
import type {RecoveryRuntimeRegistration,OrdinaryWriterOperation} from './recovery-provider-runtime-admission.js';

// Transfer-owner correspondence only. No service, issuer, callback, grant,
// SQL mutation, second lock, native execution or startup authorization.
// Callers must independently authenticate the registrations, actual HANDLE
// custody and evidence, and obtain the original rows under the existing
// shared authority/job/claim transaction. A digest is never live custody.
type Row=Readonly<Record<string,unknown>>;
type Head=Readonly<{sequence:string;hash:string}>;
type Endpoint=Readonly<{
 registration:RecoveryRuntimeRegistration;
 // Independently enrolled broker identity, NOT the recovery resourceId.
 brokerId:string;tenantId:string;
 principalSha256:string;
 participantSignerSpkiSha256:string;
 nativeIdentitySha256:string;
}>;
type Operation=
 Readonly<{kind:'SOURCE_RANGE';operationId:string;operationNonce:string;offset:number;length:number}>
 |Readonly<{kind:'SOURCE_VERIFY';operationId:string;operationNonce:string}>
 |Readonly<{kind:'TARGET_WRITE'|'TARGET_PUBLISH';operationId:string;operationNonce:string;
 intent:Readonly<LargeTransferIntent>;claim:Readonly<TransferNativeClaim>;originalClaim:string;
 sourceEvidenceSha256:string;targetReadbackSha256:string|null}>;
export type TransferOperationReviewInput=Readonly<{
 authorityId:string;storeId:string;tenantId:string;head:Head;checkedAtMs:number;
 // Actual committed original PG rows; never caller-supplied MCP properties.
 authority:Row;transferGrant:Row;sourceGrant:Row;targetGrant:Row;originalJob:string;
 binding:Readonly<LargeTransferBinding>;lease:Readonly<LargeTransferLease>;
 source:Endpoint;target:Endpoint;actorDeviceId:string;actorPrincipalSha256:string;
 actorNativeIdentitySha256:string;targetReceiptSignerSpkiSha256:string;operation:Operation;
}>;
const sha=(s:string)=>createHash('sha256').update(s,'utf8').digest('hex');
const hex=(x:unknown):x is string=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&x!=='0'.repeat(64);
const uuid=(x:unknown):x is string=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(x)&&x!=='00000000-0000-0000-0000-000000000000';
const seq=(x:unknown):x is string=>typeof x==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(x)&&BigInt(x)<=9223372036854775807n;
const pos=(x:unknown):x is string=>seq(x)&&x!=='0';
const safe=(x:unknown):x is number=>typeof x==='number'&&Number.isSafeInteger(x)&&x>=0;
const deny=():never=>{throw Error('TRANSFER_OPERATION_CORRESPONDENCE_DENIED');};
const object=(x:unknown):Row=>x!==null&&typeof x==='object'&&!Array.isArray(x)?x as Row:deny();
const exact=(x:unknown,keys:readonly string[]):Row=>{const v=object(x);if(Object.keys(v).length!==keys.length||!keys.every(k=>Object.hasOwn(v,k)))deny();return v;};
const raw=(x:unknown):Row=>{if(typeof x!=='string'||Buffer.byteLength(x)>32768) return deny();return object(JSON.parse(x));};
const numberText=(x:unknown)=>safe(x)?String(x):seq(x)?x:deny();
const fields=['ownerId','projectId','sourceDeviceId','targetDeviceId','id','sourcePath','targetPath','stagePath','size','sha256'] as const;
const intentFields=['kind','requestId','epoch','offset','length','sha256','dispatched'] as const;
function sameFields(a:unknown,b:object,keys:readonly string[]){const x=exact(a,keys),y=exact(b,keys);return keys.every(k=>x[k]===y[k]);}
const win=(p:unknown):p is string=>typeof p==='string'&&p.length<=4096&&/^[A-Z]:\\/i.test(p)&&p===path.win32.resolve(p)&&!p.includes('/')&&!p.slice(2).includes(':')&&!p.split('\\').slice(1).some(s=>!s||/[. ]$/.test(s)||/[\x00-\x1f<>:"/|?*]/.test(s)||/^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)/i.test(s));
function endpoint(e:Endpoint,g:Row,b:Readonly<LargeTransferScope>,side:'source'|'target',i:Pick<TransferOperationReviewInput,'authorityId'|'storeId'|'tenantId'|'transferGrant'>){
 const r=e.registration,d=side==='source'?b.sourceDeviceId:b.targetDeviceId,t=i.transferGrant;
 if(!uuid(r.deviceId)||r.deviceId!==d||r.authorityId!==i.authorityId||r.storeId!==i.storeId||
 !uuid(r.ownerAccountId)||r.grantOwnerId!==b.ownerId||!pos(r.ownerEpoch)||!pos(r.generation)||!pos(r.directoryGeneration)||
 ![r.installationLineageId,r.resourceId,r.bootId,r.sessionEpoch,r.directoryId,r.restoreEpoch,r.installationId,r.enrollmentId,r.deviceEpoch].every(uuid)||
 !uuid(e.brokerId)||e.tenantId!==i.tenantId||![r.registrationSha256,r.directoryHead,e.principalSha256,e.participantSignerSpkiSha256,e.nativeIdentitySha256].every(hex)||
 g.authority_id!==i.authorityId||g.device_id!==d||g.state!=='ACTIVE'||g.owner_id!==b.ownerId||
 g.device_epoch!==r.deviceEpoch||g.session_epoch!==r.sessionEpoch||numberText(g.owner_epoch)!==r.ownerEpoch||numberText(g.generation)!==r.generation||
 g.broker_id!==e.brokerId||t[side+'_device_epoch']!==r.deviceEpoch||t[side+'_session_epoch']!==r.sessionEpoch||
 numberText(t[side+'_owner_epoch'])!==r.ownerEpoch||numberText(t[side+'_generation'])!==r.generation)deny();
 // Fixed ordered representation, independent of JSON object insertion order.
 return [r.deviceId,r.grantOwnerId,r.ownerAccountId,r.ownerEpoch,r.directoryHead,r.generation,
 r.installationLineageId,r.resourceId,r.bootId,r.sessionEpoch,r.directoryId,r.directoryGeneration,
 r.restoreEpoch,r.registrationSha256,r.installationId,r.enrollmentId,r.deviceEpoch,e.brokerId,e.tenantId,e.principalSha256,e.participantSignerSpkiSha256,e.nativeIdentitySha256];
}
/** Derive only an operation-specific, non-authorizing owner correspondence.
 * Initial stat/hash before a durable job exists is deliberately unsupported.
 * SOURCE uses its own pre-claim operation ID and range; TARGET uses the exact
 * original ACTIVE claim and must independently verify SOURCE evidence.
 * No terminal evidence, MANUAL status, generic writer receipt or permit input.
 */
export function reviewTransferOperation(input:TransferOperationReviewInput){
 const i=input,b=i.binding,l=i.lease,o=i.operation,a=i.authority,t=i.transferGrant,j=raw(i.originalJob);
 if(!uuid(i.authorityId)||!uuid(i.storeId)||!uuid(i.tenantId)||!seq(i.head.sequence)||!hex(i.head.hash)||!safe(i.checkedAtMs)||i.checkedAtMs<1||BigInt(numberText(a.max_seen_ms))>BigInt(i.checkedAtMs)||
 a.authority_id!==i.authorityId||a.lifecycle_store_id!==i.storeId||numberText(a.lifecycle_sequence)!==i.head.sequence||a.lifecycle_head!==i.head.hash||
 ![b.id,b.ownerId,b.sourceDeviceId,b.targetDeviceId].every(uuid)||b.sourceDeviceId===b.targetDeviceId||
 !/^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,255}$/.test(b.projectId)||!safe(b.size)||!hex(b.sha256)||(b.size===0&&b.sha256!==sha(''))||
 ![b.sourcePath,b.targetPath,b.stagePath].every(win)||!/^C:\\ProgramData\\/i.test(b.targetPath)||
 b.stagePath!==b.targetPath+'.nexowire-upload-'+b.id+'.part'||b.targetPath.toLowerCase().includes('.nexowire-upload-')||
 !safe(l.epoch)||l.epoch<1||typeof l.token!=='string'||!/^[A-Za-z0-9_-]{32,256}$/.test(l.token)||
 t.authority_id!==i.authorityId||t.owner_id!==b.ownerId||t.project_id!==b.projectId||t.source_device_id!==b.sourceDeviceId||t.target_device_id!==b.targetDeviceId||t.state!=='ACTIVE'||BigInt(numberText(t.expires_ms))<=BigInt(i.checkedAtMs)||
 !win(t.source_root)||!win(t.target_root)||!b.sourcePath.toLowerCase().startsWith(t.source_root.toLowerCase()+'\\')||
 path.win32.dirname(b.targetPath)!==t.target_root||path.win32.dirname(b.stagePath)!==t.target_root||
 j.id!==b.id||j.authority_id!==i.authorityId||j.owner_id!==b.ownerId||j.project_id!==b.projectId||
 j.source_device_id!==b.sourceDeviceId||j.target_device_id!==b.targetDeviceId||j.target_path_key!==b.targetPath.toLowerCase()||
 !sameFields(j.binding,b,fields)||j.state!=='ACTIVE'||numberText(j.epoch)!==String(l.epoch)||j.lease_hash!==sha(l.token)||
 j.final_receipt!==null||j.final_commit!==null||typeof j.stage_created!=='boolean'||!safe(j.confirmed_offset)||j.confirmed_offset>b.size||(j.confirmed_offset>0&&!j.stage_created)||
 !uuid(o.operationId)||!hex(o.operationNonce))return deny();
 const s=endpoint(i.source,i.sourceGrant,b,'source',i),d=endpoint(i.target,i.targetGrant,b,'target',i);
 const sr=i.source.registration,tr=i.target.registration;
 if(sr.ownerAccountId!==tr.ownerAccountId||sr.ownerEpoch!==tr.ownerEpoch||sr.directoryHead!==tr.directoryHead||
 sr.directoryId!==tr.directoryId||sr.directoryGeneration!==tr.directoryGeneration||sr.restoreEpoch!==tr.restoreEpoch||
 sr.registrationSha256===tr.registrationSha256||i.source.principalSha256===i.target.principalSha256||i.source.participantSignerSpkiSha256===i.target.participantSignerSpkiSha256)return deny();
 if(typeof t.target_public_key_pem!=='string'||t.target_public_key_pem.length>4096||!hex(i.targetReceiptSignerSpkiSha256))return deny();
 const receiptKey=createPublicKey(t.target_public_key_pem);
 if(receiptKey.type!=='public'||receiptKey.asymmetricKeyType!=='ed25519'||createHash('sha256').update(receiptKey.export({type:'spki',format:'der'})).digest('hex')!==i.targetReceiptSignerSpkiSha256||[i.source.participantSignerSpkiSha256,i.target.participantSignerSpkiSha256].includes(i.targetReceiptSignerSpkiSha256))return deny();
 const writer=o.kind==='SOURCE_RANGE'||o.kind==='SOURCE_VERIFY'?'TRANSFER_SOURCE':'TRANSFER_TARGET';
 const actor=writer==='TRANSFER_SOURCE'?i.source:i.target;
 if(i.actorDeviceId!==actor.registration.deviceId||i.actorPrincipalSha256!==actor.principalSha256||i.actorNativeIdentitySha256!==actor.nativeIdentitySha256)return deny();
 let detail:unknown;
 switch(o.kind){
 case 'SOURCE_RANGE':{
  exact(o,['kind','operationId','operationNonce','offset','length']);
  if(j.pending_id!==null||o.offset!==j.confirmed_offset||!safe(o.length)||o.length<1||o.length!==Math.min(65536,b.size-o.offset))return deny();
  detail=[o.offset,o.length,null];break;
 }
 case 'SOURCE_VERIFY':{
  exact(o,['kind','operationId','operationNonce']);
  if(j.pending_id!==null||j.confirmed_offset!==b.size||j.stage_created!==true)return deny();
  detail=[0,b.size,b.sha256];break;
 }
 case 'TARGET_WRITE':case 'TARGET_PUBLISH':{
  exact(o,['kind','operationId','operationNonce','intent','claim','originalClaim','sourceEvidenceSha256','targetReadbackSha256']);
  const p=o.intent,c=o.claim,cr=raw(o.originalClaim),expectedKind=o.kind==='TARGET_WRITE'?'write':'publish';
  exact(c,['claimId','jobId','requestId','epoch','intentSha256']);
  if(!uuid(c.claimId)||!uuid(p.requestId)||o.operationId!==p.requestId||c.jobId!==b.id||c.requestId!==p.requestId||
   c.epoch!==l.epoch||p.epoch!==l.epoch||p.kind!==expectedKind||p.dispatched!==true||!safe(p.offset)||!safe(p.length)||
   p.offset!==j.confirmed_offset||p.length>65536||p.length>b.size-p.offset||!hex(p.sha256)||
   c.intentSha256!==transferNativeClaimDigest(b,l,p)||cr.state!=='ACTIVE'||cr.request_id!==p.requestId||cr.job_id!==b.id||
   cr.claim_id!==c.claimId||numberText(cr.epoch)!==String(l.epoch)||cr.lease_hash!==sha(l.token)||cr.intent_hash!==c.intentSha256||
   !sameFields(cr.intent,p,intentFields)||j.pending_id!==p.requestId||!hex(o.sourceEvidenceSha256))return deny();
  if(expectedKind==='write'){
   if(o.targetReadbackSha256!==null||p.length!==Math.min(65536,b.size-p.offset)||p.length===0&&(b.size!==0||j.stage_created===true))return deny();
  }else if(!hex(o.targetReadbackSha256)||p.offset!==b.size||p.length!==0||p.sha256!==b.sha256||j.stage_created!==true)return deny();
  detail=[c.claimId,c.intentSha256,sha(o.originalClaim),p.kind,p.offset,p.length,p.sha256,o.sourceEvidenceSha256,o.targetReadbackSha256];break;
 }
 default:return deny();
 }
 const operation:OrdinaryWriterOperation=Object.freeze({writer,operationId:o.operationId,operationNonce:o.operationNonce,
 intentSha256:sha(JSON.stringify(['nexowire.transfer.operation-correspondence.v1',i.authorityId,i.storeId,i.tenantId,i.head.sequence,i.head.hash,
 writer,o.kind,o.operationId,o.operationNonce,s,d,i.targetReceiptSignerSpkiSha256,fields.map(k=>b[k]),l.epoch,sha(l.token),sha(i.originalJob),detail])),
 head:Object.freeze({...i.head})});
 // Never return a credential, raw lease, file contents or effect callback.
 return Object.freeze({status:'TRANSFER_OPERATION_CORRESPONDENCE_ONLY' as const,operationCandidate:operation,
 runtimeAuthorized:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
}

type LockedOperation=Extract<Operation,{kind:'SOURCE_RANGE'|'SOURCE_VERIFY'}>|Omit<Extract<Operation,{kind:'TARGET_WRITE'|'TARGET_PUBLISH'}>,'originalClaim'>;
export type LockedTransferOperationReviewInput=Omit<TransferOperationReviewInput,'authority'|'transferGrant'|'sourceGrant'|'targetGrant'|'originalJob'|'checkedAtMs'|'operation'>&{operation:LockedOperation};
/** Called by the transfer owner ON the existing transaction after it has
 * locked authority then job and (when applicable) claim. This function has
 * no pool and does not take another lock, run callbacks, or authorize I/O.
 * Transaction identity checks are not independent tuple-lock attestation.
 * Current anchored service remains denied; owner/native live guards must
 * independently establish exact custody before any future product use.
 */
export async function reviewTransferOperationLocked(db:DispatchStoreConnection,i:LockedTransferOperationReviewInput){
 const one=async(q:string,v?:unknown[])=>{const x=await db.query(q,v);if(x.rows.length!==1)return deny();return x.rows[0]!;};
 const identity=async()=>{const v=await one("SELECT pg_backend_pid()::text AS pid,pg_current_xact_id_if_assigned()::text AS xid");if(!pos(v.pid)||!pos(v.xid))return deny();return [v.pid,v.xid].join('/');};
 const before=await identity(),b=i.binding,o=i.operation;
 const a=await one("SELECT to_jsonb(a)||jsonb_build_object('lifecycle_sequence',a.lifecycle_sequence::text,'max_seen_ms',a.max_seen_ms::text) AS row,FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint::text AS now FROM core_dispatch.authorities a WHERE authority_id=$1",[i.authorityId]);
 const t=await one("SELECT to_jsonb(t) AS row FROM transfer_authority.grants t WHERE authority_id=$1 AND owner_id=$2 AND project_id=$3 AND source_device_id=$4 AND target_device_id=$5",[i.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId]);
 const grant=async(d:string)=>object((await one("SELECT to_jsonb(g) AS row FROM core_dispatch.grants g WHERE authority_id=$1 AND device_id=$2",[i.authorityId,d])).row);
 const sourceGrant=await grant(b.sourceDeviceId),targetGrant=await grant(b.targetDeviceId);
 const j=await one("SELECT row_to_json(j)::text AS raw FROM transfer_authority.jobs j WHERE authority_id=$1 AND id=$2",[i.authorityId,b.id]);
 if(typeof j.raw!=='string')return deny();
 let operation:Operation;
 if(o.kind==='SOURCE_RANGE'||o.kind==='SOURCE_VERIFY')operation=o;
 else{
  const c=await one("SELECT row_to_json(c)::text AS raw FROM transfer_authority.claims c WHERE job_id=$1 AND request_id=$2",[b.id,o.intent.requestId]);
  if(typeof c.raw!=='string')return deny();
  operation={...o,originalClaim:c.raw};
 }
 if(await identity()!==before)return deny();
 return reviewTransferOperation({...i,authority:object(a.row),checkedAtMs:Number(numberText(a.now)),transferGrant:object(t.row),sourceGrant,targetGrant,originalJob:j.raw,operation});
}

// Pre-job discovery uses its own identity, never a fabricated job/lease/claim.
export type TransferDiscoveryInput=Omit<TransferOperationReviewInput,'binding'|'lease'|'originalJob'|'operation'>&Readonly<{
 scope:LargeTransferScope;sourcePath:string;targetPath:string;
 operationId:string;operationNonce:string;maxHashBytes:number;
}>;
export function reviewTransferDiscovery(i:TransferDiscoveryInput){
 const b=i.scope,t=i.transferGrant,a=i.authority;
 if(!uuid(i.authorityId)||!uuid(i.storeId)||!uuid(i.tenantId)||!seq(i.head.sequence)||!hex(i.head.hash)||
 !safe(i.checkedAtMs)||i.checkedAtMs<1||BigInt(numberText(a.max_seen_ms))>BigInt(i.checkedAtMs)||
 a.authority_id!==i.authorityId||a.lifecycle_store_id!==i.storeId||numberText(a.lifecycle_sequence)!==i.head.sequence||a.lifecycle_head!==i.head.hash||
 ![b.ownerId,b.sourceDeviceId,b.targetDeviceId,i.operationId].every(uuid)||b.sourceDeviceId===b.targetDeviceId||
 !/^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,255}$/.test(b.projectId)||!hex(i.operationNonce)||!safe(i.maxHashBytes)||i.maxHashBytes<1||
 !win(i.sourcePath)||!win(i.targetPath)||!/^C:\\ProgramData\\/i.test(i.targetPath)||i.targetPath.length>4000||i.targetPath.toLowerCase().includes('.nexowire-upload-')||
 t.authority_id!==i.authorityId||t.owner_id!==b.ownerId||t.project_id!==b.projectId||t.source_device_id!==b.sourceDeviceId||t.target_device_id!==b.targetDeviceId||
 t.state!=='ACTIVE'||BigInt(numberText(t.expires_ms))<=BigInt(i.checkedAtMs)||!win(t.source_root)||!win(t.target_root)||
 !i.sourcePath.toLowerCase().startsWith(t.source_root.toLowerCase()+'\\')||path.win32.dirname(i.targetPath)!==t.target_root)return deny();
 const s=endpoint(i.source,i.sourceGrant,b,'source',i),d=endpoint(i.target,i.targetGrant,b,'target',i);
 const sr=i.source.registration,tr=i.target.registration;
 if(sr.ownerAccountId!==tr.ownerAccountId||sr.ownerEpoch!==tr.ownerEpoch||sr.directoryHead!==tr.directoryHead||sr.directoryId!==tr.directoryId||
 sr.directoryGeneration!==tr.directoryGeneration||sr.restoreEpoch!==tr.restoreEpoch||sr.registrationSha256===tr.registrationSha256||
 i.source.principalSha256===i.target.principalSha256||i.source.participantSignerSpkiSha256===i.target.participantSignerSpkiSha256||
 i.actorDeviceId!==sr.deviceId||i.actorPrincipalSha256!==i.source.principalSha256||i.actorNativeIdentitySha256!==i.source.nativeIdentitySha256)return deny();
 if(typeof t.target_public_key_pem!=='string'||t.target_public_key_pem.length>4096||!hex(i.targetReceiptSignerSpkiSha256))return deny();
 const k=createPublicKey(t.target_public_key_pem);
 if(k.type!=='public'||k.asymmetricKeyType!=='ed25519'||createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex')!==i.targetReceiptSignerSpkiSha256||
 [i.source.participantSignerSpkiSha256,i.target.participantSignerSpkiSha256].includes(i.targetReceiptSignerSpkiSha256))return deny();
 const operationCandidate:OrdinaryWriterOperation=Object.freeze({writer:'TRANSFER_SOURCE',operationId:i.operationId,operationNonce:i.operationNonce,head:Object.freeze({...i.head}),
 intentSha256:sha(JSON.stringify(['nexowire.transfer.discovery-correspondence.v1',i.authorityId,i.storeId,i.tenantId,i.head.sequence,i.head.hash,s,d,i.targetReceiptSignerSpkiSha256,
 b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId,i.sourcePath,i.targetPath,i.maxHashBytes,i.operationId,i.operationNonce]))});
 return Object.freeze({status:'TRANSFER_DISCOVERY_CORRESPONDENCE_ONLY' as const,operationCandidate,runtimeAuthorized:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
}
export type LockedTransferDiscoveryInput=Omit<TransferDiscoveryInput,'authority'|'transferGrant'|'sourceGrant'|'targetGrant'|'checkedAtMs'>;
/** Owner already holds authority lock. No job/claim lookup, new lock or mutation. */
export async function reviewTransferDiscoveryLocked(db:DispatchStoreConnection,i:LockedTransferDiscoveryInput){
 const one=async(q:string,v?:unknown[])=>{const x=await db.query(q,v);if(x.rows.length!==1)return deny();return x.rows[0]!;};
 const identity=async()=>{const x=await one("SELECT pg_backend_pid()::text AS pid,pg_current_xact_id_if_assigned()::text AS xid");if(!pos(x.pid)||!pos(x.xid))return deny();return [x.pid,x.xid].join('/');};
 const before=await identity(),b=i.scope;
 const a=await one("SELECT to_jsonb(a)||jsonb_build_object('lifecycle_sequence',a.lifecycle_sequence::text,'max_seen_ms',a.max_seen_ms::text) AS row,FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint::text AS now FROM core_dispatch.authorities a WHERE authority_id=$1",[i.authorityId]);
 const t=await one("SELECT to_jsonb(t) AS row FROM transfer_authority.grants t WHERE authority_id=$1 AND owner_id=$2 AND project_id=$3 AND source_device_id=$4 AND target_device_id=$5",[i.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId]);
 const grant=async(d:string)=>object((await one("SELECT to_jsonb(g) AS row FROM core_dispatch.grants g WHERE authority_id=$1 AND device_id=$2",[i.authorityId,d])).row);
 const sourceGrant=await grant(b.sourceDeviceId),targetGrant=await grant(b.targetDeviceId);
 if(await identity()!==before)return deny();
 return reviewTransferDiscovery({...i,authority:object(a.row),checkedAtMs:Number(numberText(a.now)),transferGrant:object(t.row),sourceGrant,targetGrant});
}

export type TransferSourceReadbackInput=Omit<TransferOperationReviewInput,'operation'>&Readonly<{
 operationId:string;operationNonce:string;kind:'SOURCE_EMPTY'|'SOURCE_RECOVERY_PREFIX';
 // For a sealed pending original only. No new claim or terminal transition.
 pending: null|Readonly<{originalClaim:string;originalLease:LargeTransferLease;intent:LargeTransferIntent;claim:TransferNativeClaim}>;
}>;
/** Readback correspondence only. The original pending pointer stays intact.
 * A source prefix cannot prove APPLIED or NO_EFFECT on the target. */
export function reviewTransferSourceReadback(i:TransferSourceReadbackInput){
 const b=i.binding,l=i.lease,j=raw(i.originalJob);
 const discovery=reviewTransferDiscovery({...i,scope:b,sourcePath:b.sourcePath,targetPath:b.targetPath,maxHashBytes:Math.max(1,b.size)});
 if(!uuid(b.id)||!safe(b.size)||!hex(b.sha256)||(b.size===0&&b.sha256!==sha(''))||
 b.stagePath!==b.targetPath+'.nexowire-upload-'+b.id+'.part'||!win(b.stagePath)||
 !safe(l.epoch)||l.epoch<1||typeof l.token!=='string'||!/^[A-Za-z0-9_-]{32,256}$/.test(l.token)||
 j.id!==b.id||j.authority_id!==i.authorityId||j.owner_id!==b.ownerId||j.project_id!==b.projectId||
 j.source_device_id!==b.sourceDeviceId||j.target_device_id!==b.targetDeviceId||j.target_path_key!==b.targetPath.toLowerCase()||
 !sameFields(j.binding,b,fields)||j.state!=='ACTIVE'||numberText(j.epoch)!==String(l.epoch)||j.lease_hash!==sha(l.token)||
 j.final_receipt!==null||j.final_commit!==null||typeof j.stage_created!=='boolean'||!safe(j.confirmed_offset)||
 j.confirmed_offset>b.size||j.confirmed_offset>0&&!j.stage_created)return deny();
 let extent=j.confirmed_offset,original:null|readonly unknown[]=null;
 if(i.kind==='SOURCE_EMPTY'){
  if(b.size!==0||j.stage_created!==false||j.pending_id!==null||i.pending!==null||extent!==0)return deny();
 }else if(i.kind==='SOURCE_RECOVERY_PREFIX'){
  if(i.pending===null){if(j.pending_id!==null)return deny();}
  else {
   const {originalClaim,originalLease:ol,intent:p,claim:c}=i.pending,cr=raw(originalClaim);
   if(j.pending_id!==p.requestId||cr.state!=='SEALED'||p.kind!=='write'||p.dispatched!==true||
    p.epoch!==ol.epoch||!safe(ol.epoch)||ol.epoch<1||ol.epoch>=l.epoch||typeof ol.token!=='string'||
    !/^[A-Za-z0-9_-]{32,256}$/.test(ol.token)||p.offset!==extent||!safe(p.length)||p.length>65536||
    p.length>b.size-extent||!hex(p.sha256)||!uuid(p.requestId)||!uuid(c.claimId)||c.jobId!==b.id||
    c.requestId!==p.requestId||c.epoch!==ol.epoch||c.intentSha256!==transferNativeClaimDigest(b,ol,p)||
    cr.request_id!==p.requestId||cr.job_id!==b.id||cr.claim_id!==c.claimId||numberText(cr.epoch)!==String(ol.epoch)||
    cr.lease_hash!==sha(ol.token)||cr.intent_hash!==c.intentSha256||!sameFields(cr.intent,p,intentFields))return deny();
   extent+=p.length;original=[c.claimId,c.requestId,c.epoch,c.intentSha256,sha(originalClaim),p.offset,p.length,p.sha256];
  }
 }else return deny();
 const operationCandidate=Object.freeze({...discovery.operationCandidate,
  intentSha256:sha(JSON.stringify(['nexowire.transfer.source-readback-correspondence.v1',discovery.operationCandidate.intentSha256,i.kind,
  fields.map(k=>b[k]),l.epoch,sha(l.token),sha(i.originalJob),extent,original]))});
 return Object.freeze({status:'TRANSFER_SOURCE_READBACK_CORRESPONDENCE_ONLY' as const,operationCandidate,extent,
 runtimeAuthorized:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
}
export type LockedTransferSourceReadbackInput=Omit<TransferSourceReadbackInput,'authority'|'transferGrant'|'sourceGrant'|'targetGrant'|'checkedAtMs'|'originalJob'|'pending'>&{
 pending:null|Omit<NonNullable<TransferSourceReadbackInput['pending']>,'originalClaim'>};
export async function reviewTransferSourceReadbackLocked(db:DispatchStoreConnection,i:LockedTransferSourceReadbackInput){
 const one=async(q:string,v?:unknown[])=>{const x=await db.query(q,v);if(x.rows.length!==1)return deny();return x.rows[0]!;};
 const identity=async()=>{const x=await one("SELECT pg_backend_pid()::text AS pid,pg_current_xact_id_if_assigned()::text AS xid");if(!pos(x.pid)||!pos(x.xid))return deny();return [x.pid,x.xid].join('/');};
 const before=await identity(),b=i.binding;
 const a=await one("SELECT to_jsonb(a)||jsonb_build_object('lifecycle_sequence',a.lifecycle_sequence::text,'max_seen_ms',a.max_seen_ms::text) AS row,FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint::text AS now FROM core_dispatch.authorities a WHERE authority_id=$1",[i.authorityId]);
 const t=await one("SELECT to_jsonb(t) AS row FROM transfer_authority.grants t WHERE authority_id=$1 AND owner_id=$2 AND project_id=$3 AND source_device_id=$4 AND target_device_id=$5",[i.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId]);
 const grant=async(d:string)=>object((await one("SELECT to_jsonb(g) AS row FROM core_dispatch.grants g WHERE authority_id=$1 AND device_id=$2",[i.authorityId,d])).row);
 const sourceGrant=await grant(b.sourceDeviceId),targetGrant=await grant(b.targetDeviceId);
 const j=await one("SELECT row_to_json(j)::text AS raw FROM transfer_authority.jobs j WHERE authority_id=$1 AND id=$2",[i.authorityId,b.id]);if(typeof j.raw!=='string')return deny();
 let pending:TransferSourceReadbackInput['pending']=null;
 if(i.pending!==null){const c=await one("SELECT row_to_json(c)::text AS raw FROM transfer_authority.claims c WHERE job_id=$1 AND request_id=$2",[b.id,i.pending.intent.requestId]);if(typeof c.raw!=='string')return deny();pending={...i.pending,originalClaim:c.raw};}
 if(await identity()!==before)return deny();
 return reviewTransferSourceReadback({...i,authority:object(a.row),checkedAtMs:Number(numberText(a.now)),transferGrant:object(t.row),sourceGrant,targetGrant,originalJob:j.raw,pending});
}
