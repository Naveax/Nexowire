import {createHash,createPublicKey,randomUUID,randomBytes} from 'node:crypto';
import path from 'node:path';
import type {DispatchStorePool,DispatchStoreConnection} from '../agent/postgres-broker-dispatch-authority.js';
import type {IndependentProvenanceCheck} from '../agent/postgres-monotonic-witness.js';
import {verifyNativeTransferReceipt} from '../agent/native-transfer-publisher.js';
import {assertLegacyAdmissionLocked,ProtectedRecoveryWitnessReadback} from './recovery-provider-readback.js';
import {assertOutsideLegacyObserver,runLegacyObserver} from './recovery-legacy-admission.js';
import {ProtectedRecoveryRuntimeAdmission,type OrdinaryWriterOperation} from './recovery-provider-runtime-admission.js';
import {reviewTransferOperationLocked,type LockedTransferOperationReviewInput} from './transfer-operation-intent.js';
import {verifyTransferTargetBeforeBundle,type TransferEvidenceScope} from './transfer-custody-evidence.js';
import {transferNativeClaimDigest,type ProtectedTransferAuthorityBackend,type TransferNativeClaim} from './protected-transfer-authority.js';
import type {LargeTransferScope,LargeTransferBinding,LargeTransferLease,LargeTransferIntent,LargeTransferFinalReceipt,LargeTransferCommit} from '../mcp/durable-large-transfer.js';

const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,hex=/^[a-f0-9]{64}$/;
const sha=(s:string)=>createHash('sha256').update(s).digest('hex');
const deny=(code:string):never=>{throw Error(code);};
const fields=['ownerId','projectId','sourceDeviceId','targetDeviceId','id','sourcePath','targetPath','stagePath','size','sha256'] as const;
const intentFields=['kind','requestId','epoch','offset','length','sha256','dispatched'] as const;
const sameBinding=(a:unknown,b:LargeTransferBinding)=>!!a&&typeof a==='object'&&Object.keys(a).length===fields.length&&fields.every(k=>(a as LargeTransferBinding)[k]===b[k]);
const sameIntent=(a:unknown,b:LargeTransferIntent)=>!!a&&typeof a==='object'&&Object.keys(a).length===intentFields.length&&intentFields.every(k=>(a as LargeTransferIntent)[k]===b[k]);
type Row=Record<string,unknown>;
type Tx={db:DispatchStoreConnection;now:()=>Promise<number>};
function integer(x:unknown,min=0){const n=typeof x==='string'&&/^\d+$/.test(x)?Number(x):x;if(typeof n!=='number'||!Number.isSafeInteger(n)||n<min)return deny('TRANSFER_PG_STATE_INVALID');return n;}
function scopeValid(s:LargeTransferScope){if(!s||!uuid.test(s.ownerId)||!uuid.test(s.sourceDeviceId)||!uuid.test(s.targetDeviceId)||s.sourceDeviceId===s.targetDeviceId||!/^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,255}$/.test(s.projectId))deny('TRANSFER_PG_SCOPE_INVALID');}
function canonicalWin(p:string){return typeof p==='string'&&p.length<=4096&&/^[A-Z]:\\/i.test(p)&&p===path.win32.resolve(p)&&!p.includes('/')&&!p.slice(2).includes(':')&&!p.split('\\').slice(1).some(s=>!s||/[. ]$/.test(s)||/[\x00-\x1f<>:"/|?*]/.test(s)||/^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)/i.test(s));}
function bindingValid(b:LargeTransferBinding){scopeValid(b);if(!uuid.test(b.id)||!canonicalWin(b.sourcePath)||!canonicalWin(b.targetPath)||!canonicalWin(b.stagePath)||b.targetPath.toLowerCase().includes('.nexowire-upload-')||b.stagePath!==b.targetPath+'.nexowire-upload-'+b.id+'.part'||!Number.isSafeInteger(b.size)||b.size<0||!hex.test(b.sha256)||b.size===0&&b.sha256!==sha(''))deny('TRANSFER_PG_BINDING_INVALID');}
function leaseValid(l:LargeTransferLease){if(!l||!Number.isSafeInteger(l.epoch)||l.epoch<1||typeof l.token!=='string'||!/^[A-Za-z0-9_-]{32,256}$/.test(l.token))deny('TRANSFER_PG_LEASE_INVALID');}
function receiptMatches(b:LargeTransferBinding,p:LargeTransferIntent,r:LargeTransferFinalReceipt){return p.kind==='publish'&&p.dispatched&&r.jobId===b.id&&r.requestId===p.requestId&&r.epoch===p.epoch&&r.targetDeviceId===b.targetDeviceId&&r.targetPath===b.targetPath&&r.size===b.size&&r.sha256===b.sha256;}
/** Copy signed scalar fields once, before any asynchronous verification.
 * Accessor/inherited properties cannot supply publication authority.
 * This preserves the original signed bytes; it is not signature verification. */
function snapshotPublicationReceipt(raw:unknown):Readonly<LargeTransferFinalReceipt>{
  const bad=()=>deny('TRANSFER_PG_PUBLICATION_UNVERIFIED');
  if(!raw||typeof raw!=='object'||Array.isArray(raw))return bad();
  const data=(k:string):unknown=>{
    const d=Object.getOwnPropertyDescriptor(raw,k);
    if(!d||!Object.hasOwn(d,'value'))return bad();return d.value;
  };
  const jobId=data('jobId'),requestId=data('requestId'),epoch=data('epoch'),targetDeviceId=data('targetDeviceId'),
    targetPath=data('targetPath'),size=data('size'),sha256=data('sha256'),proof=data('proof');
  if(typeof jobId!=='string'||typeof requestId!=='string'||typeof epoch!=='number'||!Number.isSafeInteger(epoch)||epoch<1||
     typeof targetDeviceId!=='string'||typeof targetPath!=='string'||typeof size!=='number'||!Number.isSafeInteger(size)||size<0||
     typeof sha256!=='string'||typeof proof!=='string')return bad();
  return Object.freeze({jobId,requestId,epoch,targetDeviceId,targetPath,size,sha256,proof});
}
export interface IndependentTransferObservation {
  jobId:string;requestId:string;epoch:number;intentSha256:string;
  /** The exact original permit can NEVER run again, including delayed ACKs,
   * old processes and restore. An idle socket or local PID check is not proof. */
  sealed:true;
  state:'applied'|'no-effect'|'unknown';
  offset:number;length:number;sha256:string;
}
export interface PostgresProtectedTransferConfig {
  pool:DispatchStorePool;authorityId:string;verifyProvenance:IndependentProvenanceCheck;
  /** Mandatory for the off-host service and any V3 schema. Only the isolated
   * pre-V3 backend compatibility lane may omit it. No MCP-supplied witness. */
  recoveryWitness?:ProtectedRecoveryWitnessReadback;
  /** Independently authenticated, signed protected Native readback of the
   * original intent and permanent drain/fence. Must NOT trust Hub progress. */
  observeNativeIntent:(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,c:Readonly<TransferNativeClaim>,signal?:AbortSignal)=>Promise<IndependentTransferObservation|undefined>;
  readNativeReceipt:(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>,signal?:AbortSignal)=>Promise<LargeTransferFinalReceipt|undefined>;
}
/** Independent PostgreSQL implementation. No Agent-local DB, automatic
 * schema/grant creation or fallbacks. All transactions share the EXACT
 * core_dispatch.authorities lock used by the existing revoke fence. */
export class PostgresProtectedTransferAuthority implements ProtectedTransferAuthorityBackend {
  private readonly config:Readonly<PostgresProtectedTransferConfig>;
  constructor(c:PostgresProtectedTransferConfig){
    if(!c||!uuid.test(c.authorityId)||typeof c.pool?.connect!=='function'||typeof c.verifyProvenance!=='function'||typeof c.observeNativeIntent!=='function'||typeof c.readNativeReceipt!=='function')deny('TRANSFER_PG_CONFIG_INVALID');
    if(c.recoveryWitness!==undefined&&(!(c.recoveryWitness instanceof ProtectedRecoveryWitnessReadback)||c.recoveryWitness.authorityId!==c.authorityId))deny('TRANSFER_PG_RECOVERY_WITNESS_INVALID');
    this.config=Object.freeze({...c});
  }
  private async trusted(){const p=await runLegacyObserver(signal=>this.config.verifyProvenance(signal));if(!p||p.verified!==true||p.authorityId!==this.config.authorityId||!Number.isSafeInteger(p.validUntil)||p.validUntil<=Date.now())deny('TRANSFER_PG_PROVENANCE_UNVERIFIED');}
  private async tx<T>(scope:LargeTransferScope,f:(tx:Tx)=>Promise<T>):Promise<T>{
    assertOutsideLegacyObserver();
    scopeValid(scope);
    // Pure authenticated provenance preflight, before any database access.
    // It returns no grant/claim/effect permission and is never reused as proof.
    // The provider MUST be read-only and cancellation-aware in both phases.
    await this.trusted();
    const db=await this.config.pool.connect();let active=false,committing=false,destroy=false;
    try{
      await db.query('BEGIN');active=true;
      await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='5000ms'");await db.query("SET LOCAL lock_timeout='3000ms'");
      await db.query("SET LOCAL idle_in_transaction_session_timeout='15000ms'");
      const settings=(await db.query("SELECT current_setting('fsync') AS fsync,current_setting('full_page_writes') AS full_page_writes,pg_is_in_recovery() AS recovery,"+
        "(SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname=current_user) AS elevated,"+
        "has_schema_privilege(current_user,'transfer_authority','CREATE') AS ddl,"+
        "has_table_privilege(current_user,'transfer_authority.grants','INSERT,UPDATE,DELETE,TRUNCATE') AS grant_write,"+
        "(has_table_privilege(current_user,'transfer_authority.jobs','DELETE,TRUNCATE') OR has_table_privilege(current_user,'transfer_authority.claims','DELETE,TRUNCATE')) AS erase,"+
        "EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='transfer_authority' AND pg_has_role(current_user,c.relowner,'MEMBER')) AS owns")).rows[0];
      if(!settings||settings.fsync!=='on'||settings.full_page_writes!=='on'||settings.recovery!==false||settings.elevated!==false||settings.ddl!==false||settings.grant_write!==false||settings.erase!==false||settings.owns!==false)deny('TRANSFER_PG_ROLE_OR_DURABILITY_INVALID');
      const locked=(await db.query('SELECT max_seen_ms,to_jsonb(a) AS authority_row FROM core_dispatch.authorities a WHERE authority_id=$1 FOR UPDATE',[this.config.authorityId])).rows[0];if(!locked)return deny('TRANSFER_PG_AUTHORITY_MISSING');
      // V3 quarantine is authority-wide, therefore covers BOTH source and
      // target before any grant, claim, observer or receipt callback.
      const row=locked.authority_row;
      if(!row||typeof row!=='object'||Array.isArray(row))deny('TRANSFER_PG_RECOVERY_SCHEMA_UNKNOWN');
      const anchor=row as Record<string,unknown>;
      const v3=['lifecycle_store_id','lifecycle_sequence','lifecycle_head'].map(k=>Object.hasOwn(anchor,k));
      const witness=this.config.recoveryWitness;
      if(v3.some(Boolean)&&!v3.every(Boolean))deny('TRANSFER_PG_RECOVERY_SCHEMA_UNKNOWN');
      if(v3.every(Boolean)){
        if(anchor.lifecycle_store_id!==null||anchor.lifecycle_sequence!==null||anchor.lifecycle_head!==null)deny('LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED');
        if(!witness)deny('TRANSFER_PG_RECOVERY_WITNESS_REQUIRED');
      }else if(witness)deny('TRANSFER_PG_RECOVERY_SCHEMA_REQUIRED');
      // Same transaction and row lock as V3. A null/restore anchor is NOT
      // permission: the independently signed witness must be UNANCHORED.
      if(witness)await assertLegacyAdmissionLocked(db,witness);
      await this.trusted();
      let last=integer(locked?.max_seen_ms,1);
      const now=async()=>{const x=integer((await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS ms')).rows[0]?.ms,1);if(x<last)deny('TRANSFER_PG_CLOCK_REWIND');last=x;return x;};
      await now();const result=await f({db,now});await this.trusted();
      // Recheck before commit/return, including status-only settlements; a
      // witness freeze while the original callback runs cannot mint authority.
      if(witness)await assertLegacyAdmissionLocked(db,witness);
      await now();
      await db.query('UPDATE core_dispatch.authorities SET max_seen_ms=$2 WHERE authority_id=$1',[this.config.authorityId,last]);
      committing=true;await db.query('COMMIT');active=false;committing=false;return result;
    }catch(e){if(committing){destroy=true;return deny('TRANSFER_PG_TRANSACTION_UNKNOWN');}if(active)try{await db.query('ROLLBACK');}catch{destroy=true;}throw e;}
    finally{db.release(destroy);}
  }
  private async grant(tx:Tx,s:LargeTransferScope,b?:LargeTransferBinding){
    scopeValid(s);const v=[this.config.authorityId,s.ownerId,s.projectId,s.sourceDeviceId,s.targetDeviceId];
    const g=(await tx.db.query('SELECT * FROM transfer_authority.grants WHERE authority_id=$1 AND owner_id=$2 AND project_id=$3 AND source_device_id=$4 AND target_device_id=$5',v)).rows[0];
    if(!g||g.state!=='ACTIVE'||integer(g.expires_ms,1)<=await tx.now())return deny('TRANSFER_PG_GRANT_REVOKED');
    // Existing CORE revoke/re-pair owns the shared authority lock. Exact
    // owner, device/session epochs and grant generation cannot be rebound.
    for(const [side,device] of [['source',s.sourceDeviceId],['target',s.targetDeviceId]] as const){
      const row=(await tx.db.query('SELECT * FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2',[this.config.authorityId,device])).rows[0];
      if(!row||row.state!=='ACTIVE'||row.owner_id!==s.ownerId||row.device_epoch!==g[side+'_device_epoch']||row.session_epoch!==g[side+'_session_epoch']||integer(row.owner_epoch,1)!==integer(g[side+'_owner_epoch'],1)||integer(row.generation,1)!==integer(g[side+'_generation'],1))return deny('TRANSFER_PG_GRANT_REVOKED');
    }
    if(b){
      bindingValid(b);const src=g.source_root,dst=g.target_root;
      if(typeof src!=='string'||typeof dst!=='string'||!canonicalWin(src)||!canonicalWin(dst)||!/^C:\\ProgramData\\/i.test(dst)||
        !b.sourcePath.toLowerCase().startsWith(src.toLowerCase()+'\\')||path.win32.dirname(b.targetPath)!==dst||path.win32.dirname(b.stagePath)!==dst)return deny('TRANSFER_PG_PATH_DENIED');
    }
    if(typeof g.target_public_key_pem!=='string'||g.target_public_key_pem.length>4096)return deny('TRANSFER_PG_SIGNER_UNENROLLED');
    const key=createPublicKey(g.target_public_key_pem);if(key.asymmetricKeyType!=='ed25519')return deny('TRANSFER_PG_SIGNER_UNENROLLED');return key;
  }
  private async job(tx:Tx,b:LargeTransferBinding){bindingValid(b);const j=(await tx.db.query('SELECT * FROM transfer_authority.jobs WHERE id=$1 AND authority_id=$2 FOR UPDATE',[b.id,this.config.authorityId])).rows[0];if(!j||!sameBinding(j.binding,b))return deny('TRANSFER_PG_JOB_SCOPE_DENIED');return j;}
  private active(j:Row,l?:LargeTransferLease){if(j.state!=='ACTIVE')deny('TRANSFER_PG_JOB_FENCED');if(l){leaseValid(l);if(integer(j.epoch,1)!==l.epoch||j.lease_hash!==sha(l.token))deny('TRANSFER_PG_LEASE_FENCED');}}
  private async pending(tx:Tx,j:Row,b:LargeTransferBinding){
    if(j.pending_id===null)return undefined;
    const c=(await tx.db.query('SELECT * FROM transfer_authority.claims WHERE request_id=$1 AND job_id=$2 FOR UPDATE',[j.pending_id,b.id])).rows[0];
    if(!c||typeof c.claim_id!=='string'||typeof c.intent_hash!=='string'||!hex.test(c.intent_hash)||!c.intent||typeof c.intent!=='object')return deny('TRANSFER_PG_PENDING_CORRUPT');
    const p=c.intent as LargeTransferIntent;
    if(p.requestId!==c.request_id||p.epoch!==integer(c.epoch,1)||!p.dispatched||!['ACTIVE','SETTLED','UNKNOWN','SEALED'].includes(String(c.state)))return deny('TRANSFER_PG_PENDING_CORRUPT');
    return {row:c,p,claim:Object.freeze({claimId:c.claim_id,jobId:b.id,requestId:p.requestId,epoch:p.epoch,intentSha256:c.intent_hash}) as TransferNativeClaim};
  }
  private async observe(b:LargeTransferBinding,p:LargeTransferIntent,c:TransferNativeClaim){
    const v=await runLegacyObserver(signal=>this.config.observeNativeIntent(b,p,c,signal));
    if(!v||v.sealed!==true||v.jobId!==b.id||v.requestId!==p.requestId||v.epoch!==p.epoch||v.intentSha256!==c.intentSha256||v.offset!==p.offset||v.length!==p.length||v.sha256!==p.sha256||!['applied','no-effect','unknown'].includes(v.state))return deny('TRANSFER_PG_NATIVE_DRAIN_UNVERIFIED');
    return v.state;
  }
  async assertGrant(s:LargeTransferScope){await this.tx(s,async tx=>{await this.grant(tx,s);});}
  async acquire(b:LargeTransferBinding,previousEpoch:number){bindingValid(b);if(!Number.isSafeInteger(previousEpoch)||previousEpoch<0)return deny('TRANSFER_PG_LEASE_INVALID');
    return this.tx(b,async tx=>{
      await this.grant(tx,b,b);
      const exists=(await tx.db.query('SELECT id FROM transfer_authority.jobs WHERE id=$1',[b.id])).rows[0];
      const token=randomBytes(32).toString('hex'),hash=sha(token);
      if(!exists){
        if(previousEpoch!==0)return deny('TRANSFER_PG_JOB_SCOPE_DENIED');
        await tx.db.query('INSERT INTO transfer_authority.jobs(id,authority_id,owner_id,project_id,source_device_id,target_device_id,target_path_key,binding,epoch,lease_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,1,$9)',[b.id,this.config.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId,b.targetPath.toLowerCase(),JSON.stringify(b),hash]);
        return {epoch:1,token};
      }
      const j=await this.job(tx,b);this.active(j);const old=integer(j.epoch,1);
      if(previousEpoch===0||previousEpoch>old||old===Number.MAX_SAFE_INTEGER)return deny('TRANSFER_PG_LEASE_FENCED');
      const pending=await this.pending(tx,j,b);
      if(pending){
        if(pending.p.kind!=='write')return deny('TRANSFER_PG_PUBLICATION_UNRESOLVED');
        await this.observe(b,pending.p,pending.claim);
        if(pending.row.state!=='SEALED')await tx.db.query("UPDATE transfer_authority.claims SET state='SEALED' WHERE request_id=$1",[pending.p.requestId]);
      }
      const epoch=old+1;await this.grant(tx,b,b);
      await tx.db.query('UPDATE transfer_authority.jobs SET epoch=$2,lease_hash=$3 WHERE id=$1',[b.id,epoch,hash]);return {epoch,token};
    });
  }
  async assertCurrent(b:LargeTransferBinding,l:LargeTransferLease,offset:number){
    if(!Number.isSafeInteger(offset)||offset<0||offset>b.size)deny('TRANSFER_PG_OFFSET_INVALID');
    await this.tx(b,async tx=>{
      await this.grant(tx,b,b);const j=await this.job(tx,b);this.active(j,l);const old=integer(j.confirmed_offset);
      const pending=await this.pending(tx,j,b);
      if(!pending||pending.p.kind==='publish'){if(offset!==old)deny('TRANSFER_PG_OFFSET_FENCED');return;}
      const p=pending.p;
      if(p.offset!==old)deny('TRANSFER_PG_PENDING_CORRUPT');
      // The worker's post-write old-offset recheck is NOT an advance permit.
      // A later claim at that offset still sees pending_id and must deny.
      if(offset===old&&p.length>0)return;
      if(offset!==p.offset+p.length||await this.observe(b,p,pending.claim)!=='applied')return deny('TRANSFER_PG_NATIVE_WRITE_UNVERIFIED');
      await this.grant(tx,b,b);
      await tx.db.query("UPDATE transfer_authority.claims SET state='APPLIED' WHERE request_id=$1",[p.requestId]);
      await tx.db.query('UPDATE transfer_authority.jobs SET confirmed_offset=$2,stage_created=true,pending_id=NULL WHERE id=$1',[b.id,offset]);
    });
  }
  async proveWriteNoEffect(b:LargeTransferBinding,p:LargeTransferIntent,l:LargeTransferLease){
    if(p.kind!=='write'||!uuid.test(p.requestId)||!Number.isSafeInteger(p.epoch)||p.epoch<1||l.epoch<=p.epoch)return false;
    return this.tx(b,async tx=>{
      await this.grant(tx,b,b);const j=await this.job(tx,b);this.active(j,l);
      if(integer(j.confirmed_offset)!==p.offset)return false;
      const pending=await this.pending(tx,j,b);
      if(!pending){
        // The new monotonic epoch is already installed under the shared lock;
        // absence of a global original claim cannot authorize a late old claim.
        return !(await tx.db.query('SELECT request_id FROM transfer_authority.claims WHERE request_id=$1',[p.requestId])).rows[0];
      }
      if(!sameIntent(pending.p,p)||pending.row.state!=='SEALED'||await this.observe(b,p,pending.claim)!=='no-effect')return false;
      await tx.db.query("UPDATE transfer_authority.claims SET state='NO_EFFECT' WHERE request_id=$1",[p.requestId]);
      await tx.db.query('UPDATE transfer_authority.jobs SET pending_id=NULL WHERE id=$1',[b.id]);return true;
    });
  }
  /** Actual TARGET_WRITE correspondence seam, not admission. The caller
   * already owns the original authority/grant/job/claim transaction and
   * independently retained the pre-claim SOURCE challenge. This cannot
   * establish native HANDLE/session/namespace custody or restore separation.
   * Do not call the legacy effect callback or settle from this result.
   */
  async reviewAnchoredTargetWriteLocked(db:DispatchStoreConnection,
    sourceProvider:ProtectedRecoveryRuntimeAdmission,targetProvider:ProtectedRecoveryRuntimeAdmission,
    sourceWitness:ProtectedRecoveryWitnessReadback,input:LockedTransferOperationReviewInput,
    originalSource:OrdinaryWriterOperation,bundle:Parameters<typeof verifyTransferTargetBeforeBundle>[0],
    contentBase64:string,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const i=structuredClone(input),s=structuredClone(originalSource),v=structuredClone(bundle),o=i.operation;
    const bad=()=>deny('TRANSFER_PG_TARGET_WRITE_REVIEW_DENIED');
    const w=this.config.recoveryWitness;
    if(!w||!(sourceProvider instanceof ProtectedRecoveryRuntimeAdmission)||!(targetProvider instanceof ProtectedRecoveryRuntimeAdmission)||
       sourceProvider===targetProvider||i.authorityId!==this.config.authorityId||o.kind!=='TARGET_WRITE'||
       o.intent.kind!=='write'||typeof contentBase64!=='string'||contentBase64.length!==4*Math.ceil(o.intent.length/3)||
       !Number.isSafeInteger(o.intent.length)||o.intent.length<0||o.intent.length>65536)return bad();
    const startS=sourceProvider.runtimeClock().sample(),startT=targetProvider.runtimeClock().sample();
    const head=(h:{sequence:string;hash:string})=>h.sequence===i.head.sequence&&h.hash===i.head.hash;
    const scope=(x:TransferEvidenceScope,e:typeof i.source)=>x.authorityId===i.authorityId&&x.storeId===i.storeId&&
      x.tenantId===i.tenantId&&x.deviceId===e.registration.deviceId&&x.registrationSha256===e.registration.registrationSha256&&
      x.principalSha256===e.principalSha256&&x.nativeIdentitySha256===e.nativeIdentitySha256&&
      x.participantSignerSpkiSha256===e.participantSignerSpkiSha256&&head(x.head);
    const t=v.target,src=v.source;
    if(!scope(src.scope,i.source)||!scope(t.scope,i.target)||v.sourceSigner.spkiSha256!==i.source.participantSignerSpkiSha256||
       v.targetSigner.spkiSha256!==i.target.participantSignerSpkiSha256||s.writer!=='TRANSFER_SOURCE'||!head(s.head)||
       s.operationId!==src.operationId||s.operationNonce!==src.operationNonce||s.intentSha256!==src.operationIntentSha256||
       !sameBinding(t.binding,i.binding)||!sameIntent(t.intent,o.intent)||t.lease.epoch!==i.lease.epoch||t.lease.token!==i.lease.token||
       t.claim.claimId!==o.claim.claimId||t.claim.jobId!==o.claim.jobId||t.claim.requestId!==o.claim.requestId||
       t.claim.epoch!==o.claim.epoch||t.claim.intentSha256!==o.claim.intentSha256||t.operationNonce!==o.operationNonce||
       t.sourceEvidenceSha256!==o.sourceEvidenceSha256||t.targetReadbackSha256!==o.targetReadbackSha256||
       t.targetReceiptSignerSpkiSha256!==i.targetReceiptSignerSpkiSha256)return bad();
    const sb=await sourceProvider.reviewAnchoredOperationContextLocked(db,'TRANSFER_SOURCE',i.source,i.head,sourceWitness,signal);
    const tb=await targetProvider.reviewAnchoredOperationContextLocked(db,'TRANSFER_TARGET',i.target,i.head,w,signal);
    const candidate=await reviewTransferOperationLocked(db,i);
    if(candidate.operationCandidate.writer!=='TRANSFER_TARGET'||candidate.operationCandidate.operationId!==o.operationId||
       candidate.operationCandidate.operationNonce!==t.operationNonce||candidate.operationCandidate.intentSha256!==t.operationIntentSha256)return bad();
    const verify=(now:number)=>{
      const proof=verifyTransferTargetBeforeBundle(v,now,contentBase64);
      if(proof.rangePayloadVerified!==true||proof.effectAuthorized!==false||proof.settlementAuthorized!==false||
         proof.sourceEvidenceSha256!==o.sourceEvidenceSha256)return bad();
      return proof;
    };
    verify(sourceProvider.runtimeClock().now());verify(targetProvider.runtimeClock().now());
    const sa=await sourceProvider.reviewAnchoredOperationContextLocked(db,'TRANSFER_SOURCE',i.source,i.head,sourceWitness,signal);
    const ta=await targetProvider.reviewAnchoredOperationContextLocked(db,'TRANSFER_TARGET',i.target,i.head,w,signal);
    const last=await reviewTransferOperationLocked(db,i);
    const contexts=[sb,tb,sa,ta],sc=sourceProvider.runtimeClock().checked(startS),tc=targetProvider.runtimeClock().checked(startT);
    const expiryNow=Math.max(sc.expiryNow,tc.expiryNow,...contexts.map(x=>x.checkedAtMs));
    signal?.throwIfAborted();
    if(contexts.some(x=>x.transactionIdentity!==sb.transactionIdentity||x.transitionSha256!==sb.transitionSha256||x.expiresMs<=expiryNow)||
       last.operationCandidate.intentSha256!==candidate.operationCandidate.intentSha256)return bad();
    const proof=verify(expiryNow);
    return Object.freeze({status:'TRANSFER_TARGET_WRITE_PAYLOAD_CORRESPONDENCE_ONLY' as const,
      sourceEvidenceSha256:proof.sourceEvidenceSha256,targetBeforeSha256:proof.targetBeforeSha256,
      rangePayloadVerified:true as const,nativeCustodyVerified:false as const,runtimeAuthorized:false as const,
      effectAuthorized:false as const,settlementAuthorized:false as const});
  }
  async claimNativeEffect(b:LargeTransferBinding,l:LargeTransferLease,p:LargeTransferIntent){
    bindingValid(b);leaseValid(l);const intentHash=transferNativeClaimDigest(b,l,p);
    if(!p.dispatched||p.epoch!==l.epoch)return deny('TRANSFER_PG_INTENT_INVALID');
    return this.tx(b,async tx=>{
      await this.grant(tx,b,b);const j=await this.job(tx,b);this.active(j,l);
      if(j.pending_id!==null||integer(j.confirmed_offset)!==p.offset||p.kind==='publish'&&(j.stage_created!==true||p.offset!==b.size)||p.kind==='write'&&p.length===0&&j.stage_created===true)return deny('TRANSFER_PG_MUTATION_UNRESOLVED');
      if((await tx.db.query('SELECT request_id FROM transfer_authority.claims WHERE request_id=$1',[p.requestId])).rows[0])return deny('TRANSFER_PG_REQUEST_REPLAY');
      const claimId=randomUUID();
      await tx.db.query("INSERT INTO transfer_authority.claims(request_id,job_id,claim_id,epoch,lease_hash,intent_hash,intent,state) VALUES($1,$2,$3,$4,$5,$6,$7,'ACTIVE')",[p.requestId,b.id,claimId,l.epoch,sha(l.token),intentHash,JSON.stringify(p)]);
      await tx.db.query('UPDATE transfer_authority.jobs SET pending_id=$2 WHERE id=$1',[b.id,p.requestId]);
      return {claimId,jobId:b.id,requestId:p.requestId,epoch:l.epoch,intentSha256:intentHash};
    });
  }
  async settleNativeEffect(b:LargeTransferBinding,l:LargeTransferLease,p:LargeTransferIntent,c:TransferNativeClaim,outcome:'completed'|'unknown'){
    leaseValid(l);const h=transferNativeClaimDigest(b,l,p);
    if(!p.dispatched||p.epoch!==l.epoch||c.jobId!==b.id||c.requestId!==p.requestId||c.epoch!==l.epoch||c.intentSha256!==h||!uuid.test(c.claimId)||(outcome!=='completed'&&outcome!=='unknown'))deny('TRANSFER_PG_CLAIM_SCOPE_DENIED');
    await this.tx(b,async tx=>{
      // Original native settlement may occur after shared grant revoke.
      // No new authorization, no deletion, no generation rollback.
      const j=await this.job(tx,b),pending=await this.pending(tx,j,b);
      if(!pending||pending.row.state!=='ACTIVE'||pending.row.lease_hash!==sha(l.token)||pending.claim.claimId!==c.claimId||pending.claim.intentSha256!==h||!sameIntent(pending.p,p))return deny('TRANSFER_PG_CLAIM_SCOPE_DENIED');
      await tx.db.query('UPDATE transfer_authority.claims SET state=$2 WHERE request_id=$1',[p.requestId,outcome==='completed'?'SETTLED':'UNKNOWN']);
    });
  }
  async verifyFinal(b:LargeTransferBinding,r:LargeTransferFinalReceipt){
    const receipt=snapshotPublicationReceipt(r),binding=Object.freeze({...b});bindingValid(binding);
    return this.tx(binding,async tx=>verifyNativeTransferReceipt(binding,receipt,await this.grant(tx,binding,binding)));
  }
  private async readPublicationReceipt(b:Readonly<LargeTransferBinding>,p:Readonly<LargeTransferIntent>){
    // Snapshot inside the observer wrapper, at acquisition, before its
    // deadline/abort handling and any further owner transaction awaits.
    return runLegacyObserver(async signal=>{
      const raw=await this.config.readNativeReceipt(b,p,signal);
      return raw===undefined?undefined:snapshotPublicationReceipt(raw);
    });
  }
  private async finish(tx:Tx,b:Readonly<LargeTransferBinding>,j:Row,p:Readonly<LargeTransferIntent>,r:Readonly<LargeTransferFinalReceipt>){
    const key=await this.grant(tx,b,b),pending=await this.pending(tx,j,b);
    if(!pending||!sameIntent(pending.p,p)||!receiptMatches(b,p,r)||!verifyNativeTransferReceipt(b,r,key)||await this.observe(b,p,pending.claim)!=='applied')return deny('TRANSFER_PG_PUBLICATION_UNVERIFIED');
    const actual=await this.readPublicationReceipt(b,p);
    if(!actual||!receiptMatches(b,p,actual)||!verifyNativeTransferReceipt(b,actual,key)||actual.proof!==r.proof)return deny('TRANSFER_PG_PUBLICATION_UNVERIFIED');
    await this.grant(tx,b,b);const commit:LargeTransferCommit={jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:randomUUID()};
    await tx.db.query("UPDATE transfer_authority.claims SET state='APPLIED' WHERE request_id=$1",[p.requestId]);
    await tx.db.query("UPDATE transfer_authority.jobs SET state='COMPLETE',pending_id=NULL,final_receipt=$2,final_commit=$3 WHERE id=$1",[b.id,JSON.stringify(r),JSON.stringify(commit)]);return commit;
  }
  async commitPublished(b:LargeTransferBinding,l:LargeTransferLease,r:LargeTransferFinalReceipt){
    const receipt=snapshotPublicationReceipt(r),binding=Object.freeze({...b}),current=Object.freeze({...l});
    bindingValid(binding);leaseValid(current);
    return this.tx(binding,async tx=>{await this.grant(tx,binding,binding);const j=await this.job(tx,binding);this.active(j,current);const pending=await this.pending(tx,j,binding);if(!pending||pending.p.epoch!==current.epoch)return deny('TRANSFER_PG_PUBLICATION_UNVERIFIED');return this.finish(tx,binding,j,Object.freeze({...pending.p}),receipt);});
  }
  async recoverPublished(b:LargeTransferBinding,p:LargeTransferIntent){
    return this.tx(b,async tx=>{const key=await this.grant(tx,b,b),j=await this.job(tx,b);if(j.state!=='COMPLETE')return undefined;
      const r=j.final_receipt as LargeTransferFinalReceipt,c=j.final_commit as LargeTransferCommit;
      if(!r||!c||!receiptMatches(b,p,r)||!verifyNativeTransferReceipt(b,r,key)||c.jobId!==b.id||c.requestId!==p.requestId||c.epoch!==p.epoch||c.sha256!==b.sha256||!uuid.test(c.commitId))return deny('TRANSFER_PG_FINAL_COMMIT_CORRUPT');return {receipt:r,commit:c};});
  }
  async recoverNativeReceipt(b:LargeTransferBinding,p:LargeTransferIntent){
    return this.tx(b,async tx=>{const key=await this.grant(tx,b,b),j=await this.job(tx,b);this.active(j);const pending=await this.pending(tx,j,b);if(!pending||!sameIntent(pending.p,p)||p.kind!=='publish'||await this.observe(b,p,pending.claim)!=='applied')return undefined;
      const r=await this.readPublicationReceipt(b,p);if(!r)return undefined;if(!receiptMatches(b,p,r)||!verifyNativeTransferReceipt(b,r,key))return deny('TRANSFER_PG_PUBLICATION_UNVERIFIED');return r;});
  }
  async commitRecoveredPublication(b:LargeTransferBinding,p:LargeTransferIntent,r:LargeTransferFinalReceipt){
    const receipt=snapshotPublicationReceipt(r),binding=Object.freeze({...b}),original=Object.freeze({...p});
    bindingValid(binding);
    return this.tx(binding,async tx=>{await this.grant(tx,binding,binding);const j=await this.job(tx,binding);this.active(j);return this.finish(tx,binding,j,original,receipt);});
  }
  async cancelTransfer(b:LargeTransferBinding,l:LargeTransferLease){
    await this.tx(b,async tx=>{await this.grant(tx,b,b);const j=await this.job(tx,b);leaseValid(l);if(integer(j.epoch,1)!==l.epoch||j.lease_hash!==sha(l.token)||j.state==='COMPLETE')return deny('TRANSFER_PG_LEASE_FENCED');if(j.state==='CANCELLED')return;await tx.db.query("UPDATE transfer_authority.jobs SET state='CANCELLED' WHERE id=$1",[b.id]);});
  }
}
/** Called INSIDE the existing core revoke transaction's native drain hook.
 * No new lock on authorities: the caller already holds it. Every nonterminal
 * claim or pending pointer blocks drain; real native drain remains required.
 * Do not use as a standalone proof of revoke completion. */
export function composeTransferDrainObserver(config:{pool:DispatchStorePool;authorityId:string;verifyNativeDrain:(request:{ownerId:string;deviceId:string},signal?:AbortSignal)=>Promise<boolean>}){
  if(!uuid.test(config.authorityId)||typeof config.pool?.connect!=='function'||typeof config.verifyNativeDrain!=='function')return deny('TRANSFER_PG_DRAIN_CONFIG_INVALID');
  const pool=config.pool,authorityId=config.authorityId,verifyNativeDrain=config.verifyNativeDrain;
  const query="SELECT COUNT(*)::bigint AS n FROM transfer_authority.jobs j WHERE j.authority_id=$1 AND (j.source_device_id=$2 OR j.target_device_id=$2) AND (j.pending_id IS NOT NULL OR EXISTS(SELECT 1 FROM transfer_authority.claims c WHERE c.job_id=j.id AND c.state NOT IN ('APPLIED','NO_EFFECT')))";
  const observe=async(input:{ownerId:string;deviceId:string},signal?:AbortSignal)=>{
    const request=Object.freeze({...input});
    if(signal?.aborted||!uuid.test(request.ownerId)||!uuid.test(request.deviceId))return false;
    const db=await pool.connect();let begun=false,destroy=false;
    try{
      if(signal?.aborted)return false;
      await db.query('BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY');begun=true;
      await db.query("SET LOCAL statement_timeout='1500ms'");
      await db.query("SET LOCAL lock_timeout='750ms'");
      const clear=async()=>{
        if(signal?.aborted)return false;
        const rows=(await db.query(query,[authorityId,request.deviceId])).rows;
        return rows.length===1&&integer(rows[0]?.n)===0&&!signal?.aborted;
      };
      // Existing CORE owns the authority lock. Never take it again or
      // infer native drain from an empty ledger. Recheck after observation.
      return await clear()&&await verifyNativeDrain(request,signal)===true&&await clear();
    }catch{destroy=true;return false;}
    finally{
      if(begun&&!destroy)try{await db.query('ROLLBACK');}catch{destroy=true;}
      db.release(destroy);
      if(destroy)throw Error('TRANSFER_PG_DRAIN_CONNECTION_UNVERIFIED');
    }
  };
  return async(request:{ownerId:string;deviceId:string},signal?:AbortSignal)=>{
    try{return await observe(request,signal)===true&&!signal?.aborted;}catch{return false;}
  };
}
