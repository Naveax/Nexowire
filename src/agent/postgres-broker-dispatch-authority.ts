import {createPrivateKey,randomUUID,sign,type KeyObject} from 'node:crypto';
import * as z from 'zod';
import {assertLegacyAdmissionLocked,ProtectedRecoveryWitnessReadback} from '../security/recovery-provider-readback.js';
import {assertOutsideLegacyObserver,runLegacyObserver} from '../security/recovery-legacy-admission.js';
import {ProtectedRecoveryRuntimeAdmission,type OperationParticipantReviewIdentity} from '../security/recovery-provider-runtime-admission.js';
import type {Head} from '../security/recovery-authority-contract.js';
import {ProtectedNativeCompletionReader,type ProtectedNativeCompletionConfig} from './protected-native-completion-reader.js';
import type {BrokerDispatchRequest,DispatchClaim,DispatchReleaseRequest,
  DispatchRevokeRequest,ExternalBrokerDispatchAuthority,ProtectedBrokerEvidence,AuthenticatedDispatchCredential}
  from './broker-external-dispatch-fence.js';
import {WitnessAuthorityError,type IndependentProvenanceCheck}
  from './postgres-monotonic-witness.js';

const uuid=z.string().uuid(),positive=z.number().int().positive().safe();
const nonceSchema=z.string().regex(/^[a-f0-9]{64}$/);
const credentialSchema=z.strictObject({credentialSha256:nonceSchema,certificateSha256:nonceSchema});
const scope=z.strictObject({ownerId:uuid,deviceId:uuid,deviceEpoch:uuid,sessionEpoch:uuid,
  ownerEpoch:positive,expectedGeneration:positive,requiredPrivilege:z.enum(['CORE','ROOT'])});
const operation=z.strictObject({requestId:uuid,fingerprint:z.string().regex(/^[a-f0-9]{64}$/),
  capability:z.string().min(1).max(128),scope});
const brokerSchema=z.strictObject({verified:z.literal(true),brokerId:uuid,
  ownerEpoch:positive,grantGeneration:positive,highIntegrityToken:z.literal(true),
  signedProtectedImage:z.literal(true),protectedParentAndImports:z.literal(true)});
const revokeSchema=z.strictObject({deviceId:uuid,ownerId:uuid,deviceEpoch:uuid,
  sessionEpoch:uuid,expectedGeneration:positive,signedOwnerApproval:z.string().min(32).max(8192)});
const releaseSchema=z.strictObject({dispatchId:uuid,brokerId:uuid,request:operation});
const fail=(code:string):never=>{throw new WitnessAuthorityError(code)};
function integer(value:unknown,min=0):number{
  const n=typeof value==='string'?Number(value):value;
  if(typeof n!=='number'||!Number.isSafeInteger(n)||n<min)return fail('DISPATCH_STORE_CORRUPT');
  return n;
}
function frozenRequest(input:BrokerDispatchRequest):BrokerDispatchRequest{
  const parsed=operation.parse(input);Object.freeze(parsed.scope);return Object.freeze(parsed);
}
function sameRequest(raw:unknown,expected:BrokerDispatchRequest):boolean{
  const parsed=operation.safeParse(raw);
  if(!parsed.success)return false;
  const a=parsed.data,b=expected;
  return a.requestId===b.requestId&&a.capability===b.capability&&a.fingerprint===b.fingerprint&&
    (Object.keys(b.scope) as Array<keyof typeof b.scope>).every(k=>a.scope[k]===b.scope[k]);
}
export interface DispatchStoreConnection {
  query(sql:string,values?:unknown[]):Promise<{rows:Record<string,unknown>[]}>;
  /** Destroy a connection with an ambiguous COMMIT/ROLLBACK; never reuse it. */
  release(destroy?:boolean):void;
}
export interface DispatchStorePool {connect():Promise<DispatchStoreConnection>}
type Transaction={db:DispatchStoreConnection;now:()=>Promise<number>};
type Grant=Record<string,unknown>;

/**
 * Durable external dispatch server implementation, not an Agent fallback.
 * Every mutation serializes on a pre-provisioned authority row and its grant.
 * Global UUID tombstones are permanent, including lost acknowledgements.
 * PostgreSQL itself is NOT anti-restore storage. A separately protected
 * provenance/restore controller and real protected Broker observer are required
 * on every admission. Neither is synthesized by this class or its SQL schema.
 */
export class PostgresBrokerDispatchAuthority implements ExternalBrokerDispatchAuthority {
  private readonly authorityId:string;
  private readonly signingKey:KeyObject;
  private readonly permitMs:number;
  private readonly drainMs:number;
  private readonly requireCredentialFence:boolean;
  private readonly requireNativeCompletion:boolean;
  private readonly completion:ProtectedNativeCompletionReader|undefined;
  private readonly pool:DispatchStorePool;
  private readonly recoveryWitness:ProtectedRecoveryWitnessReadback|undefined;
  private readonly provenance:IndependentProvenanceCheck;
  private readonly observe:(request:BrokerDispatchRequest,signal?:AbortSignal)=>Promise<ProtectedBrokerEvidence|undefined>;
  private readonly verifyRevoke:(request:DispatchRevokeRequest,signal?:AbortSignal)=>Promise<boolean>;
  private readonly verifyDrain:(request:DispatchRevokeRequest,signal?:AbortSignal)=>Promise<boolean>;
  constructor(config:{pool:DispatchStorePool;authorityId:string;privateKeyPem:string;
    verifyProvenance:IndependentProvenanceCheck;
    readProtectedBroker:(request:BrokerDispatchRequest,signal?:AbortSignal)=>Promise<ProtectedBrokerEvidence|undefined>;
    verifyOwnerRevocation:(request:DispatchRevokeRequest,signal?:AbortSignal)=>Promise<boolean>;
    /** Zero pending DB claims alone is not proof that kernel processes drained. */
    verifyNativeDrain:(request:DispatchRevokeRequest,signal?:AbortSignal)=>Promise<boolean>;
    permitMs?:number;drainTimeoutMs?:number;requireCredentialFence?:boolean;
    requireNativeCompletion?:boolean;nativeCompletion?:ProtectedNativeCompletionConfig;
    recoveryWitness?:ProtectedRecoveryWitnessReadback}){
    this.authorityId=uuid.parse(config.authorityId);
    if(config.recoveryWitness!==undefined&&(!(config.recoveryWitness instanceof ProtectedRecoveryWitnessReadback)||config.recoveryWitness.authorityId!==this.authorityId))fail('DISPATCH_RECOVERY_WITNESS_INVALID');
    this.recoveryWitness=config.recoveryWitness;
    this.signingKey=createPrivateKey(config.privateKeyPem);
    if(this.signingKey.asymmetricKeyType!=='ed25519')fail('DISPATCH_STORE_SIGNER_INVALID');
    this.permitMs=config.permitMs??2000;this.drainMs=config.drainTimeoutMs??2000;
    this.requireCredentialFence=config.requireCredentialFence===true;
    this.requireNativeCompletion=config.requireNativeCompletion===true;
    this.completion=config.nativeCompletion?new ProtectedNativeCompletionReader(config.nativeCompletion):undefined;
    if(!Number.isSafeInteger(this.permitMs)||this.permitMs<10||this.permitMs>5000||
      !Number.isSafeInteger(this.drainMs)||this.drainMs<0||this.drainMs>5000||
      typeof config.verifyProvenance!=='function'||typeof config.readProtectedBroker!=='function'||
      typeof config.verifyOwnerRevocation!=='function'||typeof config.pool?.connect!=='function')
      fail('DISPATCH_STORE_CONFIG_INVALID');
    this.pool=config.pool;this.provenance=config.verifyProvenance;
    this.observe=config.readProtectedBroker;this.verifyRevoke=config.verifyOwnerRevocation;
    if(typeof config.verifyNativeDrain!=='function')fail('DISPATCH_STORE_CONFIG_INVALID');
    this.verifyDrain=config.verifyNativeDrain;
  }
  /** Startup preflight, before opening a protected listener. Does not
   * authorize a request, create a policy or manufacture native evidence. */
  async assertNativeCompletionPolicy(capabilities:readonly string[]):Promise<void>{
    if(!this.requireNativeCompletion||!this.completion||!capabilities.length||
      capabilities.length>128||new Set(capabilities).size!==capabilities.length)
      return fail('DISPATCH_STORE_NATIVE_COMPLETION_POLICY_REQUIRED');
    const reader=this.completion;
    await this.transaction(async tx=>{
      await this.trusted();
      for(const capability of capabilities){
        if(!await reader.checkPolicy(tx.db,this.authorityId,capability))
          return fail('DISPATCH_STORE_NATIVE_COMPLETION_POLICY_REQUIRED');
      }
      await this.trusted();
    });
  }
  private async trusted():Promise<void>{
    let p;
    try{p=await runLegacyObserver(signal=>this.provenance(signal))}catch{return fail('DISPATCH_STORE_PROVENANCE_UNAVAILABLE')}
    if(!p||p.verified!==true||p.authorityId!==this.authorityId||
      !Number.isSafeInteger(p.validUntil)||p.validUntil<=Date.now())
      fail('DISPATCH_STORE_PROVENANCE_UNVERIFIED');
  }
  private async currentBroker(op:BrokerDispatchRequest,expected:ProtectedBrokerEvidence):Promise<void>{
    let observed;
    try{observed=brokerSchema.safeParse(await runLegacyObserver(signal=>this.observe(op,signal)))}
    catch{return fail('DISPATCH_STORE_BROKER_UNAVAILABLE')}
    if(!observed.success||observed.data.brokerId!==expected.brokerId||
      observed.data.ownerEpoch!==op.scope.ownerEpoch||
      observed.data.grantGeneration!==op.scope.expectedGeneration)
      fail('DISPATCH_STORE_BROKER_UNVERIFIED');
  }
  private async transaction<T>(fn:(tx:Transaction)=>Promise<T>):Promise<T>{
    assertOutsideLegacyObserver();
    // Bounded authenticated read-only preflight, before any DB access.
    // No permit is returned or cached; locked checks below remain mandatory.
    await this.trusted();
    let db:DispatchStoreConnection;
    try{db=await this.pool.connect()}catch{return fail('DISPATCH_STORE_UNAVAILABLE')}
    let began=false,committing=false,destroy=false;
    try{
      await db.query('BEGIN');began=true;
      if(this.requireCredentialFence)await db.query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
      await db.query("SET LOCAL synchronous_commit='on'");
      await db.query("SET LOCAL statement_timeout='5000ms'");
      await db.query("SET LOCAL lock_timeout='3000ms'");
      await db.query("SET LOCAL idle_in_transaction_session_timeout='15000ms'");
      const settings=(await db.query("SELECT current_setting('fsync') AS fsync,"+
        "current_setting('full_page_writes') AS full_page_writes,pg_is_in_recovery() AS recovery,"+
        '(SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication '+
        'FROM pg_roles WHERE rolname=current_user) AS privileged_role,'+
        "has_schema_privilege(current_user,'core_dispatch','CREATE') AS schema_create,"+
        "has_table_privilege(current_user,'core_dispatch.claims','DELETE') AS history_delete,"+
        "has_table_privilege(current_user,'core_dispatch.claims','TRUNCATE') AS history_truncate,"+
        "has_table_privilege(current_user,'core_dispatch.grants','INSERT') AS grant_provision,"+
        "has_column_privilege(current_user,'core_dispatch.grants','owner_id','UPDATE') AS owner_rewrite")).rows[0];
      if(settings?.fsync!=='on'||settings.full_page_writes!=='on'||settings.recovery!==false)
        fail('DISPATCH_STORE_DURABILITY_UNVERIFIED');
      if(settings?.privileged_role!==false||settings.schema_create!==false||
        settings.history_delete!==false||settings.history_truncate!==false||
        settings.grant_provision!==false||settings.owner_rewrite!==false)
        fail('DISPATCH_STORE_ROLE_OVERPRIVILEGED');
      const authority=(await db.query('SELECT max_seen_ms,to_jsonb(a) AS authority_row FROM core_dispatch.authorities a '+
        'WHERE authority_id=$1 FOR UPDATE',[this.authorityId])).rows[0];
      if(!authority)fail('DISPATCH_STORE_NOT_PROVISIONED');
      const raw=authority?.authority_row;
      if(!raw||typeof raw!=='object'||Array.isArray(raw))fail('DISPATCH_RECOVERY_SCHEMA_UNKNOWN');
      const anchor=raw as Record<string,unknown>;
      const v3=['lifecycle_store_id','lifecycle_sequence','lifecycle_head'].map(k=>Object.hasOwn(anchor,k));
      if(v3.some(Boolean)&&!v3.every(Boolean))fail('DISPATCH_RECOVERY_SCHEMA_UNKNOWN');
      if(v3.every(Boolean)){
        if(!this.recoveryWitness)fail('DISPATCH_RECOVERY_WITNESS_REQUIRED');
        if(anchor.lifecycle_store_id!==null||anchor.lifecycle_sequence!==null||anchor.lifecycle_head!==null)fail('LIFECYCLE_LEGACY_WRITER_NOT_ENROLLED');
      }else if(this.recoveryWitness)fail('DISPATCH_RECOVERY_SCHEMA_REQUIRED');
      if(this.recoveryWitness)await assertLegacyAdmissionLocked(db,this.recoveryWitness);
      let last=integer(authority?.max_seen_ms,1);
      const now=async()=>{
        const row=(await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS now_ms')).rows[0];
        const time=integer(row?.now_ms,1);
        if(time<last)fail('DISPATCH_STORE_CLOCK_REWIND');
        last=time;return time;
      };
      const result=await fn({db,now});
      // Revalidate independently after staged mutations, before COMMIT.
      // Covers release and early-return reconciliation paths as well.
      await this.trusted();
      if(this.recoveryWitness)await assertLegacyAdmissionLocked(db,this.recoveryWitness);
      await db.query('UPDATE core_dispatch.authorities SET max_seen_ms=$2 WHERE authority_id=$1',
        [this.authorityId,await now()]);
      committing=true;
      await db.query('COMMIT');began=false;committing=false;
      return result;
    }catch(error){
      if(committing)destroy=true;
      if(began){try{await db.query('ROLLBACK')}catch{destroy=true}}
      if(error instanceof WitnessAuthorityError)throw error;
      return fail('DISPATCH_STORE_TRANSACTION_UNKNOWN');
    }finally{db.release(destroy)}
  }
  private async grant(tx:Transaction,op:BrokerDispatchRequest,broker:ProtectedBrokerEvidence):Promise<Grant>{
    const s=op.scope;
    const row=(await tx.db.query('SELECT * FROM core_dispatch.grants '+
      'WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[this.authorityId,s.deviceId])).rows[0];
    if(!row||row.state!=='ACTIVE'||row.owner_id!==s.ownerId||row.device_epoch!==s.deviceEpoch||
      row.session_epoch!==s.sessionEpoch||row.broker_id!==broker.brokerId||
      integer(row.owner_epoch,1)!==s.ownerEpoch||integer(row.generation,1)!==s.expectedGeneration)
      return fail('DISPATCH_STORE_GRANT_REVOKED');
    const time=await tx.now();
    if((s.requiredPrivilege==='CORE'&&row.core_enabled!==true)||
      (s.requiredPrivilege==='ROOT'&&(row.root_expires_ms===null||integer(row.root_expires_ms,1)<=time)))
      fail('DISPATCH_STORE_PRIVILEGE_EXPIRED');
    return row;
  }
  private credential(input:AuthenticatedDispatchCredential|undefined){
    if(!this.requireCredentialFence&&input===undefined)return undefined;
    const parsed=credentialSchema.safeParse(input);
    if(!parsed.success)return fail('DISPATCH_STORE_AUTHENTICATED_CREDENTIAL_REQUIRED');
    return Object.freeze(parsed.data);
  }
  private async lockCredential(tx:Transaction,op:BrokerDispatchRequest,broker:ProtectedBrokerEvidence,
    credential:AuthenticatedDispatchCredential|undefined,existing:boolean):Promise<void>{
    if(!credential)return;
    // The operator-owned function takes FOR SHARE on the precise credential
    // row. PostgreSQL keeps that lock until COMMIT/ROLLBACK, conflicting with
    // UPDATE/DELETE (including credential revoke). No runtime UPDATE grant
    // on credential rows is needed. The function must be explicitly installed.
    const role=(await tx.db.query("SELECT NOT (has_any_column_privilege(current_user,'core_dispatch.broker_credentials','INSERT,UPDATE,REFERENCES') OR "+
      "has_table_privilege(current_user,'core_dispatch.broker_credentials','DELETE,TRUNCATE,TRIGGER') OR "+
      "has_any_column_privilege(current_user,'core_dispatch.claim_credentials','UPDATE,REFERENCES') OR "+
      "has_table_privilege(current_user,'core_dispatch.claim_credentials','DELETE,TRUNCATE,TRIGGER')) AS restricted")).rows[0];
    if(role?.restricted!==true)fail('DISPATCH_STORE_CREDENTIAL_ROLE_OVERPRIVILEGED');
    const s=op.scope;
    const locked=await tx.db.query('SELECT core_dispatch.lock_active_broker_credential($1,$2,$3,$4,$5,$6,$7,$8) AS active',
      [this.authorityId,credential.credentialSha256,credential.certificateSha256,
        broker.brokerId,s.ownerId,s.deviceId,s.deviceEpoch,s.sessionEpoch]);
    if(locked.rows.length!==1||locked.rows[0]?.active!==true)
      fail('DISPATCH_STORE_CREDENTIAL_REVOKED_OR_STALE');
    if(existing){
      const row=(await tx.db.query('SELECT credential_sha256,certificate_sha256 FROM core_dispatch.claim_credentials '+
        'WHERE authority_id=$1 AND request_id=$2',[this.authorityId,op.requestId])).rows[0];
      if(row?.credential_sha256!==credential.credentialSha256||row.certificate_sha256!==credential.certificateSha256)
        fail('DISPATCH_STORE_CREDENTIAL_RESERVATION_MISMATCH');
    }
  }
  private signed(value:Record<string,unknown>):DispatchClaim{
    const bytes=Buffer.from(JSON.stringify(value),'utf8');
    return {payload:bytes.toString('base64url'),signature:sign(null,bytes,this.signingKey).toString('base64url')};
  }
  private permit(kind:'broker_dispatch_permit_v1'|'broker_dispatch_commit_v1',
    op:BrokerDispatchRequest,broker:ProtectedBrokerEvidence,dispatchId:string,nonce:string,
    time:number,expiresAtMs:number):DispatchClaim{
    return this.signed({kind,authorityId:this.authorityId,brokerId:broker.brokerId,dispatchId,
      challengeNonce:nonce,requestId:op.requestId,fingerprint:op.fingerprint,capability:op.capability,
      ownerId:op.scope.ownerId,deviceId:op.scope.deviceId,deviceEpoch:op.scope.deviceEpoch,
      sessionEpoch:op.scope.sessionEpoch,ownerEpoch:op.scope.ownerEpoch,
      generation:op.scope.expectedGeneration,privilege:op.scope.requiredPrivilege,
      issuedAtMs:time,expiresAtMs});
  }
  private expiry(op:BrokerDispatchRequest,grant:Grant,time:number):number{
    const expires=op.scope.requiredPrivilege==='ROOT'
      ?Math.min(time+this.permitMs,integer(grant.root_expires_ms,1)):time+this.permitMs;
    if(expires<=time)fail('DISPATCH_STORE_PRIVILEGE_EXPIRED');
    return expires;
  }
  /** Operation-specific anchored correspondence on the original owner
   * transaction. Reuses the existing request, grant, claim and completion
   * codecs. It does not open a pool, lock another row, issue a permit, call
   * an effect observer or change the legacy mutation paths. The caller must
   * independently retain authority/grant/claim locks and actual native custody.
   */
  async reviewAnchoredCoreOperationLocked(db:DispatchStoreConnection,provider:ProtectedRecoveryRuntimeAdmission,input:Readonly<{
    participant:OperationParticipantReviewIdentity;head:Head;phase:'BEGIN'|'COMMIT'|'RELEASE';
    request:BrokerDispatchRequest;brokerId:string;beginNonce:string;dispatchId?:string;commitNonce?:string;
    authenticatedCredential?:AuthenticatedDispatchCredential;
  }>,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const i=structuredClone(input),op=frozenRequest(i.request),s=op.scope,r=i.participant.registration;
    const bad=()=>fail('DISPATCH_ANCHORED_OPERATION_REVIEW_DENIED');
    if(!(provider instanceof ProtectedRecoveryRuntimeAdmission)||!this.recoveryWitness||r.authorityId!==this.authorityId||
       s.deviceId!==r.deviceId||s.ownerId!==r.grantOwnerId||s.deviceEpoch!==r.deviceEpoch||s.sessionEpoch!==r.sessionEpoch||
       String(s.ownerEpoch)!==r.ownerEpoch||String(s.expectedGeneration)!==r.generation||
       !['BEGIN','COMMIT','RELEASE'].includes(i.phase)||!uuid.safeParse(i.brokerId).success||
       !nonceSchema.safeParse(i.beginNonce).success||i.beginNonce==='0'.repeat(64)||op.fingerprint==='0'.repeat(64))return bad();
    const before=await provider.reviewAnchoredOperationContextLocked(db,'CORE_WRITER',i.participant,i.head,this.recoveryWitness,signal);
    const rows=await db.query('SELECT * FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2',[this.authorityId,s.deviceId]);
    const grant=rows.rows[0];
    if(rows.rows.length!==1||!grant||grant.state!=='ACTIVE'||grant.owner_id!==s.ownerId||grant.device_epoch!==s.deviceEpoch||
       grant.session_epoch!==s.sessionEpoch||grant.broker_id!==i.brokerId||integer(grant.owner_epoch,1)!==s.ownerEpoch||
       integer(grant.generation,1)!==s.expectedGeneration)return bad();
    if(i.phase!=='RELEASE'&&((s.requiredPrivilege==='CORE'&&grant.core_enabled!==true)||
       (s.requiredPrivilege==='ROOT'&&(grant.root_expires_ms===null||integer(grant.root_expires_ms,1)<=before.checkedAtMs))))return bad();
    const claims=await db.query('SELECT * FROM core_dispatch.claims WHERE request_id=$1',[op.requestId]);
    const claim=claims.rows[0];
    if(i.phase==='BEGIN'){
      if(claims.rows.length!==0||i.dispatchId!==undefined||i.commitNonce!==undefined)return bad();
    }else{
      if(claims.rows.length!==1||!claim||!uuid.safeParse(i.dispatchId).success||claim.authority_id!==this.authorityId||
         claim.device_id!==s.deviceId||claim.dispatch_id!==i.dispatchId||claim.broker_id!==i.brokerId||
         claim.begin_nonce!==i.beginNonce||!sameRequest(claim.request,op))return bad();
      if(i.phase==='COMMIT'){
        if(claim.state!=='RESERVED'||claim.commit_nonce!==null||claim.commit_expires_ms!==null||
           integer(claim.reserve_expires_ms,1)<=before.checkedAtMs||!nonceSchema.safeParse(i.commitNonce).success||
           i.commitNonce===i.beginNonce||i.commitNonce==='0'.repeat(64))return bad();
      }else if(claim.state==='COMMITTED'){
        // Existing independently signed completion reader is terminal status
        // only, never permanent fence or permission to run another effect.
        if(!this.completion||typeof claim.commit_nonce!=='string'||claim.commit_nonce!==i.commitNonce||
           typeof claim.dispatch_id!=='string'||typeof claim.broker_id!=='string'||
           !await this.completion.hasCompletion(db,{authorityId:this.authorityId,dispatchId:claim.dispatch_id,
             brokerId:claim.broker_id,commitNonce:claim.commit_nonce,request:op,reservedAtMs:integer(claim.reserved_at_ms,1)},before.checkedAtMs))return bad();
      }else if(claim.state!=='RESERVED'||claim.commit_nonce!==null||i.commitNonce!==undefined)return bad();
    }
    // Reuse the existing operator-owned credential fence, in the same
    // grant/claim -> credential order as actual BEGIN/COMMIT. A release is
    // historical and must not become a new credential activation.
    const credential=i.phase==='RELEASE'?undefined:this.credential(i.authenticatedCredential);
    if(credential){
      if(credential.certificateSha256!==i.participant.principalSha256)return bad();
      const broker=brokerSchema.parse({verified:true,brokerId:i.brokerId,ownerId:s.ownerId,deviceId:s.deviceId,deviceEpoch:s.deviceEpoch,sessionEpoch:s.sessionEpoch,ownerEpoch:s.ownerEpoch,generation:s.expectedGeneration});
      await this.lockCredential({db,now:async()=>before.checkedAtMs},op,broker,credential,i.phase==='COMMIT');
    }
    if(i.phase!=='RELEASE')await this.completionPolicy({db,now:async()=>before.checkedAtMs},op);
    const after=await provider.reviewAnchoredOperationContextLocked(db,'CORE_WRITER',i.participant,i.head,this.recoveryWitness,signal);
    signal?.throwIfAborted();
    if(after.transactionIdentity!==before.transactionIdentity||after.transitionSha256!==before.transitionSha256||
       before.expiresMs<=provider.runtimeClock().now()||after.expiresMs<=provider.runtimeClock().now())return bad();
    if(i.phase!=='RELEASE'&&s.requiredPrivilege==='ROOT'&&integer(grant.root_expires_ms,1)<=after.checkedAtMs)return bad();
    if(i.phase==='COMMIT'&&integer(claim?.reserve_expires_ms,1)<=after.checkedAtMs)return bad();
    const finalGrant=await db.query('SELECT * FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2',[this.authorityId,s.deviceId]);
    const finalClaim=await db.query('SELECT * FROM core_dispatch.claims WHERE request_id=$1',[op.requestId]);
    if(JSON.stringify(finalGrant.rows)!==JSON.stringify(rows.rows)||JSON.stringify(finalClaim.rows)!==JSON.stringify(claims.rows))return bad();
    if(credential){
      const broker=brokerSchema.parse({verified:true,brokerId:i.brokerId,ownerId:s.ownerId,deviceId:s.deviceId,deviceEpoch:s.deviceEpoch,sessionEpoch:s.sessionEpoch,ownerEpoch:s.ownerEpoch,generation:s.expectedGeneration});
      await this.lockCredential({db,now:async()=>after.checkedAtMs},op,broker,credential,i.phase==='COMMIT');
    }
    signal?.throwIfAborted();if(Math.min(before.expiresMs,after.expiresMs)<=provider.runtimeClock().now())return bad();
    return Object.freeze({status:'CORE_OPERATION_CORRESPONDENCE_ONLY' as const,phase:i.phase,
      nativeCustodyVerified:false as const,runtimeAuthorized:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
  }
  async beginIfCurrent(value:BrokerDispatchRequest,evidence:ProtectedBrokerEvidence,nonce:string,
    authenticatedCredential?:AuthenticatedDispatchCredential):Promise<DispatchClaim>{
    const credential=this.credential(authenticatedCredential);
    const op=frozenRequest(value),broker=Object.freeze(brokerSchema.parse(evidence));nonceSchema.parse(nonce);
    return this.transaction(async tx=>{
      await this.trusted();await this.currentBroker(op,broker);
      await this.grant(tx,op,broker);
      const previous=(await tx.db.query('SELECT request_id FROM core_dispatch.claims WHERE request_id=$1',
        [op.requestId])).rows[0];
      if(previous)fail('DISPATCH_STORE_REQUEST_REPLAY');
      await this.trusted();await this.currentBroker(op,broker);
      const grant=await this.grant(tx,op,broker);
      await this.lockCredential(tx,op,broker,credential,false);
      await this.completionPolicy(tx,op);
      const time=await tx.now(),expires=this.expiry(op,grant,time),dispatchId=randomUUID();
      const sequence=(await tx.db.query('UPDATE core_dispatch.authorities SET sequence=sequence+1 '+
        'WHERE authority_id=$1 RETURNING sequence',[this.authorityId])).rows[0];
      integer(sequence?.sequence,1);
      await tx.db.query('INSERT INTO core_dispatch.claims '+
        '(request_id,authority_id,device_id,dispatch_id,broker_id,request,sequence,reserved_at_ms,'+
        'reserve_expires_ms,begin_nonce,state) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,\'RESERVED\')',
        [op.requestId,this.authorityId,op.scope.deviceId,dispatchId,broker.brokerId,JSON.stringify(op),
          sequence?.sequence,time,expires,nonce]);
      if(credential)await tx.db.query('INSERT INTO core_dispatch.claim_credentials '+
        '(authority_id,request_id,credential_sha256,certificate_sha256) VALUES($1,$2,$3,$4)',
        [this.authorityId,op.requestId,credential.credentialSha256,credential.certificateSha256]);
      return this.permit('broker_dispatch_permit_v1',op,broker,dispatchId,nonce,time,expires);
    });
  }
  async commitIfCurrent(value:BrokerDispatchRequest,evidence:ProtectedBrokerEvidence,
    dispatchId:string,nonce:string,authenticatedCredential?:AuthenticatedDispatchCredential):Promise<DispatchClaim>{
    const credential=this.credential(authenticatedCredential);
    const op=frozenRequest(value),broker=Object.freeze(brokerSchema.parse(evidence));
    uuid.parse(dispatchId);nonceSchema.parse(nonce);
    return this.transaction(async tx=>{
      await this.trusted();await this.currentBroker(op,broker);
      await this.grant(tx,op,broker);
      const claim=(await tx.db.query('SELECT * FROM core_dispatch.claims WHERE request_id=$1 FOR UPDATE',
        [op.requestId])).rows[0];
      if(!claim||claim.authority_id!==this.authorityId||claim.dispatch_id!==dispatchId||
        claim.broker_id!==broker.brokerId||!sameRequest(claim.request,op)||claim.state!=='RESERVED')
        fail('DISPATCH_STORE_COMMIT_REPLAY_OR_SCOPE');
      await this.trusted();await this.currentBroker(op,broker);
      const grant=await this.grant(tx,op,broker);
      await this.lockCredential(tx,op,broker,credential,true);
      await this.completionPolicy(tx,op);
      const time=await tx.now();
      const expires=this.expiry(op,grant,time);
      if(integer(claim?.reserve_expires_ms,1)<=time)fail('DISPATCH_STORE_RESERVATION_EXPIRED');
      await tx.db.query("UPDATE core_dispatch.claims SET state='COMMITTED',commit_nonce=$2,"+
        'commit_expires_ms=$3 WHERE request_id=$1',[op.requestId,nonce,expires]);
      return this.permit('broker_dispatch_commit_v1',op,broker,dispatchId,nonce,time,expires);
    });
  }
  private async completionPolicy(tx:Transaction,op:BrokerDispatchRequest){
    if(!this.requireNativeCompletion)return;
    if(!this.completion||!await this.completion.checkPolicy(tx.db,this.authorityId,op.capability))
      fail('DISPATCH_STORE_NATIVE_COMPLETION_POLICY_REQUIRED');
  }
  private async completionVerified(tx:Transaction,claim:Record<string,unknown>,op:BrokerDispatchRequest){
    if(!this.requireNativeCompletion)return true;
    if(!this.completion||claim.state!=='COMMITTED'||
      typeof claim.commit_nonce!=='string'||typeof claim.dispatch_id!=='string'||typeof claim.broker_id!=='string')return false;
    return this.completion.hasCompletion(tx.db,{authorityId:this.authorityId,
      dispatchId:claim.dispatch_id,brokerId:claim.broker_id,commitNonce:claim.commit_nonce,
      request:op,reservedAtMs:integer(claim.reserved_at_ms,1)},await tx.now());
  }
  async release(value:DispatchReleaseRequest):Promise<void>{
    const parsed=releaseSchema.parse(value),op=frozenRequest(parsed.request);
    const dispatchId=parsed.dispatchId,brokerId=parsed.brokerId;
    // Revoked credentials must still settle their own original claim; release
    // cannot reauthorize or erase it. The HTTP layer authenticates the Broker.
    await this.transaction(async tx=>{
      await this.trusted();
      const claim=(await tx.db.query('SELECT * FROM core_dispatch.claims WHERE request_id=$1 FOR UPDATE',
        [op.requestId])).rows[0];
      if(!claim||claim.authority_id!==this.authorityId||claim.dispatch_id!==dispatchId||
        claim.broker_id!==brokerId||!sameRequest(claim.request,op)||claim.state==='RELEASED')
        return fail('DISPATCH_STORE_RELEASE_SCOPE_OR_REPLAY');
      if(claim.state==='COMMITTED'&&!await this.completionVerified(tx,claim,op))
        fail('DISPATCH_STORE_NATIVE_COMPLETION_REQUIRED');
      await tx.db.query("UPDATE core_dispatch.claims SET state='RELEASED' WHERE request_id=$1",[op.requestId]);
    });
  }
  /** Read-only native witness, never a retry of the revoked operation.
   * Bound a hung observer while the grant/claim rows are locked. A late
   * true response after the deadline cannot authorize a REVOKED receipt. */
  private async nativeDrainBefore(op:DispatchRevokeRequest,deadline:bigint):Promise<boolean>{
    const remaining=deadline-process.hrtime.bigint();
    if(remaining<=0n)return false;
    const budget=Math.max(1,Math.floor(Number(remaining)/1000000));
    try{
      const ok=await runLegacyObserver(signal=>this.verifyDrain(op,signal),budget);
      return ok===true&&process.hrtime.bigint()<deadline;
    }catch{return false;}
  }
  async revokeAndDrain(value:DispatchRevokeRequest,nonce:string):Promise<DispatchClaim>{
    const op=Object.freeze(revokeSchema.parse(value));nonceSchema.parse(nonce);
    if(op.expectedGeneration>=Number.MAX_SAFE_INTEGER)fail('DISPATCH_STORE_GENERATION_EXHAUSTED');
    // Persist the admission fence BEFORE waiting for a running Broker. No
    // uncertainty or drain timeout may roll this transition back to ACTIVE.
    await this.transaction(async tx=>{
      await this.trusted();
      let approved=false;try{approved=await runLegacyObserver(signal=>this.verifyRevoke(op,signal))}catch{}
      if(approved!==true)fail('DISPATCH_STORE_OWNER_APPROVAL_REQUIRED');
      const row=(await tx.db.query('SELECT * FROM core_dispatch.grants '+
        'WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[this.authorityId,op.deviceId])).rows[0];
      if(!row||row.state!=='ACTIVE'||row.owner_id!==op.ownerId||row.device_epoch!==op.deviceEpoch||
        row.session_epoch!==op.sessionEpoch||integer(row.generation,1)!==op.expectedGeneration)
        fail('DISPATCH_STORE_REVOKE_STALE');
      await this.trusted();
      await tx.db.query("UPDATE core_dispatch.grants SET state='REVOKING',generation=generation+1,"+
        'core_enabled=false,root_expires_ms=NULL WHERE authority_id=$1 AND device_id=$2',
        [this.authorityId,op.deviceId]);
    });
    return this.finishRevoking(op,nonce);
  }
  /** Protected recovery-only entry. Not a wire route, not an effect admission,
   * and not a retry of revoke/commit. A newly verified owner approval is
   * required and the already durable fence must match its original scope.
   * Never increment generation twice or clear a tombstone after UNKNOWN. */
  async reconcileRevoking(value:DispatchRevokeRequest,nonce:string):Promise<DispatchClaim>{
    const op=Object.freeze(revokeSchema.parse(value));nonceSchema.parse(nonce);
    if(!this.requireNativeCompletion||!this.completion)
      fail('DISPATCH_STORE_NATIVE_COMPLETION_POLICY_REQUIRED');
    if(op.expectedGeneration>=Number.MAX_SAFE_INTEGER)fail('DISPATCH_STORE_GENERATION_EXHAUSTED');
    return this.finishRevoking(op,nonce,true);
  }
  private async finishRevoking(op:Readonly<DispatchRevokeRequest>,nonce:string,recheckApproval=false):Promise<DispatchClaim>{
    const deadline=process.hrtime.bigint()+BigInt(this.drainMs)*1000000n;
    for(;;){
      const completed=await this.transaction(async tx=>{
        await this.trusted();
        if(recheckApproval){let approved=false;try{approved=await runLegacyObserver(signal=>this.verifyRevoke(op,signal))}catch{}if(approved!==true)fail('DISPATCH_STORE_OWNER_APPROVAL_REQUIRED');}
        const row=(await tx.db.query('SELECT * FROM core_dispatch.grants '+
          'WHERE authority_id=$1 AND device_id=$2 FOR UPDATE',[this.authorityId,op.deviceId])).rows[0];
        if(!row||row.state!=='REVOKING'||row.owner_id!==op.ownerId||row.device_epoch!==op.deviceEpoch||
          row.session_epoch!==op.sessionEpoch||integer(row.generation,1)!==op.expectedGeneration+1||
          row.core_enabled!==false||row.root_expires_ms!==null)
          fail('DISPATCH_STORE_REVOKE_STALE');
        // Native completion is independent of the original HTTP credential.
        // Reconcile only durable signed completion for exact committed claims.
        // A bounded batch avoids a long transaction on unbounded backlog.
        if(this.requireNativeCompletion){
          const outstanding=await tx.db.query("SELECT * FROM core_dispatch.claims WHERE authority_id=$1 AND device_id=$2 "+
            "AND state='COMMITTED' ORDER BY sequence LIMIT 32 FOR UPDATE",[this.authorityId,op.deviceId]);
          for(const claim of outstanding.rows){
            const requested=operation.safeParse(claim.request);
            if(!requested.success)return fail('DISPATCH_STORE_CORRUPT');
            if(await this.completionVerified(tx,claim,requested.data))
              await tx.db.query("UPDATE core_dispatch.claims SET state='RELEASED' WHERE request_id=$1",[requested.data.requestId]);
          }
        }
        const pending=(await tx.db.query("SELECT COUNT(*)::bigint AS pending FROM core_dispatch.claims "+
          "WHERE authority_id=$1 AND device_id=$2 AND state='COMMITTED'",
          [this.authorityId,op.deviceId])).rows[0];
        if(integer(pending?.pending)>0)return false;
        if(!await this.nativeDrainBefore(op,deadline))return false;
        await this.trusted();
        if(process.hrtime.bigint()>=deadline)return false;
        await tx.db.query("UPDATE core_dispatch.grants SET state='REVOKED' "+
          'WHERE authority_id=$1 AND device_id=$2',[this.authorityId,op.deviceId]);
        return true;
      });
      if(completed)return this.signed({kind:'broker_dispatch_revocation_v1',authorityId:this.authorityId,
        deviceId:op.deviceId,ownerId:op.ownerId,deviceEpoch:op.deviceEpoch,sessionEpoch:op.sessionEpoch,
        challengeNonce:nonce,previousGeneration:op.expectedGeneration,generation:op.expectedGeneration+1,
        drained:true,revoked:true});
      if(process.hrtime.bigint()>=deadline)fail('DISPATCH_STORE_DRAIN_UNKNOWN');
      await new Promise<void>(resolve=>setTimeout(resolve,25));
    }
  }
}
