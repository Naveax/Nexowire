import * as z from 'zod';
import {runCancellableReadOnlyObservation} from './recovery-legacy-admission.js';
import type {DispatchStorePool,DispatchStoreConnection} from '../agent/postgres-broker-dispatch-authority.js';
import type {DispatchRevokeRequest} from '../agent/broker-external-dispatch-fence.js';
import {createSignedHelperSelectionEvidenceVerifier,type SignedHelperEvidenceConfig} from './signed-helper-selection-evidence.js';
import type {HelperAuthorityScope,HelperLease} from './postgres-helper-selection-authority.js';
import type {HelperSelection} from '../installer/protected-transfer-helper-lifecycle.js';

const uuid=z.string().uuid(),hex=z.string().length(64).regex(/^[a-f0-9]{64}$/);
const scopeSchema=z.strictObject({authorityId:uuid,deviceId:uuid,ownerId:uuid,deviceEpoch:uuid,sessionEpoch:uuid,
  ownerEpoch:z.number().int().positive().safe(),generation:z.number().int().positive().safe(),brokerId:uuid});
const number=(v:unknown)=>typeof v==='string'&&/^[0-9]+$/.test(v)?Number(v):v;
function exactSelectionIdentity(row:Record<string,unknown>|undefined,s:HelperAuthorityScope){
  return !!row&&row.owner_id===s.ownerId&&row.device_epoch===s.deviceEpoch&&row.session_epoch===s.sessionEpoch&&
    number(row.owner_epoch)===s.ownerEpoch&&number(row.generation)===s.generation&&row.broker_id===s.brokerId;
}
// Same readback rows, no new signed encoding or lock. The original
// CORE revoke transaction remains the only authority-lock owner.
const grantFields=['authority_id','device_id','owner_id','device_epoch','session_epoch','owner_epoch','generation','broker_id','state','core_enabled','root_expires_ms'] as const;
const selectionFields=['authority_id','device_id','owner_id','device_epoch','session_epoch','owner_epoch','generation','broker_id','revision','sha256','signer_sha256'] as const;
const leaseFields=['id','request_id','authority_id','device_id','kind','request_hash','expected_revision','committed_revision','state'] as const;
function sameReadbackRows(a:readonly Record<string,unknown>[],b:readonly Record<string,unknown>[],fields:readonly string[]){
  return a.length===b.length&&a.every((row,i)=>fields.every(k=>Object.hasOwn(row,k)&&Object.hasOwn(b[i]!,k)&&Object.is(row[k],b[i]![k])));
}
function selected(row:Record<string,unknown>):HelperSelection{
  const value=z.strictObject({revision:uuid,pin:z.strictObject({sha256:hex,signerSha256:hex}).nullable()}).parse({
    revision:row.revision,pin:row.sha256===null&&row.signer_sha256===null?null:{sha256:row.sha256,signerSha256:row.signer_sha256}});
  if(value.pin)Object.freeze(value.pin);return Object.freeze(value);
}
function lease(row:Record<string,unknown>,current:HelperSelection):HelperLease{
  const value=z.strictObject({id:uuid,requestId:uuid,kind:z.enum(['RUNTIME','DEPLOYMENT']),expectedRevision:uuid}).parse({
    id:row.id,requestId:row.request_id,kind:row.kind,expectedRevision:row.expected_revision});
  if((row.state!=='ACTIVE'&&row.state!=='COMMITTED')||current.revision!==(row.committed_revision??row.expected_revision)||
     (row.state==='COMMITTED'&&(value.kind!=='DEPLOYMENT'||!uuid.safeParse(row.committed_revision).success))||
     (row.state==='ACTIVE'&&row.committed_revision!==null))throw Error('HELPER_DRAIN_LEASE_INVALID');
  return Object.freeze(value);
}
/** Read-only observer for the existing CORE revoke transaction hook ONLY.
 * Caller already holds core_dispatch.authorities lock; never acquire it again.
 * The grant is REVOKING, so all old runtime read/commit/acquire paths are
 * fenced. Keep unreleased lease history even after independently proven drain.
 * A separate operator recovery procedure is needed to reconcile/re-pair. */
export function composeHelperSelectionRevokeDrain(config:{
  pool:DispatchStorePool;scope:HelperAuthorityScope;nativeEvidence:SignedHelperEvidenceConfig;
  verifyExistingNativeDrain:(request:DispatchRevokeRequest,signal?:AbortSignal)=>Promise<boolean>;
}){
  const scope=Object.freeze(scopeSchema.parse(config.scope));
  const verify=createSignedHelperSelectionEvidenceVerifier(config.nativeEvidence);
  if(typeof config.pool?.connect!=='function'||typeof config.verifyExistingNativeDrain!=='function')throw Error('HELPER_DRAIN_CONFIG_INVALID');
  const pool=config.pool,existing=config.verifyExistingNativeDrain;
  const observe=async(input:DispatchRevokeRequest,signal?:AbortSignal):Promise<boolean>=>{
    const req=Object.freeze({...input});
    if(signal?.aborted)return false;
    if(!uuid.safeParse(req?.deviceId).success||!uuid.safeParse(req?.ownerId).success||
       !uuid.safeParse(req?.deviceEpoch).success||!uuid.safeParse(req?.sessionEpoch).success||
       !Number.isSafeInteger(req.expectedGeneration)||req.expectedGeneration<1||req.expectedGeneration>=Number.MAX_SAFE_INTEGER)return false;
    let db:DispatchStoreConnection|undefined,opened=false,destroy=false;
    try{
      db=await pool.connect();
      if(signal?.aborted)return false;
      // Bound read-only SQL on a separate connection. The existing CORE
      // transaction holds the authority lock; these queries never lock rows.
      await db.query('BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY');opened=true;
      await db.query("SET LOCAL statement_timeout='2000ms'");
      await db.query("SET LOCAL lock_timeout='1000ms'");
      const args=[scope.authorityId,req.deviceId];
      const grantQuery='SELECT * FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2';
      const selectionQuery='SELECT * FROM helper_selection.selections WHERE authority_id=$1 AND device_id=$2';
      const leaseQuery="SELECT * FROM helper_selection.leases WHERE authority_id=$1 AND device_id=$2 AND state<>'RELEASED'";
      const grants=(await db.query(grantQuery,args)).rows,grant=grants[0];
      if(grants.length!==1||!grant||grant.state!=='REVOKING'||grant.core_enabled!==false||grant.root_expires_ms!==null||
         grant.owner_id!==req.ownerId||grant.device_epoch!==req.deviceEpoch||
         grant.session_epoch!==req.sessionEpoch||number(grant.generation)!==req.expectedGeneration+1)return false;
      const rows=(await db.query(selectionQuery,args)).rows;
      const unchanged=async(slots?:readonly Record<string,unknown>[])=>{
        if(signal?.aborted)return false;
        if(!sameReadbackRows(grants,(await db!.query(grantQuery,args)).rows,grantFields)||
           !sameReadbackRows(rows,(await db!.query(selectionQuery,args)).rows,selectionFields))return false;
        if(slots!==undefined&&!sameReadbackRows(slots,(await db!.query(leaseQuery,args)).rows,leaseFields))return false;
        return !signal?.aborted;
      };
      if(rows.length>1)return false;
      // Other devices without any helper enrollment still require the existing
      // native drain. Never treat a different managed scope as un-enrolled.
      if(req.deviceId!==scope.deviceId)return rows.length===0&&await runCancellableReadOnlyObservation(active=>existing(req,active),3500,signal)===true&&await unchanged();
      const row=rows[0];
      if(!row||!exactSelectionIdentity(row,scope)||req.ownerId!==scope.ownerId||req.deviceEpoch!==scope.deviceEpoch||
         req.sessionEpoch!==scope.sessionEpoch||req.expectedGeneration!==scope.generation||number(grant.owner_epoch)!==scope.ownerEpoch||
         grant.broker_id!==scope.brokerId)return false;
      const current=selected(row);
      const slots=(await db.query(leaseQuery,args)).rows;
      if(slots.length>1)return false;
      if(slots[0]){
        const active=lease(slots[0],current);
        const [helperDrained,coreDrained]=await Promise.all([
          verify(Object.freeze({phase:'RELEASE',scope,lease:active,selection:current}),signal),
          runCancellableReadOnlyObservation(active=>existing(req,active),3500,signal),
        ]);
        return helperDrained===true&&coreDrained===true&&await unchanged(slots);
      }
      return await runCancellableReadOnlyObservation(active=>existing(req,active),3500,signal)===true&&await unchanged(slots);
    }catch{destroy=true;return false;}
    finally{
      if(db){
        if(opened&&!destroy)try{await db.query('ROLLBACK');}catch{destroy=true;}
        db.release(destroy);
        if(destroy)throw Error('HELPER_DRAIN_CONNECTION_UNVERIFIED');
      }
    }
  };
  // A return inside observe is provisional until the read-only transaction
  // has been closed and its connection released. Do not publish a positive
  // drain after ambiguous cleanup, release failure or late cancellation.
  return async(input:DispatchRevokeRequest,signal?:AbortSignal):Promise<boolean>=>{
    try{return await observe(input,signal)===true&&!signal?.aborted;}
    catch{return false;}
  };
}
/** Read-only exact selection preflight for the sole AI07 production
 * launcher. Never enroll, restore, acquire a lease or change grant state. */
export async function assertHelperSelectionStartup(pool:DispatchStorePool,input:HelperAuthorityScope,signal?:AbortSignal){
  signal?.throwIfAborted();
  const scope=Object.freeze(scopeSchema.parse(input));
  const connection=await pool.connect();
  let begun=false,destroy=false,verified=false;
  try{
    signal?.throwIfAborted();
    await connection.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');begun=true;
    await connection.query("SET LOCAL statement_timeout='2000ms'");
    await connection.query("SET LOCAL lock_timeout='1000ms'");
    const args=[scope.authorityId,scope.deviceId];
    const grant=(await connection.query('SELECT * FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2',args)).rows[0];
    const row=(await connection.query('SELECT * FROM helper_selection.selections WHERE authority_id=$1 AND device_id=$2',args)).rows[0];
    if(grant?.state!=='ACTIVE'||!exactSelectionIdentity(grant,scope)||!row||!exactSelectionIdentity(row,scope))
      throw Error('HELPER_STARTUP_SCOPE_UNVERIFIED');
    selected(row);signal?.throwIfAborted();verified=true;
  }catch(error){destroy=true;throw error;}
  finally{
    if(begun&&!destroy)try{await connection.query('ROLLBACK');}catch{destroy=true;}
    connection.release(destroy);
    if(verified&&destroy)throw Error('HELPER_STARTUP_CONNECTION_UNVERIFIED');
  }
  // Successful readback is provisional until cleanup has completed. A late
  // cancellation must not let the existing three-listener startup proceed.
  signal?.throwIfAborted();
}
