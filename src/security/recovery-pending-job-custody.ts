import {createHash} from 'node:crypto';
import type {DispatchStoreConnection} from '../agent/postgres-broker-dispatch-authority.js';

// Shared AI07 caller-side adapter, not a second anchor, authorization,
// connection pool, mutation, retry, or substitute for the independent observer.
const first=['authorityId','storeId','jobId','requestId','jobSha256','claimSha256','terminalHead','planSha256','previousSequence','previousHash'] as const;
const tail=['evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'] as const;
const keys=[...first,...tail,'nextHash'] as const;
type Field=typeof keys[number];
export type PendingJobCustodyTransition=Readonly<Record<Field,string>>;
const deny=():never=>{throw Error('PENDING_JOB_CUSTODY_DENIED');};
const hex=(x:unknown):x is string=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const uuid=(x:unknown):x is string=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
const sha=(x:string)=>createHash('sha256').update(x,'utf8').digest('hex');

export function pendingJobCustodyMarkers(input:unknown):readonly number[]{
  if(!input||typeof input!=='object'||Array.isArray(input))return deny();
  const t=input as Record<string,unknown>;
  if(Object.keys(t).length!==keys.length||!keys.every(k=>Object.hasOwn(t,k)&&typeof t[k]==='string'))return deny();
  const v=t as PendingJobCustodyTransition;
  if(!(['authorityId','storeId','jobId','requestId','ownerAccountId'] as const).every(k=>uuid(v[k]))||
    !(['jobSha256','claimSha256','terminalHead','planSha256','previousHash','nextHash','evidenceSha256','directoryHead','frozenWitnessSha256'] as const).every(k=>hex(v[k]))||
    !/^(0|[1-9][0-9]{0,18})$/.test(v.previousSequence)||!/^[1-9][0-9]{0,18}$/.test(v.ownerEpoch)||
    BigInt(v.previousSequence)>=9223372036854775807n||BigInt(v.ownerEpoch)>9223372036854775807n)return deny();
  const next=sha(['nexowire.lifecycle.transfer-pending-job.v1',...first.map(k=>v[k]),(BigInt(v.previousSequence)+1n).toString(),...tail.map(k=>v[k])].join('|'));
  if(v.nextHash!==next||v.nextHash===v.previousHash)return deny();
  const b=createHash('sha256').update('nexowire.ai02.pending-job-lock.v1|'+next,'utf8').digest();
  const m=[0,4,8,12].map(i=>b.readInt32BE(i));
  if(m[0]===m[2]&&m[1]===m[3])return deny();
  return Object.freeze(m);
}

/** Called on AI07's EXISTING connection after read_pending_transfer_job
 * and before PREPARE. Independent provider must observe actual locks on all
 * three ORIGINAL committed tuples, match the same live transaction and
 * reject missing custody. A marker alone is never proof of a lock or stage.
 * No cached result is an effect grant. Caller alone owns cleanup/COMMIT.
 */
export async function bindPendingJobCustodyLocked(db:DispatchStoreConnection,t:PendingJobCustodyTransition,signal?:AbortSignal):Promise<void>{
  signal?.throwIfAborted();
  const m=pendingJobCustodyMarkers(t);
  // Force/identify a transaction before the marker queries and after them.
  // In autocommit the transaction ID changes, so the helper fails closed.
  const observe=async()=>{
    const x=await db.query("SELECT pg_backend_pid()::text AS pid,pg_current_xact_id()::text AS xid");
    const r=x.rows[0];
    if(x.rows.length!==1||!r||typeof r.pid!=='string'||typeof r.xid!=='string'||!/^[1-9][0-9]*$/.test(r.pid)||!/^[1-9][0-9]*$/.test(r.xid))return deny();
    return r.pid+'/'+r.xid;
  };
  const before=await observe();
  for(const i of [0,2]){
    signal?.throwIfAborted();
    const x=await db.query('SELECT pg_try_advisory_xact_lock($1::integer,$2::integer) AS held',[m[i],m[i+1]]);
    if(x.rows.length!==1||x.rows[0]?.held!==true)return deny();
  }
  if(await observe()!==before)return deny();
  signal?.throwIfAborted();
}
