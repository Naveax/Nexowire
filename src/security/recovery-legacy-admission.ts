import {AsyncLocalStorage} from 'node:async_hooks';
import type {DispatchStorePool} from '../agent/postgres-broker-dispatch-authority.js';
import {assertLegacyAdmissionLocked,ProtectedRecoveryWitnessReadback} from './recovery-provider-readback.js';

// Process-local reentrancy detection, NOT a durable fence. PostgreSQL still
// owns cross-process exclusion. A late observer inherits this context even
// after the outer deadline, so it cannot enter any participating writer tx.
const observationContext=new AsyncLocalStorage<true>();
export function assertOutsideLegacyObserver():void{
  if(observationContext.getStore()===true)throw Error('LIFECYCLE_OBSERVER_LOCK_REENTRY_DENIED');
}

/** Only read-only, non-effect observations may use this wrapper. No DB
 * connection, writer permit or effect callback is passed to the observer.
 * Abort is cooperative: an ignored signal is NOT proof of native drain.
 * Late results/rejections are discarded, never used to authorize a mutation.
 */
export async function runLegacyObserver<T>(observe:(signal:AbortSignal)=>Promise<T>,timeoutMs=5000,parent?:AbortSignal):Promise<T>{
  assertOutsideLegacyObserver();
  return observationContext.run(true,()=>runCancellableReadOnlyObservation(observe,timeoutMs,parent));
}

/** Sub-observations inherit the existing async context; they must not acquire
 * writer locks. A deadline/abort only rejects the local result. Implementations
 * must pass the signal to actual I/O, and cancellation is NOT a drain receipt. */
export async function runCancellableReadOnlyObservation<T>(observe:(signal:AbortSignal)=>Promise<T>,timeoutMs:number,parent?:AbortSignal):Promise<T>{
  if(typeof observe!=='function'||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>5000)
    throw Error('LIFECYCLE_OBSERVER_CONFIG_INVALID');
  if(parent?.aborted)throw Error('LIFECYCLE_OBSERVER_CANCELLED');
  const controller=new AbortController(),started=process.hrtime.bigint();
  let timer:ReturnType<typeof setTimeout>|undefined;
  let cancel:()=>void=()=>{};
  try{
    const deadline=new Promise<never>((_,reject)=>{
      cancel=()=>{reject(Error('LIFECYCLE_OBSERVER_CANCELLED'));controller.abort();};
      parent?.addEventListener('abort',cancel,{once:true});
      if(parent?.aborted){cancel();return;}
      timer=setTimeout(()=>{reject(Error('LIFECYCLE_OBSERVER_TIMEOUT'));controller.abort();},timeoutMs);
    });
    const result=await Promise.race([
      deadline,
      observationContext.run(true,()=>Promise.resolve().then(()=>{if(controller.signal.aborted)throw Error('LIFECYCLE_OBSERVER_CANCELLED');return observe(controller.signal);})),
    ]);
    if(parent?.aborted)throw Error('LIFECYCLE_OBSERVER_CANCELLED');
    if(controller.signal.aborted||process.hrtime.bigint()-started>=BigInt(timeoutMs)*1000000n)
      throw Error('LIFECYCLE_OBSERVER_TIMEOUT');
    return result;
  }finally{clearTimeout(timer);parent?.removeEventListener('abort',cancel);controller.abort();}
}

/** A read-only preflight/observer outside the provider's actual tx. Never use
 * inside the same transaction: call assertLegacyAdmissionLocked there.
 * A timeout or re-entry discards the transaction; only the provider may later
 * admit a fresh operation. This does not stop arbitrary external side effects:
 * callbacks MUST be read-only, independently authenticated, and cancel-aware.
 */
export async function withLegacyAdmissionLocked<T>(pool:DispatchStorePool,witness:ProtectedRecoveryWitnessReadback,observe:(signal:AbortSignal)=>Promise<T>,timeoutMs=5000,parent?:AbortSignal):Promise<T>{
  assertOutsideLegacyObserver();
  if(parent?.aborted)throw Error('LIFECYCLE_OBSERVER_CANCELLED');
  if(!(witness instanceof ProtectedRecoveryWitnessReadback)||typeof observe!=='function')throw Error('LIFECYCLE_LEGACY_ADMISSION_CONFIG_REQUIRED');
  const db=await pool.connect();let began=false,destroy=false;
  try{
    if(parent?.aborted)throw Error('LIFECYCLE_OBSERVER_CANCELLED');
    await db.query('BEGIN');began=true;
    await db.query("SET LOCAL statement_timeout='3000ms'");
    await db.query("SET LOCAL lock_timeout='2000ms'");
    await db.query("SET LOCAL idle_in_transaction_session_timeout='15000ms'");
    await assertLegacyAdmissionLocked(db,witness);
    const result=await runLegacyObserver(observe,timeoutMs,parent);
    await assertLegacyAdmissionLocked(db,witness);
    if(parent?.aborted)throw Error('LIFECYCLE_OBSERVER_CANCELLED');
    try{await db.query('ROLLBACK');began=false;}catch(error){destroy=true;throw error;}
    if(parent?.aborted)throw Error('LIFECYCLE_OBSERVER_CANCELLED');
    return result;
  }catch(error){
    // Timeout cannot be converted to a success. Destroying the connection
    // releases the transaction without relying on a delayed observer.
    if(error instanceof Error&&['LIFECYCLE_OBSERVER_TIMEOUT','LIFECYCLE_OBSERVER_CANCELLED'].includes(error.message))destroy=true;
    if(began&&!destroy)try{await db.query('ROLLBACK');}catch{destroy=true;}
    throw error;
  }finally{db.release(destroy);}
}
