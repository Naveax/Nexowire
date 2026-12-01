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
export async function runLegacyObserver<T>(observe:(signal:AbortSignal)=>Promise<T>,timeoutMs=5000):Promise<T>{
  assertOutsideLegacyObserver();
  if(typeof observe!=='function'||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>5000)
    throw Error('LIFECYCLE_OBSERVER_CONFIG_INVALID');
  const controller=new AbortController(),started=process.hrtime.bigint();
  let timer:ReturnType<typeof setTimeout>|undefined;
  try{
    const result=await Promise.race([
      new Promise<never>((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(Error('LIFECYCLE_OBSERVER_TIMEOUT'));},timeoutMs);}),
      observationContext.run(true,()=>Promise.resolve().then(()=>observe(controller.signal))),
    ]);
    if(controller.signal.aborted||process.hrtime.bigint()-started>=BigInt(timeoutMs)*1000000n)
      throw Error('LIFECYCLE_OBSERVER_TIMEOUT');
    return result;
  }finally{clearTimeout(timer);controller.abort();}
}

/** A read-only preflight/observer outside the provider's actual tx. Never use
 * inside the same transaction: call assertLegacyAdmissionLocked there.
 * A timeout or re-entry discards the transaction; only the provider may later
 * admit a fresh operation. This does not stop arbitrary external side effects:
 * callbacks MUST be read-only, independently authenticated, and cancel-aware.
 */
export async function withLegacyAdmissionLocked<T>(pool:DispatchStorePool,witness:ProtectedRecoveryWitnessReadback,observe:(signal:AbortSignal)=>Promise<T>,timeoutMs=5000):Promise<T>{
  assertOutsideLegacyObserver();
  if(!(witness instanceof ProtectedRecoveryWitnessReadback)||typeof observe!=='function')throw Error('LIFECYCLE_LEGACY_ADMISSION_CONFIG_REQUIRED');
  const db=await pool.connect();let began=false,destroy=false;
  try{
    await db.query('BEGIN');began=true;
    await db.query("SET LOCAL statement_timeout='3000ms'");
    await db.query("SET LOCAL lock_timeout='2000ms'");
    await db.query("SET LOCAL idle_in_transaction_session_timeout='15000ms'");
    await assertLegacyAdmissionLocked(db,witness);
    const result=await runLegacyObserver(observe,timeoutMs);
    await assertLegacyAdmissionLocked(db,witness);
    try{await db.query('ROLLBACK');began=false;}catch(error){destroy=true;throw error;}
    return result;
  }catch(error){
    // Timeout cannot be converted to a success. Destroying the connection
    // releases the transaction without relying on a delayed observer.
    if(error instanceof Error&&error.message==='LIFECYCLE_OBSERVER_TIMEOUT')destroy=true;
    if(began&&!destroy)try{await db.query('ROLLBACK');}catch{destroy=true;}
    throw error;
  }finally{db.release(destroy);}
}
