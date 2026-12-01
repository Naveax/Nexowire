import type {DispatchStorePool} from '../agent/postgres-broker-dispatch-authority.js';
import {assertLegacyAdmissionLocked,ProtectedRecoveryWitnessReadback} from './recovery-provider-readback.js';

/** Guard a read-only preflight/observer outside the provider's actual tx.
 * Never use inside an existing common-lock transaction: use the Locked
 * primitive there. Callback must not acquire the common lock or perform an
 * effect. The provider rechecks under its own lock before every mutation.
 * Do not release the lock while an unfinished callback is still running. */
export async function withLegacyAdmissionLocked<T>(pool:DispatchStorePool,witness:ProtectedRecoveryWitnessReadback,observe:()=>Promise<T>):Promise<T>{
  if(!(witness instanceof ProtectedRecoveryWitnessReadback)||typeof observe!=='function')throw Error('LIFECYCLE_LEGACY_ADMISSION_CONFIG_REQUIRED');
  const db=await pool.connect();let began=false,destroy=false;
  try{
    await db.query('BEGIN');began=true;
    await db.query("SET LOCAL statement_timeout='3000ms'");
    await db.query("SET LOCAL lock_timeout='2000ms'");
    await assertLegacyAdmissionLocked(db,witness);
    const result=await observe();
    await assertLegacyAdmissionLocked(db,witness);
    try{await db.query('ROLLBACK');began=false;}catch(error){destroy=true;throw error;}
    return result;
  }catch(error){
    if(began&&!destroy)try{await db.query('ROLLBACK');}catch{destroy=true;}
    throw error;
  }finally{db.release(destroy);}
}
