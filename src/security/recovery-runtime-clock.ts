import {createHash} from 'node:crypto';
import {readFileSync,realpathSync} from 'node:fs';
import {isAbsolute,normalize} from 'node:path';
import {createRequire} from 'node:module';
const sha=(v:Uint8Array)=>createHash('sha256').update(v).digest('hex');
const hex=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const deny=(reason:string):never=>{throw Error('RECOVERY_RUNTIME_'+reason);};
const enrolledClocks=new WeakSet<object>();
/** Absolute UTC bounds remain unchanged. Distinct diagnostic reasons never
 * authorize a retry or expose evidence, key material or signed payloads. */
export function validateRecoveryRuntimeFreshness(v:Record<string,unknown>,now:number,max=now+5000,expiryNow=now):number{
  const i=v.issuedMs,e=v.expiresMs;
  if(typeof i!=='number'||typeof e!=='number'||!Number.isSafeInteger(i)||!Number.isSafeInteger(e)||
    !Number.isSafeInteger(now)||!Number.isSafeInteger(max)||!Number.isSafeInteger(expiryNow)||expiryNow<now)
    return deny('FRESHNESS_DENIED:INVALID_TIMESTAMP');
  if(i>now)return deny('FRESHNESS_DENIED:FUTURE_ISSUED');
  if(e<=expiryNow)return deny('FRESHNESS_DENIED:EXPIRED');
  if(e>max)return deny('FRESHNESS_DENIED:OVER_BOUND');
  if(e-i>5000)return deny('FRESHNESS_DENIED:OVER_DURATION');
  return e;
}
export type RecoveryClockSample=Readonly<{wallMs:number;beforeNs:bigint;afterNs:bigint}>;
/** Sampling uncertainty and bounded clock slew are only for detecting
 * discontinuities, never a tolerance for accepting a future-issued response.
 * Expiration uses the larger of live wall time and the minimum monotonic
 * elapsed projection. A detected discontinuity denies the operation. */
export function checkRecoveryClockContinuity(start:RecoveryClockSample,end:RecoveryClockSample){
  if(!Number.isSafeInteger(start.wallMs)||!Number.isSafeInteger(end.wallMs)||
    start.beforeNs>start.afterNs||end.beforeNs>end.afterNs||end.beforeNs<start.afterNs)
    return deny('FRESHNESS_DENIED:CLOCK_STEP');
  const low=Number((end.beforeNs-start.afterNs)/1000000n);
  const high=Number((end.afterNs-start.beforeNs+999999n)/1000000n);
  const delta=end.wallMs-start.wallMs;
  // 2 ms sampling/truncation + at most 1 ms/s rate difference, not a
  // freshness window extension. No synchronization from remote timestamps.
  const uncertainty=2+Math.ceil(high/1000);
  if(!Number.isSafeInteger(high)||delta<0||delta<low-uncertainty||delta>high+uncertainty)
    return deny('FRESHNESS_DENIED:CLOCK_STEP');
  return Object.freeze({now:end.wallMs,expiryNow:Math.max(end.wallMs,start.wallMs+low)});
}
export type RecoveryPreciseClockConfig=Readonly<{modulePath:string;moduleSha256:string}>;
/** Trusted composition root must provision an independently verified signed
 * native module in a non-user-writable install root. A configured digest
 * alone does not establish OS custody. No request or environment path. */
export function createRecoveryRuntimeClock(config?:RecoveryPreciseClockConfig){
  let wall=Date.now;
  if(process.platform==='win32'){
    if(!config||!isAbsolute(config.modulePath)||!config.modulePath.toLowerCase().endsWith('.node')||
      !hex(config.moduleSha256))return deny('PRECISE_CLOCK_REQUIRED');
    const p=realpathSync.native(config.modulePath);
    if(normalize(p).toLowerCase()!==normalize(config.modulePath).toLowerCase()||
      sha(readFileSync(p))!==config.moduleSha256)return deny('PRECISE_CLOCK_PIN_DENIED');
    const binding:unknown=createRequire(p)(p);
    if(!binding||typeof binding!=='object'||typeof (binding as {nowMs?:unknown}).nowMs!=='function'||
      sha(readFileSync(p))!==config.moduleSha256)return deny('PRECISE_CLOCK_PIN_DENIED');
    wall=(binding as {nowMs:()=>number}).nowMs;
  }else if(config!==undefined)return deny('PRECISE_CLOCK_PLATFORM_DENIED');
  let failed=false;
  const sample=():RecoveryClockSample=>{
    if(failed)return deny('FRESHNESS_DENIED:CLOCK_STEP');
    const beforeNs=process.hrtime.bigint(),wallMs=wall(),afterNs=process.hrtime.bigint();
    if(!Number.isSafeInteger(wallMs)||wallMs<0||afterNs<beforeNs)return deny('FRESHNESS_DENIED:INVALID_TIMESTAMP');
    return Object.freeze({wallMs,beforeNs,afterNs});
  };
  const checked=(start:RecoveryClockSample)=>{
    try{return checkRecoveryClockContinuity(start,sample());}
    catch(e){failed=true;throw e;}
  };
  const result=Object.freeze({sample,checked,now:()=>sample().wallMs});enrolledClocks.add(result);return result;
}
export type RuntimeClock=ReturnType<typeof createRecoveryRuntimeClock>;
export function assertRecoveryRuntimeClock(clock:RuntimeClock):RuntimeClock{if(!clock||!enrolledClocks.has(clock))return deny('CLOCK_INSTANCE_DENIED');return clock;}
/** Compatibility only for pre-existing standalone legacy verifiers. The anchored
 * runtime binds a real shared clock explicitly; never use this as admission. */
export function evidenceClock(clock?:RuntimeClock){if(clock!==undefined)return assertRecoveryRuntimeClock(clock);return Object.freeze({sample:()=>{const beforeNs=process.hrtime.bigint(),wallMs=Date.now(),afterNs=process.hrtime.bigint();return {wallMs,beforeNs,afterNs};},checked:(_start:RecoveryClockSample)=>{const now=Date.now();return {now,expiryNow:now};},now:()=>Date.now()});}
export function resolveRecoveryRuntimeClock(config?:RecoveryPreciseClockConfig,shared?:RuntimeClock){if(shared!==undefined){if(config!==undefined)return deny('CLOCK_CONFIG_CONFLICT');return assertRecoveryRuntimeClock(shared);}return createRecoveryRuntimeClock(config);}

