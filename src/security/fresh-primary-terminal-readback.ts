import {createHash} from 'node:crypto';
import {assertRecoveryRuntimeClock,type RuntimeClock} from './recovery-runtime-clock.js';
import type {OriginalTransferTerminalScope,PrimaryNativeTerminalInput} from './original-terminal-continuation.js';

const deny=(s:string):never=>{throw Error(s);};
const sha=(x:Uint8Array|string)=>createHash('sha256').update(x).digest('hex');
const json=(v:unknown)=>JSON.stringify(v,(_k,x:unknown)=>x!==null&&typeof x==='object'&&!Array.isArray(x)?
  Object.fromEntries(Object.keys(x).sort().map(k=>[k,(x as Record<string,unknown>)[k]])):x);
const same=(a:unknown,b:unknown)=>json(a)===json(b);
const nz=(s:unknown):s is string=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s)&&s!=='0'.repeat(64);
type Row=Record<string,unknown>;
interface Connection{
  query(text:string,values?:unknown[]):Promise<{rows:Row[]}>;
  release(destroy?:boolean):void;
}
export interface FreshPrimaryPool{connect():Promise<Connection>;}
export type FreshOriginal=OriginalTransferTerminalScope&Readonly<{
  operation:Readonly<{head:Readonly<{sequence:string;hash:string}>}>;
  target:Readonly<{scope:Readonly<{authorityId:string;storeId:string;head:Readonly<{sequence:string;hash:string}>}>;
    lease:Readonly<{epoch:number;token:string}>;claim:Readonly<{claimId:string;intentSha256:string;jobId:string;requestId:string;epoch:number}>}>;
}>;
export interface ExternalTerminalObserver{
  verifyTerminalForNativeOwner(input:PrimaryNativeTerminalInput,confirmationProof:Uint8Array,signal:AbortSignal):Promise<unknown>;
}
export interface FreshTerminalMaterial<Original extends OriginalTransferTerminalScope>{
  readonly original:Original;readonly input:PrimaryNativeTerminalInput;
  readonly terminalSha256:string;readonly receiptBytes:Buffer;readonly terminalProof:Buffer;readonly confirmationProof:Buffer;
}
export interface FreshTerminalObserver<Original extends OriginalTransferTerminalScope>{
  /** Hold the original primary anchor/job/claim locks across both independent
   * witness observations and the one native dispatch. No mutation, retry, or
   * pending CONSUMED transition. An external result alone is insufficient. */
  withFreshTerminalForNativeOwner<T>(material:FreshTerminalMaterial<Original>,signal:AbortSignal,action:()=>Promise<T>):Promise<T>;
}
/** Temporary private bridge for exact AI03 V11. Uses only its existing
 * EXECUTE-only read/lock API and independent external terminal observer.
 * Primary row locks survive the native callback; external is observed
 * before AND after (not one continuously held external transaction).
 * Do not use this bridge as a production enrollment or release authority.
 */
export function bindFreshPrimaryTerminalReadback<Original extends FreshOriginal>(
    primary:FreshPrimaryPool,external:ExternalTerminalObserver,clock:RuntimeClock):FreshTerminalObserver<Original>{
  assertRecoveryRuntimeClock(clock);
  if(!primary||typeof primary.connect!=='function'||!external||typeof external.verifyTerminalForNativeOwner!=='function')deny('NX11_FRESH_ENROLLMENT');
  const connect=primary.connect.bind(primary),observe=external.verifyTerminalForNativeOwner.bind(external);
  return Object.freeze({async withFreshTerminalForNativeOwner<T>(material:FreshTerminalMaterial<Original>,signal:AbortSignal,action:()=>Promise<T>):Promise<T>{
    const start=clock.sample(),o=structuredClone(material.original),x=structuredClone(material.input),b=o.target.binding,p=o.target.intent,l=o.target.lease,c=o.target.claim,s=o.target.scope;
    const receipt=Buffer.from(material.receiptBytes),proof=Buffer.from(material.terminalProof),confirmation=Buffer.from(material.confirmationProof),terminalSha=material.terminalSha256;
    const live=()=>{signal.throwIfAborted();clock.checked(start);};
    live();
    if(p.kind!=='publish'||p.dispatched!==true||p.offset!==b.size||p.length!==0||p.sha256!==b.sha256||
       !same(s.head,o.operation.head)||l.epoch!==p.epoch||c.epoch!==p.epoch||c.jobId!==b.id||c.requestId!==p.requestId||
       !nz(terminalSha)||!nz(x.signedTerminalSha256)||!nz(x.receiptBytesSha256)||proof.length!==64||confirmation.length!==64||
       proof.equals(confirmation)||sha(proof)!==x.signedTerminalSha256||receipt.length<1||receipt.length>8192||sha(receipt)!==x.receiptBytesSha256||
       x.requestId!==p.requestId||x.nativeOperationSha256!==o.nativeOperationSha256||x.nativeOwnerSha256!==o.nativeOwnerSha256||
       x.installationId!==o.installationId||x.stageIdentitySha256!==o.target.stageIdentitySha256)deny('NX11_FRESH_SCOPE');
    const r=JSON.parse(receipt.toString('utf8')) as Row;
    const keys=['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'];
    if(!r||typeof r!=='object'||Object.keys(r).length!==keys.length||keys.some(k=>!Object.hasOwn(r,k))||
       !receipt.equals(Buffer.from(JSON.stringify(Object.fromEntries(keys.map(k=>[k,r[k]])))))||
       r.jobId!==b.id||r.requestId!==p.requestId||r.epoch!==p.epoch||r.targetDeviceId!==b.targetDeviceId||r.targetPath!==b.targetPath||
       r.size!==b.size||r.sha256!==b.sha256||typeof r.proof!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.proof))deny('NX11_FRESH_RECEIPT');
    const commit={jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:p.requestId};
    const db=await connect();let active=false,destroy=false,committing=false;
    try{
      live();await db.query('BEGIN');active=true;
      await db.query("SET LOCAL statement_timeout='1500ms'");await db.query("SET LOCAL lock_timeout='1000ms'");
      await db.query("SET LOCAL idle_in_transaction_session_timeout='1800ms'");await db.query("SET LOCAL search_path=pg_catalog");
      const checkPrimary=async()=>{
        live();const a=(await db.query('SELECT * FROM transfer_authority.lock_v8_anchor($1)',[s.authorityId])).rows;
        if(a.length!==1||a[0]?.lifecycle_store_id!==s.storeId||String(a[0]?.lifecycle_sequence)!==s.head.sequence||a[0]?.lifecycle_head!==s.head.hash)deny('NX11_PRIMARY_ANCHOR_DIVERGED');
        const rows=(await db.query('SELECT * FROM transfer_authority.lock_v8_original($1,$2,$3)',[s.authorityId,b.id,p.requestId])).rows;
        const row=rows[0],j=row?.job as Row|undefined,claim=row?.claim as Row|undefined;
        if(rows.length!==1||!j||!claim||j.id!==b.id||j.authority_id!==s.authorityId||!same(j.binding,b)||
           j.state!=='COMPLETE'||j.pending_id!==null||j.stage_created!==true||String(j.epoch)!==String(l.epoch)||j.lease_hash!==sha(l.token)||
           Number(j.confirmed_offset)!==p.offset||!same(j.final_receipt,r)||!same(j.final_commit,commit)||
           claim.request_id!==p.requestId||claim.job_id!==b.id||claim.claim_id!==c.claimId||claim.state!=='APPLIED'||
           String(claim.epoch)!==String(l.epoch)||claim.lease_hash!==sha(l.token)||claim.intent_hash!==c.intentSha256||!same(claim.intent,p))
          deny('NX11_PRIMARY_TERMINAL_DIVERGED');
        live();
      };
      const checkExternal=async()=>{
        live();const v=await observe(Object.freeze({...x}),Buffer.from(confirmation),signal);live();
        if(!v||typeof v!=='object')deny('NX11_EXTERNAL_TERMINAL_DIVERGED');
        const z=v as Row;
        if(Object.keys(z).length!==4||z.status!=='NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY'||z.terminalSha256!==terminalSha||
           z.effectAuthorized!==false||z.releaseAuthorized!==false)deny('NX11_EXTERNAL_TERMINAL_DIVERGED');
      };
      await checkPrimary();await checkExternal();
      const result=await action();live();
      await checkPrimary();await checkExternal();live();
      committing=true;await db.query('COMMIT');committing=false;active=false;live();return result;
    }catch(e){if(committing)destroy=true;else if(active)try{await db.query('ROLLBACK');}catch{destroy=true;}throw e;}
    finally{db.release(destroy);}
  }});
}
