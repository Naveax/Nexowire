import {createHash,createPublicKey,sign,verify,type KeyObject,X509Certificate} from 'node:crypto';
import {createServer,type ServerOptions} from 'node:https';
import type {TLSSocket} from 'node:tls';
import type {IndependentProvenanceCheck} from '../agent/postgres-monotonic-witness.js';
import type {DispatchStorePool,DispatchStoreConnection} from '../agent/postgres-broker-dispatch-authority.js';
import type {Scope,Transition,Head,EffectAck,RecoveryAckBoundary} from './recovery-authority-contract.js';
import type {OrdinaryWriterSettlement} from './recovery-provider-runtime-admission.js';
import type {ScheduledAgentV6UseLedger} from '../agent/windows-scheduled-v6-use-ledger.js';
import {reviewScheduledAgentV6ForwardEvidence,reviewScheduledAgentV6Evidence,type ScheduledAgentV6Binding,type ScheduledAgentV6SignerPins} from '../agent/windows-scheduled-v6-evidence.js';
import {reviewTransferOperationLocked,reviewTransferDiscoveryLocked,type LockedTransferDiscoveryInput,type LockedTransferOperationReviewInput} from './transfer-operation-intent.js';
import {verifyTransferPublicationEvidence,verifyTransferTargetWriteEvidence,verifyTransferSourceEvidence,type SourceExpectation,type TargetExpectation} from './transfer-custody-evidence.js';
import type {LargeTransferFinalReceipt,LargeTransferCommit} from '../mcp/durable-large-transfer.js';
import type {OrdinaryWriterOperation} from './recovery-provider-runtime-admission.js';
import {validateWitnessTransition,witnessCanonicalJson as json} from './recovery-provider-readback.js';

const sha=(v:Uint8Array|string)=>createHash('sha256').update(v).digest('hex');
const hex=/^[0-9a-f]{64}$/;
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const pos=/^[1-9][0-9]{0,18}$/;
function deny(s:string):never{throw Error(s)}
const same=(a:unknown,b:unknown)=>json(a)===json(b);
const pendingHash=(t:Transition)=>sha(json(['nexowire.lifecycle.pending.v1',t]));
const scopeIds=['authorityId','storeId','ownerAccountId','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','authorizationId','attemptId','requestId'] as const;
const scopeHashes=['directoryHead','transactionSha256','challenge','requestSha256','bindingSha256','envelopeSha256','signerSpkiSha256'] as const;
function exactKeys(v:object,names:readonly string[]){if(!same(Object.keys(v).sort(),[...names].sort()))deny('WITNESS_FIELDS_DENIED');}
function strictScope(s:Scope){
 exactKeys(s,[...scopeIds,...scopeHashes,'ownerEpoch','generation','purpose','deadlineMs']);
 if(!scopeIds.every(k=>typeof s[k]==='string'&&uuid.test(s[k]))||!scopeHashes.every(k=>typeof s[k]==='string'&&hex.test(s[k]))||
    typeof s.ownerEpoch!=='string'||typeof s.generation!=='string'||!pos.test(s.ownerEpoch)||!pos.test(s.generation)||BigInt(s.ownerEpoch)>9223372036854775807n||BigInt(s.generation)>9223372036854775807n||
    !['rollback','coordinated-uninstall'].includes(s.purpose)||!Number.isSafeInteger(s.deadlineMs))deny('WITNESS_SCOPE_DENIED');
}
export type LifecycleWitnessConfig=Readonly<{
 pool:DispatchStorePool;authorityId:string;storeId:string;verifyProvenance:IndependentProvenanceCheck;
 // Existing directory/native verifier must authenticate the exact transition
 // using independent evidence, current registration and original native fence.
 // It runs under the witness lock, has no effect API, and must bound its I/O.
 // No default or boolean supplied by request. Missing enrollment is a denial.
 verifyFrozenHistoryLocked?:(db:DispatchStoreConnection,t:Transition,local:Head,operatorEvidence:Uint8Array,peerSpki:string,signal:AbortSignal)=>Promise<void>;
 verifyTransitionLocked:(db:DispatchStoreConnection,t:Transition,peerSpki:string,signal:AbortSignal)=>Promise<void>;
}>;
/** Existing V3 witness server persistence, not a new grant issuer.
 * The pool must be separately operated and restored from neither Agent nor
 * primary authority backups. SQL durability is not proof of physical separation.
 * Uses existing witness device/delegation locks; no cached permits.
 */
export class PostgresLifecycleWitness {
 readonly #c:LifecycleWitnessConfig;
 constructor(c:LifecycleWitnessConfig){
  if(!uuid.test(c.authorityId)||!uuid.test(c.storeId)||typeof c.verifyProvenance!=='function'||typeof c.verifyTransitionLocked!=='function')deny('WITNESS_CONFIG_DENIED');
  this.#c=Object.freeze({...c});
 }
 /** Private provider-side methods, no additional wire or signing endpoint.
  * Reuse the same witness DB, provenance and authority lock.
  */
 bindScheduledV6(enrollment:ScheduledWitnessEnrollment,native:ScheduledWitnessNativeBoundary){
  return bindScheduledWitness(this.#c,enrollment,native);
 }
 bindRecoveryAck(config:RecoveryAckSignerConfig):RecoveryAckBoundary{
  return bindRecoveryAck(this.#c,config);
 }
 bindTransferPublication(config:TransferPublicationConfig){
  return bindTransferPublication(this.#c,config);
 }
 async exchange(raw:Buffer,peerSpki:string,signal:AbortSignal){
  if(raw.length<1||raw.length>32768||!hex.test(peerSpki))deny('WITNESS_REQUEST_DENIED');
  const r=JSON.parse(raw.toString('utf8'));
  if(!r||typeof r!=='object'||Array.isArray(r)||!raw.equals(Buffer.from(json(r)))||typeof r.nonce!=='string'||!hex.test(r.nonce)||
     r.authorityId!==this.#c.authorityId||r.storeId!==this.#c.storeId)deny('WITNESS_REQUEST_DENIED');
  const history=r.action==='READ_FROZEN', read=r.action==='READBACK';
  let evidence:Buffer|undefined;
  if(history){
   exactKeys(r,['authorityId','storeId','action','nonce','domain','local','operatorEvidence']);
   if(r.domain!=='nexowire.lifecycle.witness.transition.v1'||typeof r.operatorEvidence!=='string'||r.operatorEvidence.length>10923||!r.local||typeof r.local!=='object')deny('WITNESS_HISTORY_REQUEST_DENIED');
   exactKeys(r.local,['sequence','hash']);
   if(typeof r.local.sequence!=='string'||! /^(0|[1-9][0-9]{0,18})$/.test(r.local.sequence)||typeof r.local.hash!=='string'||!hex.test(r.local.hash))deny('WITNESS_HISTORY_HEAD_DENIED');
   evidence=Buffer.from(r.operatorEvidence,'base64url');if(evidence.length<32||evidence.length>8192||evidence.toString('base64url')!==r.operatorEvidence)deny('WITNESS_HISTORY_EVIDENCE_DENIED');
  }
  if(history){}else if(read){exactKeys(r,['authorityId','storeId','action','nonce','domain']);if(r.domain!=='nexowire.lifecycle.witness.readback.v1')deny('WITNESS_DOMAIN_DENIED');}
  else{if(!['PREPARE_PENDING','COMPARE_APPEND','FREEZE_UNKNOWN'].includes(r.action)||r.domain!=='nexowire.lifecycle.witness.transition.v1')deny('WITNESS_ACTION_DENIED');
   exactKeys(r,['authorityId','storeId','action','nonce','domain','transition','transitionSha256',...(r.action==='FREEZE_UNKNOWN'?['reason']:[])]);
   if(r.action==='FREEZE_UNKNOWN'&&(typeof r.reason!=='string'||! /^[A-Z][A-Z0-9_]{0,95}$/.test(r.reason)))deny('WITNESS_REASON_DENIED');
  }
  const t=read||history?undefined:validateWitnessTransition(r.transition,this.#c);
  if(t){strictScope(t.scope);exactKeys(t,t.kind==='CONSUME'?['kind','scope','leaseId','previous','next']:['kind','scope','leaseId','previous','next','originalConsume','terminal','operator']);
   if(t.kind==='TERMINAL'){exactKeys(t.operator!,['ownerAccountId','ownerEpoch','directoryHead']);exactKeys(t.terminal!,['outcome','evidenceSha256']);}
   if(pendingHash(t)!==r.transitionSha256)deny('WITNESS_DIGEST_DENIED');
  }
  signal.throwIfAborted();const p=await this.#c.verifyProvenance(signal);
  if(p?.verified!==true||p.authorityId!==this.#c.authorityId||!Number.isSafeInteger(p.validUntil)||p.validUntil<=Date.now())deny('WITNESS_PROVENANCE_DENIED');
  const db=await this.#c.pool.connect();let begun=false,committing=false,destroy=false;
  try{
   signal.throwIfAborted();await db.query('BEGIN');begun=true;
   await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='2500ms'");await db.query("SET LOCAL lock_timeout='1500ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='3000ms'");await db.query('SET LOCAL search_path=pg_catalog,public');
   const a=(await db.query('SELECT * FROM witness_lifecycle WHERE authority_id=$1 AND store_id=$2 FOR UPDATE',[r.authorityId,r.storeId])).rows[0];
   if(!a)deny('WITNESS_NOT_ENROLLED');
   // A missing migration also denies. Scheduled and V3 recovery share the
   // same authority row; neither may pass an unresolved other operation.
   if((read||r.action!=='FREEZE_UNKNOWN')&&(await db.query("SELECT attempt_id FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[r.authorityId])).rows.length)
    deny('WITNESS_SCHEDULED_OPERATION_UNRESOLVED');
   if((await db.query("SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND operation_kind IN ('TRANSFER_PUBLICATION','TRANSFER_WRITE','TRANSFER_DISCOVERY') AND (state<>'TERMINAL' OR primary_settlement_required) LIMIT 1",[r.authorityId])).rows.length)deny('WITNESS_TRANSFER_UNRESOLVED');
   const readNow=async()=>Number((await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS ms')).rows[0]?.ms);
   let now=await readNow();
   if(!Number.isSafeInteger(now)||now<Number(a.max_seen_ms))deny('WITNESS_CLOCK_REWIND');
   if(typeof a.head!=='string'||!hex.test(a.head)||typeof a.directory_head!=='string'||!hex.test(a.directory_head))deny('WITNESS_CORRUPT');
   const head={sequence:String(a.sequence),hash:a.head};
   let state=a.state, next=head, digest=a.transition_sha256;
   // An unresolved consume must not yield a valid current snapshot after a
   // revoke or generation change. Lock the same device/delegation rows.
   if(read&&state==='COMMITTED'&&a.transition&&(a.transition as Transition).kind==='CONSUME'){
    const s=(a.transition as Transition).scope;
    const d=(await db.query('SELECT * FROM witness_devices WHERE device_id=$1 FOR UPDATE',[s.deviceId])).rows[0];
    const g=(await db.query('SELECT * FROM witness_delegations WHERE device_id=$1 FOR UPDATE',[s.deviceId])).rows[0];
    if(!d||!g||d.state!=='active'||d.owner_id!==s.ownerAccountId||g.owner_id!==s.ownerAccountId||d.epoch!==g.epoch||String(g.generation)!==s.generation||g.session_epoch!==s.sessionEpoch||a.owner_account_id!==s.ownerAccountId||String(a.owner_epoch)!==s.ownerEpoch||a.directory_head!==s.directoryHead)deny('WITNESS_CURRENT_CONSUME_REVOKED');
   }
   let historical:Transition|undefined;
   if(history){
    const verifier=this.#c.verifyFrozenHistoryLocked;
    if(!verifier||!evidence||state!=='FROZEN'||!a.transition)deny('WITNESS_HISTORY_NOT_AVAILABLE');
    historical=validateWitnessTransition(a.transition as Transition,this.#c);strictScope(historical.scope);
    if(!same(head,historical.next)||digest!==pendingHash(historical)||(!same(r.local,historical.previous)&&!same(r.local,historical.next)))deny('WITNESS_HISTORY_DIVERGED');
    const use=(await db.query("SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='V3' FOR UPDATE",[r.authorityId,historical.leaseId])).rows[0];
    if(!use||(historical.kind==='CONSUME'?use.state!=='CONSUMED'||!same(use.original_transition,historical):use.state!=='TERMINAL'||!same(use.terminal_transition,historical)))deny('WITNESS_HISTORY_TOMBSTONE_DENIED');
    await verifier(db,historical,r.local,evidence,peerSpki,signal);signal.throwIfAborted();
    const checked=await readNow();if(!Number.isSafeInteger(checked)||checked<now)deny('WITNESS_CLOCK_REWIND');now=checked;
   }
   if(t){
    const s=t.scope, action=r.action, freeze=action==='FREEZE_UNKNOWN';
    const op=t.kind==='CONSUME'?s:t.operator!;
    const d=(await db.query('SELECT * FROM witness_devices WHERE device_id=$1 FOR UPDATE',[s.deviceId])).rows[0];
    const g=(await db.query('SELECT * FROM witness_delegations WHERE device_id=$1 FOR UPDATE',[s.deviceId])).rows[0];
    if(!d||!g)deny('WITNESS_DEVICE_NOT_ENROLLED');
    if(!freeze&&(a.owner_account_id!==op.ownerAccountId||String(a.owner_epoch)!==op.ownerEpoch||a.directory_head!==op.directoryHead||
       d.state!=='active'||d.owner_id!==op.ownerAccountId||g.owner_id!==op.ownerAccountId||d.epoch!==g.epoch||String(g.generation)!==s.generation||
       (t.kind==='CONSUME'&&(g.session_epoch!==s.sessionEpoch||s.deadlineMs<=now||s.deadlineMs-now>30000))))deny('WITNESS_STALE_GENERATION_OR_OWNER');
    await this.#c.verifyTransitionLocked(db,t,peerSpki,signal);
    signal.throwIfAborted();const checkedNow=await readNow();if(!Number.isSafeInteger(checkedNow)||checkedNow<now)deny('WITNESS_CLOCK_REWIND');now=checkedNow;
    if(!freeze&&t.kind==='CONSUME'&&s.deadlineMs<=now)deny('WITNESS_LEASE_EXPIRED');
    const use=(await db.query("SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='V3' FOR UPDATE",[s.authorityId,t.leaseId])).rows[0];
    if(action==='PREPARE_PENDING'){
     if(state!=='COMMITTED'||!same(head,t.previous))deny('WITNESS_HEAD_OR_PENDING_DENIED');
     if(t.kind==='CONSUME'){
      if(use)deny('WITNESS_DUPLICATE_CONSUMPTION');
      if((await db.query("SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[s.authorityId])).rows.length)deny('WITNESS_UNRESOLVED_CONSUMPTION');
      const inserted=await db.query("INSERT INTO witness_lifecycle_uses(authority_id,lease_id,device_id,installation_lineage_id,resource_id,generation,transaction_sha256,authorization_id,request_id,attempt_id,original_transition,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,'PENDING') ON CONFLICT DO NOTHING RETURNING lease_id",[s.authorityId,t.leaseId,s.deviceId,s.installationLineageId,s.resourceId,s.generation,s.transactionSha256,s.authorizationId,s.requestId,s.attemptId,json(t)]);
      if(inserted.rows.length!==1)deny('WITNESS_DUPLICATE_CONSUMPTION');
     }else if(!use||use.state!=='CONSUMED'||!same((use.original_transition as Transition).scope,s)||!same((use.original_transition as Transition).next,t.originalConsume))deny('WITNESS_TERMINAL_ORIGINAL_DENIED');
     state='PENDING';digest=r.transitionSha256;
    }else if(action==='COMPARE_APPEND'){
     if(state!=='PENDING'||digest!==r.transitionSha256||!same(a.transition,t)||!same(head,t.previous)||!use)deny('WITNESS_PENDING_MISMATCH');
     const consumed=t.kind==='CONSUME';
     const changed=await db.query("UPDATE witness_lifecycle_uses SET state=$3,terminal_transition=$4::jsonb WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='V3' AND state=$5 RETURNING lease_id",[s.authorityId,t.leaseId,consumed?'CONSUMED':'TERMINAL',consumed?null:json(t),consumed?'PENDING':'CONSUMED']);
     if(changed.rows.length!==1)deny('WITNESS_CONSUMPTION_DENIED');
     state='COMMITTED';next=t.next;
    }else{
     // Never overwrite another pending/frozen transition. A freeze arriving
     // before PREPARE also blocks the late mutation at this exact head.
     if(!same(head,t.previous)&&!same(head,t.next))deny('WITNESS_FREEZE_HEAD_DENIED');
     if((state!=='COMMITTED'&&digest!==r.transitionSha256)||(same(head,t.next)&&digest!==r.transitionSha256))deny('WITNESS_FREEZE_CONFLICT');
     state='FROZEN';digest=r.transitionSha256;
    }
    await db.query('UPDATE witness_lifecycle SET sequence=$3,head=$4,state=$5,transition_sha256=$6,transition=$7::jsonb,max_seen_ms=$8 WHERE authority_id=$1 AND store_id=$2',[r.authorityId,r.storeId,next.sequence,next.hash,state,digest,json(t),now]);
   }else await db.query('UPDATE witness_lifecycle SET max_seen_ms=$3 WHERE authority_id=$1 AND store_id=$2',[r.authorityId,r.storeId,now]);
   signal.throwIfAborted();if(p.validUntil<=Date.now())deny('WITNESS_PROVENANCE_EXPIRED');
   if(t&&r.action!=='FREEZE_UNKNOWN'&&t.kind==='CONSUME'&&t.scope.deadlineMs<=Date.now())deny('WITNESS_LEASE_EXPIRED');
   committing=true;await db.query('COMMIT');begun=false;committing=false;
   // Even a lost response leaves durable PENDING/CONSUMED/FROZEN. No retry.
   signal.throwIfAborted();
   return {domain:r.domain,nonce:r.nonce,requestSha256:sha(raw),...(historical?{transition:historical}:{}),snapshot:{authorityId:r.authorityId,storeId:r.storeId,head:next,state,transitionSha256:digest,ownerAccountId:a.owner_account_id,ownerEpoch:String(a.owner_epoch),directoryHead:a.directory_head,issuedMs:now,expiresMs:Math.min(now+2500,p.validUntil)}};
  }catch(e){if(committing)destroy=true;else if(begun){try{await db.query('ROLLBACK')}catch{destroy=true;}}throw e;}finally{db.release(destroy);}
 }
}
/** Existing readback/transition wire. Key is operator-provisioned, not generated.
 * mTLS peer pin is configured out of band. READ_FROZEN requires an enrolled
 * independent operator/native history verifier and a committed frozen tombstone.
 */
export function createLifecycleWitnessServer(witness:PostgresLifecycleWitness,config:{tls:ServerOptions;peerSpkiSha256:string;signer:KeyObject;signerSpkiSha256:string;ackIssuance?:Readonly<{peerSpkiSha256:string;config:RecoveryAckSignerConfig}>}){
 const {signer,peerSpkiSha256,signerSpkiSha256}=config;
 if(signer.type!=='private'||signer.asymmetricKeyType!=='ed25519'||sha(createPublicKey(signer).export({type:'spki',format:'der'}))!==signerSpkiSha256||!hex.test(peerSpkiSha256))deny('WITNESS_SIGNER_DENIED');
 const issuance=config.ackIssuance;
 if(issuance&&(!nonzeroHash(issuance.peerSpkiSha256)||issuance.config.witnessSpkiSha256!==signerSpkiSha256||issuance.peerSpkiSha256===issuance.config.signerSpkiSha256))deny('ACK_ENDPOINT_ENROLLMENT_DENIED');
 const issuer=issuance?witness.bindRecoveryAck(issuance.config):undefined;
 return createServer({...config.tls,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{
  const ac=new AbortController(),timer=setTimeout(()=>{ac.abort();req.destroy();},3000);
  res.once('close',()=>ac.abort());
  try{
   const sock=req.socket as TLSSocket,cert=sock.getPeerCertificate(),ackRoute=req.url==='/v1/lifecycle/ack-issuance';
   const peerPin=ackRoute?issuance?.peerSpkiSha256:peerSpkiSha256;
   if(!peerPin||!sock.authorized||!cert.raw||sha(new X509Certificate(cert.raw).publicKey.export({type:'spki',format:'der'}))!==peerPin||
      req.method!=='POST'||req.headers['content-type']!=='application/json'||req.headers['transfer-encoding']||req.headers['content-encoding'])deny('WITNESS_PEER_DENIED');
   const n=Number(req.headers['content-length']);if(!Number.isSafeInteger(n)||n<1||n>32768)deny('WITNESS_SIZE_DENIED');
   const parts:Buffer[]=[];let size=0;for await(const c of req){const b=Buffer.from(c);size+=b.length;if(size>n)deny('WITNESS_SIZE_DENIED');parts.push(b);}
   if(!req.complete||size!==n)deny('WITNESS_SIZE_DENIED');
   const raw=Buffer.concat(parts),r=JSON.parse(raw.toString('utf8'));
   let reply:unknown;
   if(ackRoute){
    if(!issuer||!r||!raw.equals(Buffer.from(json(r))))deny('ACK_ENDPOINT_DENIED');
    exactKeys(r,['domain','action','authorityId','storeId','nonce','payload']);
    if(r.domain!=='nexowire.lifecycle.consume-ack-issuance.provider.v1'||r.action!=='ISSUE_COMMITTED_ACK'||!nonzeroHash(r.nonce))deny('ACK_ENDPOINT_DENIED');
    exactKeys(r.payload,['transition','ack']);const a=r.payload.ack as EffectAck;
    const t=validateWitnessTransition(r.payload.transition,{authorityId:r.authorityId,storeId:r.storeId});
    if(t.kind!=='CONSUME'||!same(a.scope,t.scope)||a.leaseId!==t.leaseId||!same(a.head,t.next)||a.scope.authorityId!==r.authorityId||a.scope.storeId!==r.storeId)deny('ACK_ENDPOINT_TRANSITION_DENIED');
    ac.signal.throwIfAborted();
    const signed=await issuer.signCommitted(a);ac.signal.throwIfAborted();
    const now=Date.now(),expiresMs=Math.min(now+2000,a.expiresMs);if(expiresMs<=now)deny('ACK_ENDPOINT_EXPIRED');
    reply={domain:r.domain,action:r.action,authorityId:r.authorityId,storeId:r.storeId,nonce:r.nonce,requestSha256:sha(raw),issuedMs:now,expiresMs,result:{status:'ACK_ISSUED_ONCE',ack:JSON.parse(Buffer.from(signed).toString('utf8')),issuanceSha256:sha(json(a))}};
   }else{
    if(req.url!==(r.action==='READBACK'?'/v1/lifecycle/readback':'/v1/lifecycle/transition'))deny('WITNESS_ROUTE_DENIED');
    reply=await witness.exchange(raw,peerSpkiSha256,ac.signal);
   }
   const payload=Buffer.from(json(reply));
   ac.signal.throwIfAborted();const body=Buffer.from(JSON.stringify({payload:payload.toString('base64url'),signature:sign(null,payload,signer).toString('base64url')}));
   if(body.length>32768)deny('WITNESS_REPLY_SIZE_DENIED');
   res.writeHead(200,{'content-type':'application/json','content-length':body.length,connection:'close'});res.end(body);
  }catch{if(!res.destroyed&&!res.headersSent){res.writeHead(403,{'content-length':0,connection:'close'});res.end();}}finally{clearTimeout(timer);}
 });
}

type ScheduledForwardInput=Parameters<ScheduledAgentV6UseLedger['consumeForward']>[0];
type ScheduledReleaseInput=Parameters<ScheduledAgentV6UseLedger['consumeRelease']>[0];
type RegisteredTask=Readonly<Omit<ScheduledAgentV6Binding,'attemptId'|'fenceGeneration'|'fenceSha256'>>;
type CurrentOwner=Readonly<{ownerAccountId:string;ownerEpoch:string;directoryHead:string;deviceEpoch:string;sessionEpoch:string;delegationGeneration:string}>;
export type ScheduledWitnessEnrollment=Readonly<CurrentOwner&{task:RegisteredTask;pins:ScheduledAgentV6SignerPins}>;
type ScheduledNativeReceipt=Readonly<{reservationSha256:string;nativeEvidenceSha256:string}>;
export type ScheduledWitnessNativeBoundary=Readonly<{
 // Resolve the existing R4 reservation from independently authenticated
 // native evidence; no request-supplied pin, reservation, or Boolean permit.
 verifyForwardLocked:(db:DispatchStoreConnection,input:ScheduledForwardInput,signal:AbortSignal)=>Promise<ScheduledNativeReceipt>;
 verifyReleaseLocked:(db:DispatchStoreConnection,input:ScheduledReleaseInput,original:Readonly<Record<string,unknown>>,signal:AbortSignal)=>Promise<ScheduledNativeReceipt>;
 // Exact existing ordinary-writer settlement, authenticated current operator,
 // archived original native receipt and independently permanent old-op fence.
 verifyTerminalLocked:(db:DispatchStoreConnection,original:Readonly<Record<string,unknown>>,settlement:OrdinaryWriterSettlement,operatorEvidence:Uint8Array,signal:AbortSignal)=>Promise<CurrentOwner&{terminalEvidenceSha256:string}>;
}>;
const registeredTaskFields=['deviceId','installationId','bootEpoch','sourceCommit','taskName','taskDefinitionSha256','principalSid','sessionId','runtimeManifestSha256','launcherSha256','helperSha256','launcherIdentity','helperIdentity'] as const;
const nonzeroHash=(x:unknown):x is string=>typeof x==='string'&&hex.test(x)&&x!=='0'.repeat(64);
const exactTask=(b:ScheduledAgentV6Binding)=>b.taskName==='Nexowire Prelogin Agent'||b.taskName==='Nexowire Native Agent'?b.taskName.toLowerCase():deny('SCHEDULED_TASK_SCOPE_DENIED');
const bindingHash=(b:unknown)=>sha(JSON.stringify(b)); // existing NWJOB6 ledger codec
function checkNativeReceipt(v:ScheduledNativeReceipt){
 if(!v||!nonzeroHash(v.reservationSha256)||!nonzeroHash(v.nativeEvidenceSha256))deny('SCHEDULED_NATIVE_RECEIPT_DENIED');
}
function bindScheduledWitness(c:LifecycleWitnessConfig,input:ScheduledWitnessEnrollment,native:ScheduledWitnessNativeBoundary){
 const e=Object.freeze(structuredClone(input)),proof=Object.freeze({...native});
 exactKeys(e.task,registeredTaskFields);
 if(!uuid.test(e.ownerAccountId)||!uuid.test(e.deviceEpoch)||!uuid.test(e.sessionEpoch)||!pos.test(e.ownerEpoch)||!pos.test(e.delegationGeneration)||!nonzeroHash(e.directoryHead)||
    !uuid.test(e.task.deviceId)||!uuid.test(e.task.installationId)||!uuid.test(e.task.bootEpoch)||!['Nexowire Prelogin Agent','Nexowire Native Agent'].includes(e.task.taskName)||
    !proof||typeof proof.verifyForwardLocked!=='function'||typeof proof.verifyReleaseLocked!=='function'||typeof proof.verifyTerminalLocked!=='function')deny('SCHEDULED_PROVIDER_ENROLLMENT_DENIED');
 const taskMatch=(b:ScheduledAgentV6Binding)=>{if(!registeredTaskFields.every(k=>b[k]===e.task[k]))deny('SCHEDULED_REGISTERED_TASK_DENIED');};
 async function currentOwner(db:DispatchStoreConnection,a:Record<string,unknown>,deviceId:string,op:CurrentOwner,terminal=false){
  const d=(await db.query('SELECT * FROM witness_devices WHERE device_id=$1 FOR UPDATE',[deviceId])).rows[0];
  const g=(await db.query('SELECT * FROM witness_delegations WHERE device_id=$1 FOR UPDATE',[deviceId])).rows[0];
  if(!d||!g||(!terminal&&d.state!=='active')||a.owner_account_id!==op.ownerAccountId||String(a.owner_epoch)!==op.ownerEpoch||a.directory_head!==op.directoryHead||
     d.owner_id!==op.ownerAccountId||g.owner_id!==op.ownerAccountId||d.epoch!==op.deviceEpoch||g.epoch!==op.deviceEpoch||g.session_epoch!==op.sessionEpoch||String(g.generation)!==op.delegationGeneration)
   deny('SCHEDULED_OWNER_GENERATION_DENIED');
 }
 async function sequence(db:DispatchStoreConnection){
  const row=(await db.query('UPDATE witness_clock SET last_sequence=last_sequence+1 WHERE id=1 RETURNING last_sequence')).rows[0];
  if(!row||!pos.test(String(row.last_sequence)))return deny('SCHEDULED_WITNESS_CLOCK_DENIED');
  return String(row.last_sequence);
 }
 async function tx<T>(signal:AbortSignal,work:(db:DispatchStoreConnection,a:Record<string,unknown>,now:number)=>Promise<{result:T;deadline:number}>):Promise<T>{
  signal.throwIfAborted();const p=await c.verifyProvenance(signal);
  if(p?.verified!==true||p.authorityId!==c.authorityId||!Number.isSafeInteger(p.validUntil)||p.validUntil<=Date.now())deny('SCHEDULED_PROVENANCE_DENIED');
  const db=await c.pool.connect();let active=false,committing=false,destroy=false;
  try{
   signal.throwIfAborted();await db.query('BEGIN');active=true;
   await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='2500ms'");await db.query("SET LOCAL lock_timeout='1500ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='3000ms'");await db.query('SET LOCAL search_path=pg_catalog,public');
   const a=(await db.query('SELECT * FROM witness_lifecycle WHERE authority_id=$1 AND store_id=$2 FOR UPDATE',[c.authorityId,c.storeId])).rows[0];
   if(!a||a.state!=='COMMITTED'||(await db.query("SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND (state<>'TERMINAL' OR primary_settlement_required) LIMIT 1",[c.authorityId])).rows.length)
    deny('SCHEDULED_RECOVERY_WITNESS_OCCUPIED');
   const clock=async()=>Number((await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS ms')).rows[0]?.ms);
   const now=await clock();if(!Number.isSafeInteger(now)||now<Number(a.max_seen_ms))deny('SCHEDULED_CLOCK_REWIND');
   const {result,deadline}=await work(db,a,now);signal.throwIfAborted();
   const after=await clock();if(!Number.isSafeInteger(after)||after<now||after>=deadline||p.validUntil<=after)deny('SCHEDULED_CLOCK_OR_DEADLINE_CHANGED');
   await db.query('UPDATE witness_lifecycle SET max_seen_ms=$3 WHERE authority_id=$1 AND store_id=$2',[c.authorityId,c.storeId,after]);
   signal.throwIfAborted();committing=true;await db.query('COMMIT');active=false;committing=false;
   // No successful status after an ambiguous delivery or expired commit.
   signal.throwIfAborted();if(Date.now()>=Math.min(deadline,p.validUntil)||Date.now()<after)deny('SCHEDULED_COMMITTED_STATUS_UNKNOWN');
   return result;
  }catch(error){if(committing)destroy=true;else if(active){try{await db.query('ROLLBACK')}catch{destroy=true;}}throw error;}finally{db.release(destroy);}
 }
 return Object.freeze({
  async consumeForward(raw:ScheduledForwardInput,signal:AbortSignal){
   const input=structuredClone(raw);
   return tx(signal,async(db,a,now)=>{
    const r=reviewScheduledAgentV6ForwardEvidence({...input,...e.pins,nowMs:now}),b=r.verifiedBinding,task=exactTask(b);
    taskMatch(b);await currentOwner(db,a,b.deviceId,e);
    if((await db.query("SELECT attempt_id FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[c.authorityId])).rows.length)deny('SCHEDULED_UNRESOLVED_OPERATION');
    const old=(await db.query('SELECT MAX(fence_generation) AS generation FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND device_id=$2 AND installation_id=$3 AND task_key=$4',[c.authorityId,b.deviceId,b.installationId,task])).rows[0];
    if(!old||(old.generation!==null&&BigInt(String(old.generation))>=BigInt(b.fenceGeneration)))deny('SCHEDULED_FENCE_REPLAY_OR_STALE');
    const native=Object.freeze({...await proof.verifyForwardLocked(db,structuredClone(input),signal)});checkNativeReceipt(native);
    signal.throwIfAborted();const seq=await sequence(db);
    const result=await db.query("INSERT INTO witness_scheduled_v6_uses(authority_id,attempt_id,device_id,installation_id,task_key,fence_generation,boot_epoch,binding_sha256,forward_sha256,forward_consumed_at_ms,forward_expires_at_ms,reservation_sha256,forward_evidence_sha256,forward_sequence,delegation_generation,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'FORWARD_CONSUMED') ON CONFLICT DO NOTHING RETURNING attempt_id",[c.authorityId,b.attemptId,b.deviceId,b.installationId,task,b.fenceGeneration,b.bootEpoch,bindingHash(b),r.forwardSha256,now,r.forwardExpiresAtMs,native.reservationSha256,native.nativeEvidenceSha256,seq,e.delegationGeneration]);
    if(result.rows.length!==1)deny('SCHEDULED_FORWARD_REPLAY');
    return {deadline:r.forwardExpiresAtMs,result:Object.freeze({attemptId:b.attemptId,forwardSha256:r.forwardSha256,reservationSha256:native.reservationSha256,forwardConsumed:true as const,releaseConsumed:false as const,activationAuthorized:false as const,releaseAuthorized:false as const})};
   });
  },
  async consumeRelease(raw:ScheduledReleaseInput,signal:AbortSignal){
   const input=structuredClone(raw);
   return tx(signal,async(db,a,now)=>{
    const r=reviewScheduledAgentV6Evidence({...input,...e.pins,nowMs:now}),b=r.verifiedBinding,task=exactTask(b);
    taskMatch(b);await currentOwner(db,a,b.deviceId,e);
    const row=(await db.query('SELECT * FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND attempt_id=$2 FOR UPDATE',[c.authorityId,b.attemptId])).rows[0];
    if(!row||row.state!=='FORWARD_CONSUMED'||row.device_id!==b.deviceId||row.installation_id!==b.installationId||row.task_key!==task||String(row.fence_generation)!==String(b.fenceGeneration)||row.boot_epoch!==b.bootEpoch||
       String(row.delegation_generation)!==e.delegationGeneration||row.binding_sha256!==bindingHash(b)||row.forward_sha256!==r.forwardSha256||Number(row.forward_expires_at_ms)!==r.forwardExpiresAtMs||Number(row.forward_consumed_at_ms)>r.releaseIssuedAtMs||now>=r.forwardExpiresAtMs)
     deny('SCHEDULED_ORIGINAL_FORWARD_DENIED');
    const native=Object.freeze({...await proof.verifyReleaseLocked(db,structuredClone(input),Object.freeze(structuredClone(row)),signal)});checkNativeReceipt(native);
    if(native.reservationSha256!==row.reservation_sha256)deny('SCHEDULED_RESERVATION_DIVERGED');
    signal.throwIfAborted();const seq=await sequence(db);
    const result=await db.query("UPDATE witness_scheduled_v6_uses SET state='RELEASE_CONSUMED',release_sha256=$3,assignment_sha256=$4,release_consumed_at_ms=$5,release_evidence_sha256=$6,release_sequence=$7 WHERE authority_id=$1 AND attempt_id=$2 AND state='FORWARD_CONSUMED' RETURNING attempt_id",[c.authorityId,b.attemptId,r.releaseSha256,bindingHash(r.verifiedAssignment),now,native.nativeEvidenceSha256,seq]);
    if(result.rows.length!==1)deny('SCHEDULED_RELEASE_REPLAY');
    return {deadline:Math.min(r.forwardExpiresAtMs,r.releaseExpiresAtMs),result:Object.freeze({attemptId:b.attemptId,forwardSha256:r.forwardSha256,releaseSha256:r.releaseSha256,reservationSha256:native.reservationSha256,forwardConsumed:true as const,releaseConsumed:true as const,activationAuthorized:false as const,releaseAuthorized:false as const})};
   });
  },
  async settleTerminal(attemptId:string,raw:OrdinaryWriterSettlement,operatorEvidence:Uint8Array,signal:AbortSignal){
   const settlement=Object.freeze(structuredClone(raw)),evidence=Buffer.from(operatorEvidence);
   exactKeys(settlement,['reservationSha256','outcome','terminalEvidenceSha256']);
   if(!uuid.test(attemptId)||!nonzeroHash(settlement.reservationSha256)||!nonzeroHash(settlement.terminalEvidenceSha256)||!['APPLIED','NO_EFFECT'].includes(settlement.outcome)||evidence.length<32||evidence.length>8192)
    deny('SCHEDULED_TERMINAL_INPUT_DENIED');
   return tx(signal,async(db,a,now)=>{
    const row=(await db.query('SELECT * FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND attempt_id=$2 FOR UPDATE',[c.authorityId,attemptId])).rows[0];
    if(!row||!['FORWARD_CONSUMED','RELEASE_CONSUMED'].includes(String(row.state))||row.reservation_sha256!==settlement.reservationSha256||
       (settlement.outcome==='APPLIED'&&row.state!=='RELEASE_CONSUMED')||typeof row.device_id!=='string')deny('SCHEDULED_TERMINAL_ORIGINAL_DENIED');
    // First lock device in the common order; verifier may inspect original
    // signed evidence but must not mutate the lock or start another tx.
    await db.query('SELECT device_id FROM witness_devices WHERE device_id=$1 FOR UPDATE',[row.device_id]);
    await db.query('SELECT device_id FROM witness_delegations WHERE device_id=$1 FOR UPDATE',[row.device_id]);
    const op=Object.freeze({...await proof.verifyTerminalLocked(db,Object.freeze(structuredClone(row)),settlement,evidence,signal)});
    if(op.terminalEvidenceSha256!==settlement.terminalEvidenceSha256)deny('SCHEDULED_TERMINAL_EVIDENCE_DENIED');
    await currentOwner(db,a,row.device_id,op,true);
    if(BigInt(op.delegationGeneration)<BigInt(String(row.delegation_generation)))deny('SCHEDULED_TERMINAL_GENERATION_REWIND');
    signal.throwIfAborted();const seq=await sequence(db);
    const result=await db.query("UPDATE witness_scheduled_v6_uses SET state='TERMINAL',terminal_outcome=$3,terminal_evidence_sha256=$4,terminal_sequence=$5 WHERE authority_id=$1 AND attempt_id=$2 AND state=$6 RETURNING attempt_id",[c.authorityId,attemptId,settlement.outcome,settlement.terminalEvidenceSha256,seq,row.state]);
    if(result.rows.length!==1)deny('SCHEDULED_TERMINAL_REPLAY');
    return {deadline:now+2500,result:Object.freeze({status:'SETTLED' as const,reservationSha256:settlement.reservationSha256,effectAuthorized:false as const})};
   });
  }
 });
}

type TransferSigner=Readonly<{publicKeyPem:string;spkiSha256:string}>;
type TransferEnvelope=Readonly<{payload:string;signature:string}>;
type TransferOriginal=Readonly<{
 operation:OrdinaryWriterOperation;target:TargetExpectation;
 installationId:string;installationLineageId:string;owner:CurrentOwner;
 reservationSha256:string;nativeOwnerSha256:string;nativeOperationSha256:string;
}>;
export const TRANSFER_RECEIPT_COMPOSITION_V1_MAX_BYTES=8192;
export function decodeTransferReceiptCompositionV1(raw:Uint8Array):Readonly<LargeTransferFinalReceipt>{
 const bytes=Buffer.from(raw);
 if(bytes.length<1||bytes.length>TRANSFER_RECEIPT_COMPOSITION_V1_MAX_BYTES)deny('TRANSFER_WITNESS_EVIDENCE_SIZE');
 const parsed=JSON.parse(bytes.toString('utf8')) as LargeTransferFinalReceipt;
 const canonical={jobId:parsed.jobId,requestId:parsed.requestId,epoch:parsed.epoch,targetDeviceId:parsed.targetDeviceId,targetPath:parsed.targetPath,size:parsed.size,sha256:parsed.sha256,proof:parsed.proof};
 if(!bytes.equals(Buffer.from(JSON.stringify(canonical),'utf8'))||![canonical.jobId,canonical.requestId,canonical.targetDeviceId].every(v=>typeof v==='string'&&uuid.test(v))||typeof canonical.targetPath!=='string'||!Number.isSafeInteger(canonical.epoch)||canonical.epoch<1||!Number.isSafeInteger(canonical.size)||canonical.size<0||typeof canonical.sha256!=='string'||!hex.test(canonical.sha256)||typeof canonical.proof!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(canonical.proof))deny('TRANSFER_WITNESS_RECEIPT_BYTES_DENIED');
 return Object.freeze(canonical);
}
type DiscoveryOriginal=Readonly<{operation:OrdinaryWriterOperation;installationId:string;installationLineageId:string;nativeOwnerSha256:string;nativeOperationSha256:string;reservationSha256:string}>;
export type TransferPublicationConfig=Readonly<{
 // Discovery uses independently enrolled SOURCE signer; no job or lease.
 discovery?:Readonly<{sourceSigner:TransferSigner;verifyOriginalLocked:(db:DispatchStoreConnection,original:DiscoveryOriginal,input:LockedTransferDiscoveryInput,signal:AbortSignal)=>Promise<void>}>;
 // V8 primary settlement is explicitly provisioned separately; the V7
 // historical adapter cannot confirm a V8 reservation.
 primarySettlement?:DispatchStorePool;
 // Independent issuer owns the channel key, never the SQL settlement login.
 // It authenticates the SQL challenge and the existing signed terminal proof.
 authorizePrimaryMutation?:(db:DispatchStoreConnection,request:Readonly<{challenge:string;challengeMac:string;args:readonly unknown[];original:Readonly<Record<string,unknown>>;terminal:Readonly<Record<string,unknown>>;confirmationProof:Uint8Array}>,signal:AbortSignal)=>Promise<string>;
 // Resolve against actual original locked primary grant/job/claim + existing
 // reviewTransferOperationLocked and independently registered native owner.
 // The trusted caller owns that primary transaction; no request-derived enrollment.
 verifyOriginalLocked:(db:DispatchStoreConnection,original:TransferOriginal,signal:AbortSignal)=>Promise<void>;
 targetSigner:TransferSigner;receiptSigner:TransferSigner;
 // Authenticate original writer HANDLE provenance, exact persisted bytes,
 // stage/receipt identity, terminal proof and independent permanent fence.
 verifyTerminalLocked:(db:DispatchStoreConnection,original:Readonly<Record<string,unknown>>,terminal:Readonly<Record<string,unknown>>,proof:Uint8Array,signal:AbortSignal)=>Promise<void>;
 // Explicit independent confirmation of terminal correspondence, not a retry.
 confirmTerminalLocked:(db:DispatchStoreConnection,original:Readonly<Record<string,unknown>>,terminal:Readonly<Record<string,unknown>>,proof:Uint8Array,signal:AbortSignal)=>Promise<void>;
}>;
function bindTransferPublication(c:LifecycleWitnessConfig,config:TransferPublicationConfig){
 const cfg=Object.freeze({...config,targetSigner:Object.freeze({...config.targetSigner}),receiptSigner:Object.freeze({...config.receiptSigner}),...(config.discovery?{discovery:Object.freeze({...config.discovery,sourceSigner:Object.freeze({...config.discovery.sourceSigner})})}:{})});
 if(!['verifyOriginalLocked','verifyTerminalLocked','confirmTerminalLocked'].every(k=>typeof cfg[k as keyof TransferPublicationConfig]==='function')||
 !nonzeroHash(cfg.targetSigner.spkiSha256)||!nonzeroHash(cfg.receiptSigner.spkiSha256)||cfg.targetSigner.spkiSha256===cfg.receiptSigner.spkiSha256)deny('TRANSFER_WITNESS_ENROLLMENT_DENIED');
 // A checked-out node-postgres client emits idle socket errors itself.
 // Observe them before running any callback; custom adapters without events
 // must surface disconnection through query rejection. Never resume a lost tx.
 function watchConnection(db:DispatchStoreConnection){
  const emitter=db as DispatchStoreConnection&{on?:(event:'error',listener:(e:unknown)=>void)=>unknown;removeListener?:(event:'error',listener:(e:unknown)=>void)=>unknown};
  let failed=false;const lost=()=>{failed=true;};
  const observable=typeof emitter.on==='function'&&typeof emitter.removeListener==='function';
  if(observable)emitter.on!('error',lost);
  return {failed:()=>failed,check:()=>{if(failed)deny('TRANSFER_CONNECTION_LOST');},detach:()=>{if(observable)emitter.removeListener!('error',lost);}};
 }
 async function tx<T>(signal:AbortSignal,work:(db:DispatchStoreConnection,a:Record<string,unknown>,now:number,checkConnection:()=>void)=>Promise<T>):Promise<T>{
  signal.throwIfAborted();const p=await c.verifyProvenance(signal);
  if(p?.verified!==true||p.authorityId!==c.authorityId||!Number.isSafeInteger(p.validUntil)||p.validUntil<=Date.now())deny('TRANSFER_WITNESS_PROVENANCE_DENIED');
  const db=await c.pool.connect(),watch=watchConnection(db);let active=false,committing=false,destroy=false;
  try{
   signal.throwIfAborted();watch.check();active=true;await db.query('BEGIN');
   await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='2500ms'");await db.query("SET LOCAL lock_timeout='1500ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='3000ms'");await db.query('SET LOCAL search_path=pg_catalog,public');
   const a=(await db.query('SELECT * FROM witness_lifecycle WHERE authority_id=$1 AND store_id=$2 FOR UPDATE',[c.authorityId,c.storeId])).rows[0];
   if(!a||a.state!=='COMMITTED')deny('TRANSFER_WITNESS_OCCUPIED');
   const clock=async()=>Number((await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS ms')).rows[0]?.ms);
   const now=await clock();if(!Number.isSafeInteger(now)||now<Number(a.max_seen_ms))deny('TRANSFER_WITNESS_CLOCK_DENIED');
   const result=await work(db,a,now,()=>{signal.throwIfAborted();watch.check();});watch.check();signal.throwIfAborted();
   const after=await clock();if(!Number.isSafeInteger(after)||after<now||after>=p.validUntil)deny('TRANSFER_WITNESS_CLOCK_DENIED');
   await db.query('UPDATE witness_lifecycle SET max_seen_ms=$3 WHERE authority_id=$1 AND store_id=$2',[c.authorityId,c.storeId,after]);
   committing=true;await db.query('COMMIT');active=false;committing=false;watch.check();signal.throwIfAborted();
   if(Date.now()>=p.validUntil||Date.now()<after)deny('TRANSFER_WITNESS_COMMITTED_UNKNOWN');
   return result;
  }catch(e){if(committing||watch.failed())destroy=true;else if(active)try{await db.query('ROLLBACK')}catch{destroy=true;}throw e;}finally{watch.detach();db.release(destroy||watch.failed());}
 }
 // No persisted cursor can survive a primary restore. Every checkpoint is
 // recomputed from the first tombstone under BOTH authority locks.
 // Keyset paging bounds memory without the V8 1000-row hard stop.
 async function reconcileHistory(wdb:DispatchStoreConnection,primary:DispatchStoreConnection,a:Record<string,unknown>,signal:AbortSignal,executeOnly:boolean){
  let cursor:string|null=null,count=0,pages=0,digest=sha(json(['nexowire.transfer.primary-checkpoint.v1',c.authorityId,c.storeId,String(a.sequence),a.head]));
  for(;;){
   signal.throwIfAborted();
   const history:Record<string,unknown>[]=(await wdb.query("SELECT lease_id,original_transition,terminal_transition FROM witness_lifecycle_uses WHERE authority_id=$1 AND primary_settlement_required AND state='TERMINAL' AND ($2::uuid IS NULL OR lease_id>$2::uuid) ORDER BY lease_id LIMIT 256",[c.authorityId,cursor])).rows;
   if(!history.length)break;
   const ids=history.map(h=>String(h.lease_id));
   if(!ids.every(id=>typeof id==='string'&&uuid.test(id)))deny('TRANSFER_PRIMARY_HISTORY_DIVERGED');
   const primaryRows=executeOnly?(await primary.query('SELECT * FROM transfer_authority.read_v9_history($1,$2::uuid[])',[c.authorityId,ids])).rows:
    (await primary.query('SELECT c.request_id,c.state,c.claim_id,c.intent,c.epoch::text AS epoch,j.id AS job_id,j.confirmed_offset::text AS confirmed_offset,j.state AS job_state,j.final_receipt,j.final_commit,j.stage_created FROM transfer_authority.claims c JOIN transfer_authority.jobs j ON j.id=c.job_id WHERE j.authority_id=$1 AND c.request_id=ANY($2::uuid[])',[c.authorityId,ids])).rows;
   const byId=new Map(primaryRows.map(r=>[String(r.request_id),r]));
   if(byId.size!==history.length||primaryRows.length!==history.length)deny('TRANSFER_PRIMARY_HISTORY_DIVERGED');
   for(const h of history){
    const old=h.original_transition as {jobId:string;requestId:string;claimId:string;intent:TransferOriginal['target']['intent']},terminal=h.terminal_transition as Record<string,unknown>;
    const row=byId.get(String(h.lease_id));
    if(!old?.intent||!terminal||!row||old.requestId!==h.lease_id||old.intent.requestId!==h.lease_id||!['APPLIED','NO_EFFECT'].includes(String(terminal.outcome))||row.job_id!==old.jobId||row.claim_id!==old.claimId||row.state!==terminal.outcome||!same(row.intent,old.intent)||String(row.epoch)!==String(old.intent.epoch)||!Number.isSafeInteger(Number(row.confirmed_offset))||Number(row.confirmed_offset)<old.intent.offset+(old.intent.kind==='write'&&terminal.outcome==='APPLIED'?old.intent.length:0)||(old.intent.kind==='write'&&terminal.outcome==='APPLIED'&&row.stage_created!==true))deny('TRANSFER_PRIMARY_HISTORY_DIVERGED');
    if(old.intent.kind==='publish'&&terminal.outcome==='APPLIED'){
     const r=row.final_receipt as LargeTransferFinalReceipt;
     if(!r||row.job_state!=='COMPLETE'||sha(JSON.stringify({jobId:r.jobId,requestId:r.requestId,epoch:r.epoch,targetDeviceId:r.targetDeviceId,targetPath:r.targetPath,size:r.size,sha256:r.sha256,proof:r.proof}))!==terminal.receiptBytesSha256||!same(row.final_commit,{jobId:old.jobId,requestId:old.requestId,epoch:old.intent.epoch,sha256:old.intent.sha256,commitId:old.requestId}))deny('TRANSFER_PRIMARY_HISTORY_DIVERGED');
    }
    digest=sha(json([digest,h.lease_id,old,terminal]));count++;
   }
   pages++;cursor=String(history[history.length-1]!.lease_id);
  }
  return Object.freeze({status:'PRIMARY_HISTORY_MATCHED_ONLY' as const,count,pages,checkpointSha256:digest,effectAuthorized:false as const,releaseAuthorized:false as const});
 }
 const record=async(db:DispatchStoreConnection,id:string)=>{
  const row=(await db.query("SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 AND operation_kind IN ('TRANSFER_PUBLICATION','TRANSFER_WRITE') FOR UPDATE",[c.authorityId,id])).rows[0];
  if(!row)deny('TRANSFER_WITNESS_ORIGINAL_MISSING');return row;
 };
 function originalValue(o:TransferOriginal){
  const x=o.target,b=x.binding,p=x.intent;
  // Store only the lease digest, never the raw token or any private key.
  return {operation:o.operation,installationId:o.installationId,installationLineageId:o.installationLineageId,owner:o.owner,reservationSha256:o.reservationSha256,nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256,
   targetSha256:sha(json({...x,lease:{epoch:x.lease.epoch,tokenSha256:sha(x.lease.token)}})),intent: x.intent,jobId:b.id,requestId:p.requestId,claimId:x.claim.claimId,stageIdentitySha256:x.stageIdentitySha256,registrationSha256:x.scope.registrationSha256,deviceId:b.targetDeviceId};
 }
 async function enrolled(db:DispatchStoreConnection,a:Record<string,unknown>,o:TransferOriginal){
  const x=o.target,op=o.owner;
  const d=(await db.query('SELECT * FROM witness_devices WHERE device_id=$1 FOR UPDATE',[x.scope.deviceId])).rows[0];
  const g=(await db.query('SELECT * FROM witness_delegations WHERE device_id=$1 FOR UPDATE',[x.scope.deviceId])).rows[0];
  if(!d||!g||d.state!=='active'||a.owner_account_id!==op.ownerAccountId||String(a.owner_epoch)!==op.ownerEpoch||a.directory_head!==op.directoryHead||
     d.owner_id!==op.ownerAccountId||g.owner_id!==op.ownerAccountId||d.epoch!==op.deviceEpoch||g.epoch!==op.deviceEpoch||g.session_epoch!==op.sessionEpoch||String(g.generation)!==op.delegationGeneration)deny('TRANSFER_WITNESS_OWNER_DENIED');
 }
 function shape(o:TransferOriginal){
  const x=o.target,p=x.intent,b=x.binding;
  if(o.operation.writer!=='TRANSFER_TARGET'||o.operation.operationId!==p.requestId||o.operation.operationNonce!==x.operationNonce||o.operation.intentSha256!==x.operationIntentSha256||!same(o.operation.head,x.scope.head)||
  !['publish','write'].includes(p.kind)||p.dispatched!==true||(p.kind==='publish'&&(p.offset!==b.size||p.length!==0||p.sha256!==b.sha256))||(p.kind==='write'&&(!Number.isSafeInteger(p.offset)||!Number.isSafeInteger(p.length)||p.offset<0||p.length<0||p.length>65536||p.offset+p.length>b.size))||x.claim.requestId!==p.requestId||x.claim.jobId!==b.id||x.claim.epoch!==p.epoch||x.lease.epoch!==p.epoch||
  x.scope.authorityId!==c.authorityId||x.scope.storeId!==c.storeId||x.scope.deviceId!==b.targetDeviceId||x.scope.nativeIdentitySha256!==o.nativeOwnerSha256||
  x.scope.participantSignerSpkiSha256!==cfg.targetSigner.spkiSha256||x.targetReceiptSignerSpkiSha256!==cfg.receiptSigner.spkiSha256||
  ![o.installationId,o.installationLineageId,p.requestId,b.id,x.claim.claimId,b.targetDeviceId].every(v=>uuid.test(v))||
  ![o.reservationSha256,o.nativeOwnerSha256,o.nativeOperationSha256,...(p.kind==='publish'?[x.stageIdentitySha256]:[]),x.scope.registrationSha256,x.operationNonce,x.operationIntentSha256].every(nonzeroHash))deny('TRANSFER_WITNESS_SCOPE_DENIED');
 }
 async function discoveryReview(primary:DispatchStoreConnection,i:LockedTransferDiscoveryInput,o:DiscoveryOriginal){
  const d=cfg.discovery,r=i.source.registration,b=i.scope;
  if(!d||typeof d.verifyOriginalLocked!=='function'||!nonzeroHash(d.sourceSigner.spkiSha256)||[cfg.targetSigner.spkiSha256,cfg.receiptSigner.spkiSha256].includes(d.sourceSigner.spkiSha256)||
   i.authorityId!==c.authorityId||i.storeId!==c.storeId||i.source.participantSignerSpkiSha256!==d.sourceSigner.spkiSha256||i.targetReceiptSignerSpkiSha256!==cfg.receiptSigner.spkiSha256||
   r.installationId!==o.installationId||r.installationLineageId!==o.installationLineageId||o.nativeOwnerSha256!==i.source.nativeIdentitySha256||
   ![o.nativeOwnerSha256,o.nativeOperationSha256,o.reservationSha256].every(nonzeroHash)||!uuid.test(i.operationId)||!same(i.head,o.operation.head))deny('TRANSFER_DISCOVERY_ENROLLMENT_DENIED');
  const identity=async()=>{const v=(await primary.query('SELECT pg_backend_pid()::text AS pid,pg_current_xact_id_if_assigned()::text AS xid')).rows[0];if(!v||!pos.test(String(v.pid))||!pos.test(String(v.xid)))deny('TRANSFER_PRIMARY_TRANSACTION_REQUIRED');return String(v.pid)+'/'+String(v.xid);};
  const before=await identity();
  const exact=async(q:string,v:unknown[],n=1)=>{if((await primary.query(q,v)).rows.length!==n)deny('TRANSFER_PRIMARY_LOCK_DENIED');};
  await exact('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[c.authorityId]);
  await exact('SELECT device_id FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=ANY($2::uuid[]) ORDER BY device_id FOR UPDATE',[c.authorityId,[b.sourceDeviceId,b.targetDeviceId]],2);
  await exact('SELECT authority_id FROM transfer_authority.grants WHERE authority_id=$1 AND owner_id=$2 AND project_id=$3 AND source_device_id=$4 AND target_device_id=$5 FOR UPDATE',[c.authorityId,b.ownerId,b.projectId,b.sourceDeviceId,b.targetDeviceId]);
  const check=async()=>{const reviewed=await reviewTransferDiscoveryLocked(primary,i);if(!same(reviewed.operationCandidate,o.operation)||await identity()!==before)deny('TRANSFER_DISCOVERY_ORIGINAL_DIVERGED');};
  await check();
  return {d,r,check,original:{...o,discoverySha256:sha(json(i)),deviceId:r.deviceId,registrationSha256:r.registrationSha256,scope:b}};
 }
 async function discoveryOwner(db:DispatchStoreConnection,a:Record<string,unknown>,r:LockedTransferDiscoveryInput['source']['registration']){
  const d=(await db.query('SELECT * FROM witness_devices WHERE device_id=$1 FOR UPDATE',[r.deviceId])).rows[0],g=(await db.query('SELECT * FROM witness_delegations WHERE device_id=$1 FOR UPDATE',[r.deviceId])).rows[0];
  if(!d||!g||d.state!=='active'||a.owner_account_id!==r.ownerAccountId||String(a.owner_epoch)!==r.ownerEpoch||a.directory_head!==r.directoryHead||d.owner_id!==r.ownerAccountId||g.owner_id!==r.ownerAccountId||d.epoch!==r.deviceEpoch||g.epoch!==r.deviceEpoch||g.session_epoch!==r.sessionEpoch||String(g.generation)!==r.generation)deny('TRANSFER_DISCOVERY_OWNER_DENIED');
 }
 const provider={
 async reconcilePrimaryHistory(signal:AbortSignal){
  const pool=cfg.primarySettlement;if(!pool||pool===c.pool)deny('TRANSFER_PRIMARY_SETTLEMENT_REQUIRED');
  const db=await pool.connect();let active=false,destroy=false;
  try{
   signal.throwIfAborted();await db.query('BEGIN');active=true;
   await db.query("SET LOCAL statement_timeout='2500ms'");await db.query("SET LOCAL lock_timeout='1500ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='3000ms'");
   const anchor=(await db.query('SELECT * FROM transfer_authority.lock_v8_anchor($1)',[c.authorityId])).rows[0];
   if(!anchor||anchor.lifecycle_store_id!==c.storeId)deny('TRANSFER_PRIMARY_ANCHOR_DIVERGED');
   return await tx(signal,async(wdb,a)=>{
    if(String(anchor.lifecycle_sequence)!==String(a.sequence)||anchor.lifecycle_head!==a.head)deny('TRANSFER_PRIMARY_ANCHOR_DIVERGED');
    if((await wdb.query("SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[c.authorityId])).rows.length||
       (await wdb.query("SELECT attempt_id FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[c.authorityId])).rows.length)deny('TRANSFER_WITNESS_OCCUPIED');
    return reconcileHistory(wdb,db,a,signal,true);
   });
  }finally{if(active)try{await db.query('ROLLBACK')}catch{destroy=true;}db.release(destroy);}
 },
 async reserveDiscoveryReviewed(primary:DispatchStoreConnection,input:LockedTransferDiscoveryInput,raw:DiscoveryOriginal,signal:AbortSignal){
  const i=structuredClone(input),o=structuredClone(raw),v=await discoveryReview(primary,i,o);
  const result=await tx(signal,async(db,a)=>{
   if(!same(i.head,{sequence:String(a.sequence),hash:a.head})||
    (await db.query("SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND (state<>'TERMINAL' OR primary_settlement_required) LIMIT 1",[c.authorityId])).rows.length||
    (await db.query("SELECT attempt_id FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[c.authorityId])).rows.length)deny('TRANSFER_DISCOVERY_OCCUPIED');
   await discoveryOwner(db,a,v.r);await v.d.verifyOriginalLocked(db,structuredClone(o),structuredClone(i),signal);signal.throwIfAborted();
   // The UUID denotes the actual discovery operation in the existing
   // generic ledger columns; no transfer_authority job, claim or lease.
   const rows=(await db.query("INSERT INTO witness_lifecycle_uses(authority_id,lease_id,device_id,installation_lineage_id,resource_id,generation,transaction_sha256,authorization_id,request_id,attempt_id,original_transition,state,operation_kind) VALUES($1,$2,$3,$4,$2,$5,$6,$2,$2,$2,$7::jsonb,'PENDING','TRANSFER_DISCOVERY') ON CONFLICT DO NOTHING RETURNING lease_id",[c.authorityId,i.operationId,v.r.deviceId,o.installationLineageId,v.r.generation,o.operation.intentSha256,json(v.original)])).rows;
   if(rows.length!==1)deny('TRANSFER_DISCOVERY_REPLAY');
   return Object.freeze({status:'PENDING_DISCOVERY' as const,effectAuthorized:false as const});
  });
  await v.check();return result;
 },
 async settleDiscoveryReviewed(primary:DispatchStoreConnection,input:LockedTransferDiscoveryInput,raw:DiscoveryOriginal,expected:SourceExpectation,envelope:TransferEnvelope,proofBytes:Uint8Array,signal:AbortSignal){
  const i=structuredClone(input),o=structuredClone(raw),x=structuredClone(expected),env=structuredClone(envelope),proof=Buffer.from(proofBytes),v=await discoveryReview(primary,i,o);
  if(proof.length<32||proof.length>8192||x.kind!=='DISCOVERY'||x.operationId!==i.operationId||x.operationNonce!==i.operationNonce||x.operationIntentSha256!==o.operation.intentSha256||x.sourcePath!==i.sourcePath||x.maxHashBytes!==i.maxHashBytes||
   x.scope.authorityId!==i.authorityId||x.scope.storeId!==i.storeId||x.scope.tenantId!==i.tenantId||x.scope.deviceId!==v.r.deviceId||x.scope.registrationSha256!==v.r.registrationSha256||x.scope.principalSha256!==i.source.principalSha256||x.scope.nativeIdentitySha256!==o.nativeOwnerSha256||x.scope.participantSignerSpkiSha256!==v.d.sourceSigner.spkiSha256||!same(x.scope.head,i.head))deny('TRANSFER_DISCOVERY_EVIDENCE_DIVERGED');
  const result=await tx(signal,async(db,a,now)=>{
   const row=(await db.query("SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='TRANSFER_DISCOVERY' FOR UPDATE",[c.authorityId,i.operationId])).rows[0];
   if(!row||row.state!=='PENDING'||!same(row.original_transition,v.original)||!same(i.head,{sequence:String(a.sequence),hash:a.head}))deny('TRANSFER_DISCOVERY_ORIGINAL_DIVERGED');
   await discoveryOwner(db,a,v.r);
   const observed=verifyTransferSourceEvidence(env,v.d.sourceSigner,x,now);
   const terminal=Object.freeze({outcome:'NO_EFFECT',reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256,discoveryEvidenceSha256:observed.evidenceSha256,sourceVersionSha256:x.versionSha256,size:x.size,sha256:x.sha256});
   await cfg.verifyTerminalLocked(db,Object.freeze(structuredClone(v.original)),terminal,proof,signal);signal.throwIfAborted();
   const fresh=Number((await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS ms')).rows[0]?.ms);
   if(!Number.isSafeInteger(fresh)||fresh<now)deny('TRANSFER_DISCOVERY_CLOCK_DENIED');
   verifyTransferSourceEvidence(env,v.d.sourceSigner,x,fresh);await v.check();
   const archived=Object.freeze({...terminal,signedTerminalSha256:sha(proof)});
   const rows=(await db.query("UPDATE witness_lifecycle_uses SET state='TERMINAL',terminal_transition=$3::jsonb WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='TRANSFER_DISCOVERY' AND state='PENDING' RETURNING lease_id",[c.authorityId,i.operationId,json(archived)])).rows;
   if(rows.length!==1)deny('TRANSFER_DISCOVERY_TERMINAL_CAS');
   return Object.freeze({status:'DISCOVERY_SETTLED' as const,terminalSha256:sha(json(archived)),effectAuthorized:false as const,releaseAuthorized:false as const,jobAuthorized:false as const});
  });
  return result;
 },
 async reserveReviewed(primary:DispatchStoreConnection,input:LockedTransferOperationReviewInput,raw:TransferOriginal,signal:AbortSignal){
  const i=structuredClone(input),o=structuredClone(raw),x=o.target,r=i.target.registration;
  if((i.operation.kind!=='TARGET_PUBLISH'&&i.operation.kind!=='TARGET_WRITE')||!same(i.binding,x.binding)||!same(i.lease,x.lease)||!same(i.operation.intent,x.intent)||!same(i.operation.claim,x.claim)||i.operation.sourceEvidenceSha256!==x.sourceEvidenceSha256||i.operation.targetReadbackSha256!==x.targetReadbackSha256||i.authorityId!==c.authorityId||i.storeId!==c.storeId||i.tenantId!==x.scope.tenantId||!same(i.head,x.scope.head)||r.installationId!==o.installationId||r.installationLineageId!==o.installationLineageId||r.registrationSha256!==x.scope.registrationSha256||r.deviceId!==x.scope.deviceId||r.ownerAccountId!==o.owner.ownerAccountId||r.ownerEpoch!==o.owner.ownerEpoch||r.directoryHead!==o.owner.directoryHead||r.deviceEpoch!==o.owner.deviceEpoch||r.sessionEpoch!==o.owner.sessionEpoch||r.generation!==o.owner.delegationGeneration||i.target.principalSha256!==x.scope.principalSha256||i.target.nativeIdentitySha256!==o.nativeOwnerSha256||i.target.participantSignerSpkiSha256!==x.scope.participantSignerSpkiSha256||i.targetReceiptSignerSpkiSha256!==x.targetReceiptSignerSpkiSha256)deny('TRANSFER_PRIMARY_CORRESPONDENCE_DENIED');
  signal.throwIfAborted();
  const identity=async()=>{const v=(await primary.query('SELECT pg_backend_pid()::text AS pid,pg_current_xact_id_if_assigned()::text AS xid')).rows[0];if(!v||!pos.test(String(v.pid))||!pos.test(String(v.xid)))deny('TRANSFER_PRIMARY_TRANSACTION_REQUIRED');return String(v.pid)+'/'+String(v.xid);};
  const before=await identity();
  const exact=async(q:string,v:unknown[],n=1)=>{if((await primary.query(q,v)).rows.length!==n)deny('TRANSFER_PRIMARY_LOCK_DENIED');};
  // Same primary owner connection, authority -> grants -> job -> claim.
  await exact('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[c.authorityId]);
  await exact('SELECT device_id FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=ANY($2::uuid[]) ORDER BY device_id FOR UPDATE',[c.authorityId,[x.binding.sourceDeviceId,x.binding.targetDeviceId]],2);
  await exact('SELECT authority_id FROM transfer_authority.grants WHERE authority_id=$1 AND owner_id=$2 AND project_id=$3 AND source_device_id=$4 AND target_device_id=$5 FOR UPDATE',[c.authorityId,x.binding.ownerId,x.binding.projectId,x.binding.sourceDeviceId,x.binding.targetDeviceId]);
  await exact('SELECT id FROM transfer_authority.jobs WHERE authority_id=$1 AND id=$2 FOR UPDATE',[c.authorityId,x.binding.id]);
  await exact('SELECT request_id FROM transfer_authority.claims WHERE job_id=$1 AND request_id=$2 FOR UPDATE',[x.binding.id,x.intent.requestId]);
  const check=async()=>{const reviewed=await reviewTransferOperationLocked(primary,i);if(!same(reviewed.operationCandidate,o.operation)||await identity()!==before)deny('TRANSFER_PRIMARY_OPERATION_DIVERGED');};
  await check();const result=await provider.reserve(o,signal,primary);await check();signal.throwIfAborted();return result;
 },
 async reserve(raw:TransferOriginal,signal:AbortSignal,primary:DispatchStoreConnection){
  const o=structuredClone(raw);shape(o);
  return tx(signal,async(db,a)=>{
   if(!same(o.operation.head,{sequence:String(a.sequence),hash:a.head})||
      (await db.query("SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[c.authorityId])).rows.length||
      (await db.query("SELECT attempt_id FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[c.authorityId])).rows.length)deny('TRANSFER_WITNESS_OCCUPIED');
   await reconcileHistory(db,primary,a,signal,false);
   await enrolled(db,a,o);await cfg.verifyOriginalLocked(db,structuredClone(o),signal);signal.throwIfAborted();
   const v=originalValue(o),p=o.target.intent;
   if(!cfg.primarySettlement||cfg.primarySettlement===c.pool)deny('TRANSFER_PRIMARY_SETTLEMENT_REQUIRED');
   const rows=(await db.query("INSERT INTO witness_lifecycle_uses(authority_id,lease_id,device_id,installation_lineage_id,resource_id,generation,transaction_sha256,authorization_id,request_id,attempt_id,original_transition,state,operation_kind,primary_settlement_required) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10::jsonb,'PENDING',$11,$12) ON CONFLICT DO NOTHING RETURNING lease_id",[c.authorityId,p.requestId,o.target.scope.deviceId,o.installationLineageId,o.target.binding.id,o.owner.delegationGeneration,o.operation.intentSha256,o.target.claim.claimId,p.requestId,json(v),p.kind==='publish'?'TRANSFER_PUBLICATION':'TRANSFER_WRITE',!!cfg.primarySettlement])).rows;
   if(rows.length!==1)deny('TRANSFER_WITNESS_DUPLICATE');
   return Object.freeze({status:'PENDING' as const,reservationSha256:o.reservationSha256,effectAuthorized:false as const});
  });
 },
 async prepareTerminal(raw:TransferOriginal,publication:TransferEnvelope,receiptBytes:Uint8Array,nativeReceiptIdentitySha256:string,proofBytes:Uint8Array,signal:AbortSignal){
  const o=structuredClone(raw),env=structuredClone(publication),bytes=Buffer.from(receiptBytes),proof=Buffer.from(proofBytes);shape(o);
  if(o.target.intent.kind!=='publish'||bytes.length<1||bytes.length>TRANSFER_RECEIPT_COMPOSITION_V1_MAX_BYTES||proof.length<32||proof.length>8192||!nonzeroHash(nativeReceiptIdentitySha256))deny('TRANSFER_WITNESS_EVIDENCE_SIZE');
  return tx(signal,async(db,_a,now)=>{
   const row=await record(db,o.target.intent.requestId),v=originalValue(o);
   if(row.state!=='PENDING'||!same(row.original_transition,v))deny('TRANSFER_WITNESS_ORIGINAL_DIVERGED');
   const canonical=decodeTransferReceiptCompositionV1(bytes);
   const evidence=verifyTransferPublicationEvidence(env,cfg.targetSigner,cfg.receiptSigner,o.target,canonical,canonical,now);
   const terminal=Object.freeze({outcome:'APPLIED',reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,receiptBytesSha256:sha(bytes),receiptSemanticSha256:evidence.receiptSha256,publicationEvidenceSha256:evidence.evidenceSha256,nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256,nativeReceiptIdentitySha256,stageIdentitySha256:o.target.stageIdentitySha256});
   await cfg.verifyTerminalLocked(db,Object.freeze(structuredClone(v)),terminal,proof,signal);signal.throwIfAborted();
   const fresh=Number((await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS ms')).rows[0]?.ms);
   if(!Number.isSafeInteger(fresh)||fresh<now)deny('TRANSFER_WITNESS_CLOCK_DENIED');
   verifyTransferPublicationEvidence(env,cfg.targetSigner,cfg.receiptSigner,o.target,canonical,canonical,fresh);
   // AI01's signed_terminal_sha binds the actual proof bytes, not the
   // digest of the semantic terminal object or the receipt signature.
   const archived=Object.freeze({...terminal,signedTerminalSha256:sha(proof)});
   const rows=(await db.query("UPDATE witness_lifecycle_uses SET state='CONSUMED',pending_terminal=$3::jsonb WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='TRANSFER_PUBLICATION' AND state='PENDING' RETURNING lease_id",[c.authorityId,o.target.intent.requestId,json(archived)])).rows;
   if(rows.length!==1)deny('TRANSFER_WITNESS_TERMINAL_CAS');
   return Object.freeze({status:'PENDING_TERMINAL' as const,terminalSha256:sha(json(archived)),effectAuthorized:false as const});
  });
 },
 async confirmTerminal(requestId:string,terminalSha256:string,proofBytes:Uint8Array,signal:AbortSignal){
  const proof=Buffer.from(proofBytes);
  if(!uuid.test(requestId)||!nonzeroHash(terminalSha256)||proof.length<32||proof.length>8192)deny('TRANSFER_WITNESS_CONFIRM_DENIED');
  return tx(signal,async(db)=>{
   const row=await record(db,requestId),terminal=row.pending_terminal as Readonly<Record<string,unknown>>;
   if(row.primary_settlement_required===true||row.state!=='CONSUMED'||!terminal||sha(json(terminal))!==terminalSha256)deny('TRANSFER_WITNESS_CONFIRM_MISMATCH');
   await cfg.confirmTerminalLocked(db,Object.freeze(structuredClone(row.original_transition as Record<string,unknown>)),Object.freeze(structuredClone(terminal)),proof,signal);signal.throwIfAborted();
   const rows=(await db.query("UPDATE witness_lifecycle_uses SET state='TERMINAL',terminal_transition=pending_terminal,pending_terminal=NULL WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='TRANSFER_PUBLICATION' AND state='CONSUMED' RETURNING lease_id",[c.authorityId,requestId])).rows;
   if(rows.length!==1)deny('TRANSFER_WITNESS_CONFIRM_CAS');
   return Object.freeze({status:'SETTLED' as const,terminalSha256,effectAuthorized:false as const});
  });
 },
 // Write or NO_EFFECT settlement has no publication receipt. The independent
 // verifier must bind exact signed original native drain and absence proof;
 // a failed write, timeout or missing path is never NO_EFFECT by itself.
 async prepareWriteOrNoEffect(raw:TransferOriginal,outcome:'APPLIED'|'NO_EFFECT',publication:TransferEnvelope|null,stageAfterSha256:string|null,proofBytes:Uint8Array,signal:AbortSignal){
  const o=structuredClone(raw),env=structuredClone(publication),proof=Buffer.from(proofBytes);shape(o);
  if(!cfg.primarySettlement||!['APPLIED','NO_EFFECT'].includes(outcome)||proof.length<32||proof.length>8192||
    (outcome==='APPLIED'?(o.target.intent.kind!=='write'||!env||!nonzeroHash(stageAfterSha256)):env!==null||stageAfterSha256!==null))deny('TRANSFER_WRITE_TERMINAL_INPUT_DENIED');
  return tx(signal,async(db,_a,now)=>{
   const row=await record(db,o.target.intent.requestId),v=originalValue(o);
   if(row.primary_settlement_required!==true||row.state!=='PENDING'||!same(row.original_transition,v))deny('TRANSFER_WITNESS_ORIGINAL_DIVERGED');
   const evidence=env?verifyTransferTargetWriteEvidence(env,cfg.targetSigner,o.target,stageAfterSha256!,now):null;
   const terminal=Object.freeze({outcome,reservationSha256:o.reservationSha256,operationSha256:o.operation.intentSha256,nativeOwnerSha256:o.nativeOwnerSha256,nativeOperationSha256:o.nativeOperationSha256,stageIdentitySha256:stageAfterSha256,writeEvidenceSha256:evidence?.evidenceSha256??null});
   await cfg.verifyTerminalLocked(db,Object.freeze(structuredClone(v)),terminal,proof,signal);signal.throwIfAborted();
   const fresh=Number((await db.query('SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS ms')).rows[0]?.ms);
   if(!Number.isSafeInteger(fresh)||fresh<now)deny('TRANSFER_WITNESS_CLOCK_DENIED');
   if(env)verifyTransferTargetWriteEvidence(env,cfg.targetSigner,o.target,stageAfterSha256!,fresh);
   const archived=Object.freeze({...terminal,signedTerminalSha256:sha(proof)});
   const rows=(await db.query("UPDATE witness_lifecycle_uses SET state='CONSUMED',pending_terminal=$3::jsonb WHERE authority_id=$1 AND lease_id=$2 AND operation_kind IN ('TRANSFER_PUBLICATION','TRANSFER_WRITE') AND state='PENDING' RETURNING lease_id",[c.authorityId,o.target.intent.requestId,json(archived)])).rows;
   if(rows.length!==1)deny('TRANSFER_WITNESS_TERMINAL_CAS');
   return Object.freeze({status:'PENDING_TERMINAL' as const,terminalSha256:sha(json(archived)),effectAuthorized:false as const});
  });
 },
 // Primary settlement owns its connection and COMMIT. It never accepts a
 // generic correspondence object as a grant. External CONSUMED remains
 // occupied through primary COMMIT and independent readback confirmation.
 async settlePrimary(raw:TransferOriginal,terminalSha256:string,receiptBytes:Uint8Array|null,confirmationProof:Uint8Array,signal:AbortSignal,readbackOnly=false){
  const o=structuredClone(raw),bytes=receiptBytes===null?null:Buffer.from(receiptBytes),proof=Buffer.from(confirmationProof);shape(o);
  if(!cfg.primarySettlement||cfg.primarySettlement===c.pool||!nonzeroHash(terminalSha256)||proof.length<32||proof.length>8192)deny('TRANSFER_PRIMARY_SETTLEMENT_REQUIRED');
  const primary=cfg.primarySettlement,b=o.target.binding,p=o.target.intent,l=o.target.lease,v=originalValue(o);
  async function primaryTx<T>(fn:(db:DispatchStoreConnection)=>Promise<T>):Promise<T>{
   const db=await primary!.connect();let active=false,committing=false,destroy=false;
   try{
    signal.throwIfAborted();await db.query('BEGIN');active=true;await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='2500ms'");await db.query("SET LOCAL lock_timeout='1500ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='3000ms'");
    const a=(await db.query('SELECT * FROM transfer_authority.lock_v8_anchor($1)',[c.authorityId])).rows[0];
    if(!a||a.lifecycle_store_id!==c.storeId||String(a.lifecycle_sequence)!==o.operation.head.sequence||a.lifecycle_head!==o.operation.head.hash)deny('TRANSFER_PRIMARY_ANCHOR_DIVERGED');
    const r=await fn(db);signal.throwIfAborted();committing=true;await db.query('COMMIT');active=false;committing=false;return r;
   }catch(e){if(committing)destroy=true;else if(active)try{await db.query('ROLLBACK')}catch{destroy=true;}throw e;}finally{db.release(destroy);}
  }
  async function lockedRows(db:DispatchStoreConnection){
   const locked=(await db.query('SELECT * FROM transfer_authority.lock_v8_original($1,$2,$3)',[c.authorityId,b.id,p.requestId])).rows[0];
   const j=locked?.job as Record<string,unknown>,claim=locked?.claim as Record<string,unknown>;
   if(!j||!claim||!same(j.binding,b)||String(j.epoch)!==String(l.epoch)||j.lease_hash!==sha(l.token)||claim.claim_id!==o.target.claim.claimId||String(claim.epoch)!==String(l.epoch)||claim.lease_hash!==sha(l.token)||claim.intent_hash!==o.target.claim.intentSha256||!same(claim.intent,p))deny('TRANSFER_PRIMARY_ORIGINAL_DIVERGED');
   return {j,claim};
  }
  async function external(db:DispatchStoreConnection,mutate:boolean){
   return tx(signal,async(wdb)=>{
    const row=await record(wdb,p.requestId),terminal=row.pending_terminal as Readonly<Record<string,unknown>>;
    if(row.primary_settlement_required!==true||row.state!=='CONSUMED'||!same(row.original_transition,v)||!terminal||sha(json(terminal))!==terminalSha256)deny('TRANSFER_PRIMARY_TERMINAL_DIVERGED');
    await cfg.confirmTerminalLocked(wdb,Object.freeze(structuredClone(v)),Object.freeze(structuredClone(terminal)),proof,signal);signal.throwIfAborted();
    if(mutate&&row.primary_stage_started===true)deny('TRANSFER_PRIMARY_STAGE_UNKNOWN_RECONCILE_ONLY');
    if(!mutate&&(row.primary_stage_started!==true||!nonzeroHash(row.primary_authorization_sha256)))deny('TRANSFER_PRIMARY_AUTHORIZATION_NOT_STARTED');
    const {j,claim}=await lockedRows(db);
    const outcome=terminal.outcome,publish=p.kind==='publish'&&outcome==='APPLIED';
    if(!['APPLIED','NO_EFFECT'].includes(String(outcome))||(publish?(bytes===null||sha(bytes)!==terminal.receiptBytesSha256):bytes!==null))deny('TRANSFER_PRIMARY_RECEIPT_DIVERGED');
    const receipt=bytes?decodeTransferReceiptCompositionV1(bytes):null;
    // Deterministic commit ID is the original globally unique request UUID.
    // No new random commit identity can be minted on a retry/readback.
    const commit:LargeTransferCommit={jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:p.requestId};
    const expectedOffset=p.kind==='write'&&outcome==='APPLIED'?p.offset+p.length:p.offset;
    let challenge:string|null=null,challengeMac:string|null=null,args:readonly unknown[]|null=null;
    if(mutate){
     if(typeof cfg.authorizePrimaryMutation!=='function'||j.state!=='ACTIVE'||j.pending_id!==p.requestId||Number(j.confirmed_offset)!==p.offset||!['ACTIVE','SETTLED','UNKNOWN','SEALED'].includes(String(claim.state)))deny('TRANSFER_PRIMARY_PENDING_DIVERGED');
     args=[c.authorityId,b.id,p.requestId,b,p,o.target.claim.claimId,sha(l.token),outcome,receipt,publish?commit:null];
     const issued=(await db.query('SELECT * FROM transfer_authority.challenge_v11_terminal($1::jsonb,$2,$3,$4,$5)',[JSON.stringify(args),terminalSha256,terminal.signedTerminalSha256,o.nativeOperationSha256,sha(proof)])).rows[0];
     if(typeof issued?.challenge!=='string'||Buffer.byteLength(issued.challenge)>32768||typeof issued.challenge_mac!=='string'||!nonzeroHash(issued.challenge_mac))deny('TRANSFER_PRIMARY_CHALLENGE_DENIED');
     const x=JSON.parse(issued.challenge);
     if(x.domain!=='nexowire.transfer.primary-mutation.v2'||x.authorityId!==c.authorityId||x.storeId!==c.storeId||x.headSequence!==o.operation.head.sequence||x.headHash!==o.operation.head.hash||!same(x.args,args)||x.terminalSha256!==terminalSha256||x.signedTerminalSha256!==terminal.signedTerminalSha256||x.nativeOperationSha256!==o.nativeOperationSha256||x.confirmationProofSha256!==sha(proof)||!nonzeroHash(x.nonce)||!Number.isSafeInteger(x.issuedAtMs)||!Number.isSafeInteger(x.expiresAtMs)||x.expiresAtMs-x.issuedAtMs!==2000)deny('TRANSFER_PRIMARY_CHALLENGE_DIVERGED');
     challenge=issued.challenge;challengeMac=issued.challenge_mac;
    }else{
     if(claim.state!==outcome||j.pending_id!==null||Number(j.confirmed_offset)!==expectedOffset||(publish?(j.state!=='COMPLETE'||!same(j.final_receipt,receipt)||!same(j.final_commit,commit)):(j.state!=='ACTIVE'||j.final_receipt!==null||j.final_commit!==null||(outcome==='APPLIED'&&j.stage_created!==true))))deny('TRANSFER_PRIMARY_READBACK_DIVERGED');
    }
    if(mutate){
     const marked=(await wdb.query("UPDATE witness_lifecycle_uses SET primary_stage_started=true WHERE authority_id=$1 AND lease_id=$2 AND state='CONSUMED' AND NOT primary_stage_started RETURNING lease_id",[c.authorityId,p.requestId])).rows;
     if(marked.length!==1)deny('TRANSFER_PRIMARY_STAGE_CAS');
    }else{
     const changed=(await wdb.query("UPDATE witness_lifecycle_uses SET state='TERMINAL',terminal_transition=pending_terminal,pending_terminal=NULL WHERE authority_id=$1 AND lease_id=$2 AND state='CONSUMED' AND primary_settlement_required=true RETURNING lease_id",[c.authorityId,p.requestId])).rows;
     if(changed.length!==1)deny('TRANSFER_PRIMARY_CONFIRM_CAS');
    }
    return Object.freeze({status:mutate?'PRIMARY_STAGED':'PRIMARY_CONFIRMED',outcome,terminalSha256,commit:publish?commit:null,effectAuthorized:false as const,releaseAuthorized:false as const,challenge,challengeMac,args});
   });
  }
  // Reconciliation can observe a previously committed exact primary result;
  // never dispatches an effect or retries an ambiguous native operation.
  if(!readbackOnly)await primaryTx(async db=>{
   const staged=await external(db,true);
   const {challenge,challengeMac,args}=staged;
   if(!challenge||!challengeMac||!args||!cfg.authorizePrimaryMutation)deny('TRANSFER_PRIMARY_AUTHORIZATION_REQUIRED');
   // The stage burn has COMMITTED in the independent witness before any
   // authorization is released. A lost response is never reissued.
   const permit=await tx(signal,async wdb=>{
    const row=await record(wdb,p.requestId),terminal=row.pending_terminal as Readonly<Record<string,unknown>>;
    if(row.state!=='CONSUMED'||row.primary_stage_started!==true||row.primary_authorization_sha256!==null||!same(row.original_transition,v)||!terminal||sha(json(terminal))!==terminalSha256)deny('TRANSFER_PRIMARY_AUTHORIZATION_REPLAY');
    await cfg.confirmTerminalLocked(wdb,Object.freeze(structuredClone(v)),Object.freeze(structuredClone(terminal)),proof,signal);signal.throwIfAborted();
    const mac=await cfg.authorizePrimaryMutation!(wdb,Object.freeze({challenge,challengeMac,args:Object.freeze(structuredClone(args)),original:Object.freeze(structuredClone(v)),terminal:Object.freeze(structuredClone(terminal)),confirmationProof:Buffer.from(proof)}),signal);
    if(typeof mac!=='string'||!nonzeroHash(mac))deny('TRANSFER_PRIMARY_AUTHORIZATION_DENIED');
    const changed=(await wdb.query("UPDATE witness_lifecycle_uses SET primary_authorization_sha256=$3 WHERE authority_id=$1 AND lease_id=$2 AND state='CONSUMED' AND primary_stage_started AND primary_authorization_sha256 IS NULL RETURNING lease_id",[c.authorityId,p.requestId,sha(challenge)])).rows;
    if(changed.length!==1)deny('TRANSFER_PRIMARY_AUTHORIZATION_REPLAY');
    return mac;
   });
   signal.throwIfAborted();const changed=(await db.query('SELECT transfer_authority.stage_v11_terminal($1,$2) AS applied',[challenge,permit])).rows[0];
   if(changed?.applied!==true)deny('TRANSFER_PRIMARY_JOB_CAS');
  });
  const result=await primaryTx(db=>external(db,false));
  return Object.freeze({status:result.status,outcome:result.outcome,terminalSha256:result.terminalSha256,commit:result.commit,effectAuthorized:false as const,releaseAuthorized:false as const});
 },
 // Native owner callback correspondence only, invoked over the existing
 // protected host composition. Never use the returned object as a BOOL
 // permission: the native owner must independently hold original HANDLEs,
 // verify current permanent fence and prove drain before releasing.
 // Final FINISH boundary: primary -> external lock order, both transactions
 // held continuously across exactly one enrolled native callback. No settlement.
 async withFreshTerminalForNativeOwner<T>(material:Readonly<{original:TransferOriginal;input:Readonly<{requestId:string;nativeOperationSha256:string;signedTerminalSha256:string;nativeOwnerSha256:string;installationId:string;stageIdentitySha256:string;nativeReceiptIdentitySha256:string;receiptBytesSha256:string}>;terminalSha256:string;receiptBytes:Uint8Array;terminalProof:Uint8Array;confirmationProof:Uint8Array}>,signal:AbortSignal,action:()=>Promise<T>):Promise<T>{
  const o=structuredClone(material.original),x=structuredClone(material.input),bytes=Buffer.from(material.receiptBytes),proof=Buffer.from(material.terminalProof),confirmation=Buffer.from(material.confirmationProof),terminalSha=material.terminalSha256;
  shape(o);const b=o.target.binding,p=o.target.intent,l=o.target.lease,v=originalValue(o),primary=cfg.primarySettlement;
  exactKeys(x,['requestId','nativeOperationSha256','signedTerminalSha256','nativeOwnerSha256','installationId','stageIdentitySha256','nativeReceiptIdentitySha256','receiptBytesSha256']);
  if(!primary||primary===c.pool||typeof action!=='function'||p.kind!=='publish'||x.requestId!==p.requestId||x.installationId!==o.installationId||x.nativeOperationSha256!==o.nativeOperationSha256||x.nativeOwnerSha256!==o.nativeOwnerSha256||x.stageIdentitySha256!==o.target.stageIdentitySha256||
   ![terminalSha,x.signedTerminalSha256,x.nativeReceiptIdentitySha256,x.receiptBytesSha256].every(nonzeroHash)||proof.length!==64||confirmation.length!==64||proof.equals(confirmation)||sha(proof)!==x.signedTerminalSha256||sha(bytes)!==x.receiptBytesSha256)deny('TRANSFER_FRESH_INPUT_DENIED');
  const receipt=decodeTransferReceiptCompositionV1(bytes),commit={jobId:b.id,requestId:p.requestId,epoch:p.epoch,sha256:b.sha256,commitId:p.requestId};
  if(receipt.jobId!==b.id||receipt.requestId!==p.requestId||receipt.epoch!==p.epoch||receipt.targetDeviceId!==b.targetDeviceId||receipt.targetPath!==b.targetPath||receipt.size!==b.size||receipt.sha256!==b.sha256)deny('TRANSFER_FRESH_RECEIPT_DENIED');
  signal.throwIfAborted();const db=await primary.connect(),watch=watchConnection(db);let active=false,committing=false,destroy=false;
  try{
   signal.throwIfAborted();watch.check();active=true;await db.query('BEGIN');
   await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='1500ms'");await db.query("SET LOCAL lock_timeout='1000ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='1800ms'");
   const checkPrimary=async()=>{
    signal.throwIfAborted();watch.check();
    const a=(await db.query('SELECT * FROM transfer_authority.lock_v8_anchor($1)',[c.authorityId])).rows;
    if(a.length!==1||a[0]?.lifecycle_store_id!==c.storeId||String(a[0]?.lifecycle_sequence)!==o.operation.head.sequence||a[0]?.lifecycle_head!==o.operation.head.hash)deny('TRANSFER_FRESH_PRIMARY_ANCHOR_DIVERGED');
    const rows=(await db.query('SELECT * FROM transfer_authority.lock_v8_original($1,$2,$3)',[c.authorityId,b.id,p.requestId])).rows;
    const j=rows[0]?.job as Record<string,unknown>,claim=rows[0]?.claim as Record<string,unknown>;
    if(rows.length!==1||!j||!claim||j.id!==b.id||j.authority_id!==c.authorityId||!same(j.binding,b)||j.state!=='COMPLETE'||j.pending_id!==null||j.stage_created!==true||String(j.epoch)!==String(l.epoch)||j.lease_hash!==sha(l.token)||Number(j.confirmed_offset)!==p.offset||!same(j.final_receipt,receipt)||!same(j.final_commit,commit)||claim.request_id!==p.requestId||claim.job_id!==b.id||claim.claim_id!==o.target.claim.claimId||claim.state!=='APPLIED'||String(claim.epoch)!==String(l.epoch)||claim.lease_hash!==sha(l.token)||claim.intent_hash!==o.target.claim.intentSha256||!same(claim.intent,p))deny('TRANSFER_FRESH_PRIMARY_TERMINAL_DIVERGED');
   };
   await checkPrimary();
   const result=await tx(signal,async(wdb,a,_now,checkExternalConnection)=>{
    const checkExternal=async()=>{
     checkExternalConnection();
     if(!same(o.operation.head,{sequence:String(a.sequence),hash:a.head}))deny('TRANSFER_FRESH_EXTERNAL_ANCHOR_DIVERGED');
     await enrolled(wdb,a,o);
     const row=await record(wdb,p.requestId),terminal=row.terminal_transition as Record<string,unknown>;
     if(row.state!=='TERMINAL'||row.primary_settlement_required!==true||row.primary_stage_started!==true||!nonzeroHash(row.primary_authorization_sha256)||row.pending_terminal!==null||!same(row.original_transition,v)||!terminal||terminal.outcome!=='APPLIED'||sha(json(terminal))!==terminalSha||!(['nativeOperationSha256','signedTerminalSha256','nativeOwnerSha256','stageIdentitySha256','nativeReceiptIdentitySha256','receiptBytesSha256'] as const).every(k=>terminal[k]===x[k]))deny('TRANSFER_FRESH_EXTERNAL_TERMINAL_DIVERGED');
     const {signedTerminalSha256:_digest,...semantic}=terminal;
     await cfg.verifyTerminalLocked(wdb,Object.freeze(structuredClone(v)),Object.freeze(semantic),Buffer.from(proof),signal);
     await cfg.confirmTerminalLocked(wdb,Object.freeze(structuredClone(v)),Object.freeze(structuredClone(terminal)),Buffer.from(confirmation),signal);
     checkExternalConnection();
    };
    await checkExternal();await checkPrimary();checkExternalConnection();
    // The callback is trusted native composition, not arbitrary user code.
    // Do not race it against a timer: returning while it still executes can
    // release custody prematurely. A late result is UNKNOWN, not success.
    signal.throwIfAborted();watch.check();checkExternalConnection();
    const started=performance.now();
    const output=await action();
    signal.throwIfAborted();watch.check();checkExternalConnection();
    if(performance.now()-started>=1200)deny('TRANSFER_FRESH_CALLBACK_TIMEOUT');
    await checkPrimary();await checkExternal();
    return output;
   });
   signal.throwIfAborted();watch.check();committing=true;await db.query('COMMIT');active=false;committing=false;watch.check();signal.throwIfAborted();return result;
  }catch(e){if(committing||watch.failed())destroy=true;else if(active)try{await db.query('ROLLBACK')}catch{destroy=true;}throw e;}finally{watch.detach();db.release(destroy||watch.failed());}
 },
 // Historical external-only diagnostic, never the FINISH dispatch boundary.
 async verifyTerminalForNativeOwner(input:Readonly<{requestId:string;nativeOperationSha256:string;signedTerminalSha256:string;nativeOwnerSha256:string;installationId:string;stageIdentitySha256:string;nativeReceiptIdentitySha256:string;receiptBytesSha256:string}>,proofBytes:Uint8Array,signal:AbortSignal){
  const x=structuredClone(input),proof=Buffer.from(proofBytes);
  exactKeys(x,['requestId','nativeOperationSha256','signedTerminalSha256','nativeOwnerSha256','installationId','stageIdentitySha256','nativeReceiptIdentitySha256','receiptBytesSha256']);
  if(!uuid.test(x.requestId)||!uuid.test(x.installationId)||![x.nativeOperationSha256,x.signedTerminalSha256,x.nativeOwnerSha256,x.stageIdentitySha256,x.nativeReceiptIdentitySha256,x.receiptBytesSha256].every(nonzeroHash)||proof.length<32||proof.length>8192)deny('TRANSFER_NATIVE_TERMINAL_INPUT_DENIED');
  return tx(signal,async(db)=>{
   const row=await record(db,x.requestId),original=row.original_transition as Readonly<Record<string,unknown>>,terminal=row.terminal_transition as Readonly<Record<string,unknown>>;
   if(row.state!=='TERMINAL'||!terminal||!original||original.installationId!==x.installationId||
     !(['nativeOperationSha256','signedTerminalSha256','nativeOwnerSha256','stageIdentitySha256','nativeReceiptIdentitySha256','receiptBytesSha256'] as const).every(k=>terminal[k]===x[k]))deny('TRANSFER_NATIVE_TERMINAL_DIVERGED');
   await cfg.confirmTerminalLocked(db,Object.freeze(structuredClone(original)),Object.freeze(structuredClone(terminal)),proof,signal);signal.throwIfAborted();
   return Object.freeze({status:'NATIVE_TERMINAL_CORRESPONDENCE_MATCHED_ONLY' as const,terminalSha256:sha(json(terminal)),effectAuthorized:false as const,releaseAuthorized:false as const});
  });
 }
 };
 // Raw reserve is private: production composition cannot omit original primary review.
 return Object.freeze({reconcilePrimaryHistory:provider.reconcilePrimaryHistory,reserveDiscoveryReviewed:provider.reserveDiscoveryReviewed,settleDiscoveryReviewed:provider.settleDiscoveryReviewed,reserveReviewed:provider.reserveReviewed,prepareTerminal:provider.prepareTerminal,prepareWriteOrNoEffect:provider.prepareWriteOrNoEffect,settlePrimary:(o:TransferOriginal,t:string,r:Uint8Array|null,p:Uint8Array,s:AbortSignal)=>provider.settlePrimary(o,t,r,p,s,false),confirmPrimary:(o:TransferOriginal,t:string,r:Uint8Array|null,p:Uint8Array,s:AbortSignal)=>provider.settlePrimary(o,t,r,p,s,true),confirmTerminal:provider.confirmTerminal,verifyTerminalForNativeOwner:provider.verifyTerminalForNativeOwner,withFreshTerminalForNativeOwner:provider.withFreshTerminalForNativeOwner});
}

export type RecoveryAckSignerConfig=Readonly<{
 primary:DispatchStorePool;signer:KeyObject;signerSpkiSha256:string;
 // Independently enrolled witness/authorization/native pins must differ.
 witnessSpkiSha256:string;originalAuthorizationSpkiSha256:string;
 // Must authenticate live native fence + signer enrollment, on both issuance
 // and verification. Production composition must supply real verifier.
 verifyNativeLocked:(db:DispatchStoreConnection,ack:EffectAck,phase:'ISSUE'|'VERIFY')=>Promise<void>;
}>;
function bindRecoveryAck(c:LifecycleWitnessConfig,config:RecoveryAckSignerConfig):RecoveryAckBoundary{
 const cfg=Object.freeze({...config}),pub=createPublicKey(cfg.signer);
 if(cfg.signer.type!=='private'||cfg.signer.asymmetricKeyType!=='ed25519'||sha(pub.export({format:'der',type:'spki'}))!==cfg.signerSpkiSha256||
 ![cfg.signerSpkiSha256,cfg.witnessSpkiSha256,cfg.originalAuthorizationSpkiSha256].every(nonzeroHash)||
 new Set([cfg.signerSpkiSha256,cfg.witnessSpkiSha256,cfg.originalAuthorizationSpkiSha256]).size!==3||
 cfg.primary===c.pool||typeof cfg.verifyNativeLocked!=='function')deny('ACK_SIGNER_ENROLLMENT_DENIED');
 function checked(raw:EffectAck){
  const a=structuredClone(raw);exactKeys(a,['domain','scope','leaseId','head','state','issuedMs','expiresMs']);strictScope(a.scope);exactKeys(a.head,['sequence','hash']);
  const now=Date.now();
  if(a.domain!=='nexowire.recovery.consume-ack.v1'||a.state!=='CONSUMED'||a.scope.authorityId!==c.authorityId||a.scope.storeId!==c.storeId||a.scope.signerSpkiSha256!==cfg.originalAuthorizationSpkiSha256||
   !uuid.test(a.leaseId)||!pos.test(a.head.sequence)||!nonzeroHash(a.head.hash)||!Number.isSafeInteger(a.issuedMs)||!Number.isSafeInteger(a.expiresMs)||a.issuedMs>now||a.expiresMs<=now||a.expiresMs>a.scope.deadlineMs||a.expiresMs-a.issuedMs>30000)deny('ACK_SCOPE_DENIED');
  return a;
 }
 async function locked(a:EffectAck,phase:'ISSUE'|'VERIFY'){
  const p=await c.verifyProvenance();if(p?.verified!==true||p.authorityId!==c.authorityId||!Number.isSafeInteger(p.validUntil)||p.validUntil<=Date.now())deny('ACK_PROVENANCE_DENIED');
  const primary=await cfg.primary.connect();let pa=false,pdestroy=false;
  try{
   await primary.query('BEGIN');pa=true;
   await primary.query("SET LOCAL statement_timeout='2500ms'");await primary.query("SET LOCAL idle_in_transaction_session_timeout='3000ms'");
   const original=(await primary.query('SELECT helper_selection.lock_exact_consume_for_ack($1::jsonb,$2,$3,$4) AS original',[json(a.scope),a.leaseId,a.head.sequence,a.head.hash])).rows[0]?.original;
   if(!same(original,{leaseId:a.leaseId,state:'ACTIVE',scope:a.scope,head:a.head}))deny('ACK_PRIMARY_DIVERGED');
   const db=await c.pool.connect();let active=false,committing=false,destroy=false;
   try{
    await db.query('BEGIN');active=true;await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='2500ms'");await db.query("SET LOCAL lock_timeout='1500ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='3000ms'");await db.query('SET LOCAL search_path=pg_catalog,public');
    const w=(await db.query('SELECT * FROM witness_lifecycle WHERE authority_id=$1 AND store_id=$2 FOR UPDATE',[c.authorityId,c.storeId])).rows[0];
    if(!w||w.state!=='COMMITTED'||!same(a.head,{sequence:String(w.sequence),hash:w.head})||w.owner_account_id!==a.scope.ownerAccountId||String(w.owner_epoch)!==a.scope.ownerEpoch||w.directory_head!==a.scope.directoryHead)deny('ACK_WITNESS_DIVERGED');
    const d=(await db.query('SELECT * FROM witness_devices WHERE device_id=$1 FOR UPDATE',[a.scope.deviceId])).rows[0];
    const g=(await db.query('SELECT * FROM witness_delegations WHERE device_id=$1 FOR UPDATE',[a.scope.deviceId])).rows[0];
    if(!d||!g||d.state!=='active'||d.owner_id!==a.scope.ownerAccountId||g.owner_id!==a.scope.ownerAccountId||d.epoch!==g.epoch||g.session_epoch!==a.scope.sessionEpoch||String(g.generation)!==a.scope.generation)deny('ACK_GENERATION_DENIED');
    if((await db.query("SELECT lease_id FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id<>$2 AND state<>'TERMINAL' LIMIT 1",[c.authorityId,a.leaseId])).rows.length||(await db.query("SELECT attempt_id FROM witness_scheduled_v6_uses WHERE authority_id=$1 AND state<>'TERMINAL' LIMIT 1",[c.authorityId])).rows.length)deny('ACK_OTHER_WRITER_UNRESOLVED');
    const use=(await db.query("SELECT * FROM witness_lifecycle_uses WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='V3' FOR UPDATE",[c.authorityId,a.leaseId])).rows[0];
    if(!use||use.state!=='CONSUMED')deny('ACK_ORIGINAL_DENIED');
    const t=validateWitnessTransition(use.original_transition as Transition,c);
    if(t.kind!=='CONSUME'||!same(t.scope,a.scope)||!same(t.next,a.head)||w.transition_sha256!==pendingHash(t)||!same(w.transition,t))deny('ACK_ORIGINAL_DENIED');
    await cfg.verifyNativeLocked(db,structuredClone(a),phase);checked(a);
    if(p.validUntil<=Date.now())deny('ACK_PROVENANCE_EXPIRED');
    const digest=sha(json(a));
    if(phase==='ISSUE'){
     const changed=await db.query("UPDATE witness_lifecycle_uses SET ack_issuance_sha256=$3 WHERE authority_id=$1 AND lease_id=$2 AND operation_kind='V3' AND state='CONSUMED' AND ack_issuance_sha256 IS NULL RETURNING lease_id",[c.authorityId,a.leaseId,digest]);
     if(changed.rows.length!==1)deny('ACK_ALREADY_ISSUED_OR_UNKNOWN');
    }else if(use.ack_issuance_sha256!==digest)deny('ACK_ISSUANCE_DIVERGED');
    committing=true;await db.query('COMMIT');active=false;committing=false;
    // Primary transaction stays locked until the external burn is durable.
    checked(a);if(p.validUntil<=Date.now())deny('ACK_COMMITTED_UNKNOWN');
    if(phase==='ISSUE'){
     const payload=Buffer.from(json(a)),signature=sign(null,payload,cfg.signer);
     return Buffer.from(json({payload:payload.toString('base64url'),signature:signature.toString('base64url')}));
    }
   }catch(e){if(committing)destroy=true;else if(active)try{await db.query('ROLLBACK')}catch{destroy=true;}throw e;}finally{db.release(destroy);}
  }finally{if(pa)try{await primary.query('ROLLBACK')}catch{pdestroy=true;}primary.release(pdestroy);}
 }
 return Object.freeze({
  async signCommitted(raw:EffectAck){const result=await locked(checked(raw),'ISSUE');if(!result)deny('ACK_SIGNER_DENIED');return result;},
  async verifyForNativeEffect(bytes:Uint8Array,raw:EffectAck){
   const a=checked(raw),b=Buffer.from(bytes);if(b.length<1||b.length>32768)deny('ACK_ENVELOPE_DENIED');
   const env=JSON.parse(b.toString('utf8'));exactKeys(env,['payload','signature']);
   if(typeof env.payload!=='string'||typeof env.signature!=='string'||!b.equals(Buffer.from(json(env))))deny('ACK_ENVELOPE_DENIED');
   const payload=Buffer.from(env.payload,'base64url'),sig=Buffer.from(env.signature,'base64url');
   if(payload.toString('base64url')!==env.payload||sig.toString('base64url')!==env.signature||sig.length!==64||!payload.equals(Buffer.from(json(a)))||!verify(null,payload,pub,sig))deny('ACK_SIGNATURE_DENIED');
   await locked(a,'VERIFY');
  }
 });
}
