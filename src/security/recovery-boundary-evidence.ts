import {assertRecoveryRuntimeClock,type RuntimeClock} from './recovery-runtime-clock.js';
// Verification-only binding for the existing V3 IndependentRecoveryBoundary.
// No ledger, signer, enrollment creation, OS effect or production factory.
import {createHash,createPublicKey,randomBytes,verify,type KeyObject} from 'node:crypto';
import {ProtectedRecoveryWitnessReadback} from './recovery-provider-readback.js';
import {runLegacyObserver,assertOutsideLegacyObserver} from './recovery-legacy-admission.js';
import type {DispatchStoreConnection} from '../agent/postgres-broker-dispatch-authority.js';
import type {Head,Scope,IndependentRecoveryBoundary} from './recovery-authority-contract.js';

const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT',
  'MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'] as const;
export type RecoveryWriter=typeof writers[number];
type WriterFence=Awaited<ReturnType<IndependentRecoveryBoundary['verifyLocked']>>;
const hex=/^[0-9a-f]{64}$/;
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const zero='00000000-0000-0000-0000-000000000000';
const positive=/^[1-9][0-9]{0,18}$/;
const seq=/^(0|[1-9][0-9]{0,18})$/;
function deny(code:string):never{throw Error(code);}
const sha=(v:string|Uint8Array)=>createHash('sha256').update(v).digest('hex');
const canonical=(v:unknown):unknown=>Array.isArray(v)?v.map(canonical):v!==null&&typeof v==='object'?
  Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,canonical(x)])):v;
const json=(v:unknown)=>JSON.stringify(canonical(v));
const exact=(a:unknown,b:unknown)=>json(a)===json(b);
const id=(v:unknown):v is string=>typeof v==='string'&&uuid.test(v)&&v!==zero;
const digest=(v:unknown):v is string=>typeof v==='string'&&hex.test(v);
const integer=(v:unknown,allowZero=false):v is string=>typeof v==='string'&&(allowZero?seq:positive).test(v)&&BigInt(v)<=9223372036854775807n;
const record=(v:unknown):Record<string,unknown>=>v!==null&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,unknown>:deny('RECOVERY_EVIDENCE_FORMAT');
function fields(v:Record<string,unknown>,names:readonly string[]){if(!exact(Object.keys(v).sort(),[...names].sort()))deny('RECOVERY_EVIDENCE_FORMAT');}
export type RecoveryPublicPin=Readonly<{publicKeyPem:string;spkiSha256:string}>;
export type SignedRecoveryProof=Readonly<{payload:string;signature:string}>;
function publicKey(pin:RecoveryPublicPin):KeyObject{
  if(!pin||!digest(pin.spkiSha256)||typeof pin.publicKeyPem!=='string'||!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/.test(pin.publicKeyPem))
    deny('RECOVERY_EVIDENCE_PUBLIC_KEY_REQUIRED');
  const k=createPublicKey(pin.publicKeyPem);
  if(k.asymmetricKeyType!=='ed25519'||sha(k.export({format:'der',type:'spki'}))!==pin.spkiSha256)deny('RECOVERY_EVIDENCE_KEY_PIN_DENIED');
  return k;
}
function signed(raw:SignedRecoveryProof,key:KeyObject):Record<string,unknown>{
  const e=record(raw);fields(e,['payload','signature']);
  if(typeof e.payload!=='string'||e.payload.length>32768||! /^(?:[A-Za-z0-9_-]+)$/.test(e.payload)||typeof e.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(e.signature))return deny('RECOVERY_EVIDENCE_FORMAT');
  const bytes=Buffer.from(e.payload,'base64url'),signature=Buffer.from(e.signature,'base64url');
  if(bytes.toString('base64url')!==e.payload||signature.toString('base64url')!==e.signature||!verify(null,bytes,key,signature))return deny('RECOVERY_EVIDENCE_SIGNATURE_DENIED');
  const p=record(JSON.parse(bytes.toString('utf8')));if(!bytes.equals(Buffer.from(json(p))))return deny('RECOVERY_EVIDENCE_CANONICAL_DENIED');return p;
}
function freshness(p:Record<string,unknown>,now:number,max:number,expiryNow=now){
  if(!Number.isSafeInteger(now)||typeof p.issuedMs!=='number'||typeof p.expiresMs!=='number'||!Number.isSafeInteger(p.issuedMs)||!Number.isSafeInteger(p.expiresMs)||p.issuedMs>now||p.expiresMs<=expiryNow||p.expiresMs-p.issuedMs>5000||p.expiresMs>max)deny('RECOVERY_EVIDENCE_EXPIRED');
  return p.expiresMs;
}
export type RecoveryEvidenceChallenge=Readonly<{domain:'nexowire.lifecycle.boundary-evidence.v1';authorityId:string;storeId:string;scopeSha256:string;head:Head;nonce:string}>;
/** Caller is the protected service, not a request field. The provider must
 * derive directory/current fence from its independently operated stores. */
export function recoveryEvidenceChallenge(scope:Scope,head:Head):RecoveryEvidenceChallenge{
  if(!id(scope.authorityId)||!id(scope.storeId)||!id(scope.ownerAccountId)||!id(scope.deviceId)||!id(scope.installationLineageId)||!id(scope.resourceId)||!id(scope.bootId)||!id(scope.sessionEpoch)||!integer(scope.ownerEpoch)||!integer(scope.generation)||!digest(scope.directoryHead)||!digest(scope.signerSpkiSha256)||!integer(head.sequence,true)||!digest(head.hash))deny('RECOVERY_EVIDENCE_SCOPE_DENIED');
  return Object.freeze({domain:'nexowire.lifecycle.boundary-evidence.v1',authorityId:scope.authorityId,storeId:scope.storeId,scopeSha256:sha(json(scope)),head:Object.freeze({...head}),nonce:randomBytes(32).toString('hex')});
}
export interface RecoveryBoundaryEvidenceConfig {
  authorityId:string;storeId:string;
  directory:RecoveryPublicPin;
  /** Independently provisioned mapping for this boundary, not caller data. */
  directoryId:string;installationId:string;enrollmentId:string;
  witness:ProtectedRecoveryWitnessReadback;
  clock?:RuntimeClock;
  /** Native supervisor can cover multiple participants only when explicitly
   * enrolled for each one; never infer a missing writer from another receipt. */
  participants:Readonly<Record<RecoveryWriter,RecoveryPublicPin>>;
  originalAuthorizationSignerSpkiSha256:string;
  restoreWitnessSpkiSha256:string;recoveryAckSpkiSha256:string;
}
export type AuthenticatedBoundaryEvidence=Readonly<{directory:SignedRecoveryProof;participants:readonly SignedRecoveryProof[]}>;
export type LegacyTerminalKind='HELPER_LEASE'|'CORE_CLAIM'|'TRANSFER_CLAIM';
export type LegacyTerminalChallenge=Readonly<{domain:'nexowire.lifecycle.legacy-terminal-review.v1';authorityId:string;storeId:string;head:Head;kind:LegacyTerminalKind;rowId:string;rowSha256:string;devices:readonly string[];nonce:string}>;
export type LegacyTerminalEvidence=Readonly<{operator:SignedRecoveryProof;observations:readonly SignedRecoveryProof[]}>;
export interface CurrentRecoverySnapshot {
  authorityId:string;storeId:string;state:string;head:Head|null;
  ownerAccountId:string|null;ownerEpoch:string|null;directoryHead:string;expiresMs:number;
}
/** Authenticates V3's existing WriterFence fields. This verifier never admits
 * a recovery request. Only an independently registered provider can supply
 * nonce-bound proof; the protected boundary must additionally authenticate the
 * original authorization bytes and retain live native exclusion through effect.
 * A snapshot MUST be obtained from the actual ProtectedRecoveryWitnessReadback
 * under the common lock, never from an agent-provided object. */
export class ProtectedRecoveryBoundaryEvidence {
  readonly authorityId:string;readonly storeId:string;
  private readonly directory:KeyObject;
  private readonly participantKeys:Readonly<Record<RecoveryWriter,KeyObject>>;
  private readonly originalSigner:string;
  private readonly mapping:Readonly<{directoryId:string;installationId:string;enrollmentId:string}>;
  private readonly witness:ProtectedRecoveryWitnessReadback;
  constructor(c:RecoveryBoundaryEvidenceConfig){
    if(!id(c.authorityId)||!id(c.storeId)||!id(c.directoryId)||!id(c.installationId)||!id(c.enrollmentId)||!(c.witness instanceof ProtectedRecoveryWitnessReadback)||c.witness.authorityId!==c.authorityId||c.witness.storeId!==c.storeId||!digest(c.originalAuthorizationSignerSpkiSha256)||!digest(c.restoreWitnessSpkiSha256)||!digest(c.recoveryAckSpkiSha256))deny('RECOVERY_EVIDENCE_CONFIG_DENIED');
    if(!c.witness.matchesSignerRegistration(c.restoreWitnessSpkiSha256,c.recoveryAckSpkiSha256))deny('RECOVERY_EVIDENCE_WITNESS_PIN_MISMATCH');
    const reserved=[c.directory.spkiSha256,c.originalAuthorizationSignerSpkiSha256,c.restoreWitnessSpkiSha256,c.recoveryAckSpkiSha256];
    if(new Set(reserved).size!==reserved.length||!exact(Object.keys(c.participants).sort(),[...writers].sort()))deny('RECOVERY_EVIDENCE_SIGNER_SEPARATION_DENIED');
    this.directory=publicKey(c.directory);this.originalSigner=c.originalAuthorizationSignerSpkiSha256;
    this.mapping=Object.freeze({directoryId:c.directoryId,installationId:c.installationId,enrollmentId:c.enrollmentId});this.witness=c.witness;if(c.clock!==undefined){assertRecoveryRuntimeClock(c.clock);c.witness.bindRuntimeClock(c.clock);}
    const keys={} as Record<RecoveryWriter,KeyObject>;
    for(const name of writers){const pin=c.participants[name];
      // OWNER_DIRECTORY is the only participant permitted to use its own
      // independent directory signer. Other domains cannot sign as it.
      if(name==='OWNER_DIRECTORY'?pin.spkiSha256!==c.directory.spkiSha256:reserved.includes(pin.spkiSha256))deny('RECOVERY_EVIDENCE_SIGNER_SEPARATION_DENIED');
      keys[name]=publicKey(pin);
    }
    this.participantKeys=Object.freeze(keys);this.authorityId=c.authorityId;this.storeId=c.storeId;
  }
  /** Source adapter for the existing verifyLocked contract. The caller owns
   * the transaction and keeps it through prepare/append/commit. No callback
   * receives that DB connection. Signed proof source is read-only; it cannot
   * authorize an effect, and the real witness is re-read after observation. */
  async verifyLocked(db:DispatchStoreConnection,scope:Scope,head:Head,
    readProof:(challenge:RecoveryEvidenceChallenge,signal:AbortSignal)=>Promise<AuthenticatedBoundaryEvidence>):Promise<WriterFence>{
    assertOutsideLegacyObserver();
    scope=Object.freeze({...scope});head=Object.freeze({...head});
    const clock=this.witness.runtimeClock(),start=clock.sample();const challenge=recoveryEvidenceChallenge(scope,head);
    if(scope.authorityId!==this.authorityId||scope.storeId!==this.storeId||scope.signerSpkiSha256!==this.originalSigner||!Number.isSafeInteger(scope.deadlineMs)||scope.deadlineMs<=start.wallMs||scope.deadlineMs-start.wallMs>30000)deny('RECOVERY_EVIDENCE_SCOPE_DENIED');
    const local=(await db.query('SELECT * FROM helper_selection.lock_recovery_anchor($1)',[this.authorityId])).rows;
    if(local.length!==1||local[0]?.lifecycle_store_id!==this.storeId||String(local[0]?.lifecycle_sequence)!==head.sequence||local[0]?.lifecycle_head!==head.hash)deny('RECOVERY_EVIDENCE_LOCAL_HEAD_DENIED');
    const current=await this.witness.current();this.assertCurrent(scope,head,current,clock.checked(start).expiryNow);
    const proof=await runLegacyObserver(signal=>readProof(challenge,signal),3000);
    const after=await this.witness.current();
    if(after.transitionSha256!==current.transitionSha256)deny('RECOVERY_EVIDENCE_WITNESS_DIVERGED');
    const time=clock.checked(start);const result=this.verifyLockedEvidence(scope,head,challenge,after,proof,time.now,time.expiryNow);
    if(result.expiresMs<=clock.checked(start).expiryNow)deny('RECOVERY_EVIDENCE_EXPIRED');return result;
  }
  private assertCurrent(scope:Scope,head:Head,current:CurrentRecoverySnapshot,now:number){
    if(current.authorityId!==this.authorityId||current.storeId!==this.storeId||current.state!=='COMMITTED'||!exact(current.head,head)||current.ownerAccountId!==scope.ownerAccountId||current.ownerEpoch!==scope.ownerEpoch||current.directoryHead!==scope.directoryHead||!Number.isSafeInteger(current.expiresMs)||current.expiresMs<=now)deny('RECOVERY_EVIDENCE_WITNESS_DIVERGED');
  }
  private verifyLockedEvidence(scope:Scope,head:Head,challenge:RecoveryEvidenceChallenge,current:CurrentRecoverySnapshot,proof:AuthenticatedBoundaryEvidence,now:number,expiryNow=now):WriterFence{
    if(scope.authorityId!==this.authorityId||scope.storeId!==this.storeId||scope.signerSpkiSha256!==this.originalSigner||challenge.domain!=='nexowire.lifecycle.boundary-evidence.v1'||challenge.authorityId!==this.authorityId||challenge.storeId!==this.storeId||challenge.scopeSha256!==sha(json(scope))||!exact(challenge.head,head)||!digest(challenge.nonce)||!integer(head.sequence,true)||!digest(head.hash)||!Number.isSafeInteger(scope.deadlineMs)||scope.deadlineMs<=expiryNow||scope.deadlineMs-now>30000)deny('RECOVERY_EVIDENCE_SCOPE_DENIED');
    this.assertCurrent(scope,head,current,expiryNow);
    const requestSha256=sha(json(challenge)),d=signed(proof.directory,this.directory);
    fields(d,['domain','requestSha256','nonce','authorityId','storeId','scopeSha256','directoryId','directoryGeneration','restoreEpoch','registrationSha256','ownerAccountId','ownerEpoch','directoryHead','deviceId','installationId','installationLineageId','enrollmentId','resourceId','bootId','sessionEpoch','generation','originalSignerSpkiSha256','state','issuedMs','expiresMs']);
    const same=(p:Record<string,unknown>)=>p.requestSha256===requestSha256&&p.nonce===challenge.nonce&&p.authorityId===this.authorityId&&p.storeId===this.storeId&&p.scopeSha256===challenge.scopeSha256;
    if(d.domain!=='nexowire.lifecycle.owner-directory.v1'||!same(d)||d.state!=='ACTIVE'||d.directoryId!==this.mapping.directoryId||!integer(d.directoryGeneration)||!id(d.restoreEpoch)||!digest(d.registrationSha256)||d.installationId!==this.mapping.installationId||d.enrollmentId!==this.mapping.enrollmentId||d.ownerAccountId!==scope.ownerAccountId||d.ownerEpoch!==scope.ownerEpoch||d.directoryHead!==scope.directoryHead||d.deviceId!==scope.deviceId||d.installationLineageId!==scope.installationLineageId||d.resourceId!==scope.resourceId||d.bootId!==scope.bootId||d.sessionEpoch!==scope.sessionEpoch||d.generation!==scope.generation||d.originalSignerSpkiSha256!==this.originalSigner)deny('RECOVERY_EVIDENCE_DIRECTORY_DENIED');
    let expires=freshness(d,now,scope.deadlineMs,expiryNow);expires=Math.min(expires,current.expiresMs);
    if(!Array.isArray(proof.participants)||proof.participants.length!==writers.length)deny('RECOVERY_EVIDENCE_PARTICIPANTS_INCOMPLETE');
    const seen=new Set<RecoveryWriter>(),participants:WriterFence['participants'][number][]=[];
    let nativeFenceSha256:string|undefined;
    for(const envelope of proof.participants){
      // Untrusted writer name selects ONLY a pre-enrolled key; its signed
      // payload is then verified and exact writer identity checked again.
      if(typeof envelope?.payload!=='string'||envelope.payload.length>32768)deny('RECOVERY_EVIDENCE_FORMAT');
      const hint=record(JSON.parse(Buffer.from(envelope.payload,'base64url').toString('utf8'))).writer;
      if(typeof hint!=='string'||!writers.includes(hint as RecoveryWriter)||seen.has(hint as RecoveryWriter))deny('RECOVERY_EVIDENCE_PARTICIPANTS_INCOMPLETE');
      const writer=hint as RecoveryWriter,p=signed(envelope,this.participantKeys[writer]);
      fields(p,['domain','requestSha256','nonce','authorityId','storeId','scopeSha256','writer','state','head','directoryHead','nativeFenceSha256','evidenceSha256','issuedMs','expiresMs']);
      if(p.domain!=='nexowire.lifecycle.writer-fence.v1'||!same(p)||p.writer!==writer||(p.state!=='FENCED'&&p.state!=='DRAINED')||!exact(p.head,head)||p.directoryHead!==scope.directoryHead||!digest(p.nativeFenceSha256)||!digest(p.evidenceSha256)||nativeFenceSha256!==undefined&&nativeFenceSha256!==p.nativeFenceSha256)deny('RECOVERY_EVIDENCE_WRITER_DENIED');
      nativeFenceSha256=p.nativeFenceSha256 as string;expires=Math.min(expires,freshness(p,now,scope.deadlineMs,expiryNow));seen.add(writer);
      participants.push(Object.freeze({writer,state:p.state as 'FENCED'|'DRAINED',evidenceSha256:p.evidenceSha256 as string}));
    }
    if(!nativeFenceSha256||seen.size!==writers.length) return deny('RECOVERY_EVIDENCE_PARTICIPANTS_INCOMPLETE');
    return Object.freeze({authorityId:this.authorityId,storeId:this.storeId,deviceId:scope.deviceId,installationLineageId:scope.installationLineageId,resourceId:scope.resourceId,bootId:scope.bootId,generation:scope.generation,directoryHead:scope.directoryHead,head:Object.freeze({...head}),nativeFenceSha256,expiresMs:expires,participants:Object.freeze(participants)});
  }
  /** Review-only contaminated anchored legacy terminal proof. Read the
   * original row under the SAME authority lock; never manufacture a RECOVERY
   * row, unanchor, alter a lease/claim, release an effect, or mint an ACK.
   * V3 has no legacy terminal transition codec/SQL CAS. Even a matching
   * signed proof is therefore a status receipt, not release authorization. */
  async reviewAnchoredLegacyTerminal(db:DispatchStoreConnection,kind:LegacyTerminalKind,rowId:string,
    readProof:(challenge:LegacyTerminalChallenge,signal:AbortSignal)=>Promise<LegacyTerminalEvidence>):Promise<'TERMINAL_EVIDENCE_MATCHED_MUTATION_UNAVAILABLE'>{
    assertOutsideLegacyObserver();
    if(!id(rowId)||!['HELPER_LEASE','CORE_CLAIM','TRANSFER_CLAIM'].includes(kind))deny('LEGACY_TERMINAL_SCOPE_DENIED');
    const local=(await db.query('SELECT * FROM helper_selection.lock_recovery_anchor($1)',[this.authorityId])).rows;
    const row=local[0];if(local.length!==1||!row||row.lifecycle_store_id!==this.storeId||!integer(String(row.lifecycle_sequence),true)||!digest(row.lifecycle_head))deny('LEGACY_TERMINAL_ANCHOR_DENIED');
    const head:Head=Object.freeze({sequence:String(row.lifecycle_sequence),hash:row.lifecycle_head as string});
    const clock=this.witness.runtimeClock(),start=clock.sample();const current=await this.witness.current();
    const frozen=(v:CurrentRecoverySnapshot)=>v.authorityId===this.authorityId&&v.storeId===this.storeId&&v.state==='FROZEN'&&exact(v.head,head)&&id(v.ownerAccountId)&&integer(v.ownerEpoch)&&digest(v.directoryHead)&&Number.isSafeInteger(v.expiresMs)&&v.expiresMs>clock.checked(start).expiryNow;
    if(!frozen(current))deny('LEGACY_TERMINAL_FROZEN_WITNESS_REQUIRED');
    const readRow=async()=>{
      // Text representation avoids JSONB driver rounding bigint values.
      // These are fixed statements; no user-controlled table or column name.
      const query=kind==='HELPER_LEASE'?"SELECT row_to_json(l)::text AS original,l.device_id,l.kind,l.state FROM helper_selection.leases l WHERE l.authority_id=$1 AND l.id=$2 AND l.kind IN ('RUNTIME','DEPLOYMENT')":
        kind==='CORE_CLAIM'?"SELECT row_to_json(c)::text AS original,c.device_id,c.state FROM core_dispatch.claims c WHERE c.authority_id=$1 AND c.request_id=$2":
        "SELECT row_to_json(c)::text AS original,row_to_json(j)::text AS original_job,c.state,j.source_device_id,j.target_device_id FROM transfer_authority.claims c JOIN transfer_authority.jobs j ON j.id=c.job_id WHERE j.authority_id=$1 AND c.request_id=$2";
      const rows=(await db.query(query,[this.authorityId,rowId])).rows,r=rows[0];
      if(rows.length!==1||!r||typeof r.original!=='string'||r.original.length>32768) return deny('LEGACY_TERMINAL_ORIGINAL_MISSING');
      let devices:string[],required:RecoveryWriter[],body:unknown;
      if(kind==='TRANSFER_CLAIM'){
        if(!id(r.source_device_id)||!id(r.target_device_id)||r.source_device_id===r.target_device_id||typeof r.original_job!=='string'||r.original_job.length>32768||!['ACTIVE','SETTLED','UNKNOWN','SEALED'].includes(String(r.state)))return deny('LEGACY_TERMINAL_ORIGINAL_DENIED');
        devices=[r.source_device_id,r.target_device_id];required=['TRANSFER_SOURCE','TRANSFER_TARGET'];body=[r.original,r.original_job];
      }else{
        if(!id(r.device_id)||!(kind==='HELPER_LEASE'?['ACTIVE','COMMITTED']:['RESERVED','COMMITTED']).includes(String(r.state)))return deny('LEGACY_TERMINAL_ORIGINAL_DENIED');
        if(kind==='HELPER_LEASE'&&r.kind!=='RUNTIME'&&r.kind!=='DEPLOYMENT')return deny('LEGACY_TERMINAL_ORIGINAL_DENIED');
        devices=[r.device_id];required=[kind==='CORE_CLAIM'?'CORE_WRITER':r.kind==='RUNTIME'?'HELPER_RUNTIME':'HELPER_DEPLOYMENT'];body=[r.original];
      }
      return {devices,required,rowSha256:sha(json(['nexowire.lifecycle.legacy-original.v1',kind,rowId,body]))};
    };
    const original=await readRow(),challenge:LegacyTerminalChallenge=Object.freeze({domain:'nexowire.lifecycle.legacy-terminal-review.v1',authorityId:this.authorityId,storeId:this.storeId,head,kind,rowId,rowSha256:original.rowSha256,devices:Object.freeze([...original.devices]),nonce:randomBytes(32).toString('hex')});
    const proof=await runLegacyObserver(signal=>readProof(challenge,signal),3000);
    if(!exact(original,await readRow()))deny('LEGACY_TERMINAL_ORIGINAL_DIVERGED');
    const after=await this.witness.current();
    if(!frozen(after)||after.ownerAccountId!==current.ownerAccountId||after.ownerEpoch!==current.ownerEpoch||after.directoryHead!==current.directoryHead||after.transitionSha256!==current.transitionSha256)deny('LEGACY_TERMINAL_WITNESS_DIVERGED');
    const {now,expiryNow}=clock.checked(start),requestSha256=sha(json(challenge)),max=after.expiresMs;
    const common=(p:Record<string,unknown>)=>p.requestSha256===requestSha256&&p.nonce===challenge.nonce&&p.authorityId===this.authorityId&&p.storeId===this.storeId&&p.rowSha256===original.rowSha256&&p.ownerAccountId===after.ownerAccountId&&p.ownerEpoch===after.ownerEpoch&&p.directoryHead===after.directoryHead;
    const operator=signed(proof.operator,this.directory);
    fields(operator,['domain','requestSha256','nonce','authorityId','storeId','rowSha256','directoryId','ownerAccountId','ownerEpoch','directoryHead','decision','issuedMs','expiresMs']);
    if(operator.domain!=='nexowire.lifecycle.legacy-terminal.operator.v1'||!common(operator)||operator.directoryId!==this.mapping.directoryId||operator.decision!=='TERMINAL_STATUS_ONLY')deny('LEGACY_TERMINAL_OPERATOR_DENIED');
    freshness(operator,now,max,expiryNow);
    if(!Array.isArray(proof.observations)||proof.observations.length!==original.required.length)deny('LEGACY_TERMINAL_OBSERVERS_INCOMPLETE');
    const seen=new Set<RecoveryWriter>();let outcome:string|undefined;
    for(const envelope of proof.observations){
      if(typeof envelope?.payload!=='string'||envelope.payload.length>32768)deny('RECOVERY_EVIDENCE_FORMAT');
      const hint=record(JSON.parse(Buffer.from(envelope.payload,'base64url').toString('utf8'))).writer;
      if(typeof hint!=='string'||!original.required.includes(hint as RecoveryWriter)||seen.has(hint as RecoveryWriter))deny('LEGACY_TERMINAL_OBSERVERS_INCOMPLETE');
      const writer=hint as RecoveryWriter,p=signed(envelope,this.participantKeys[writer]);
      fields(p,['domain','requestSha256','nonce','authorityId','storeId','rowSha256','ownerAccountId','ownerEpoch','directoryHead','writer','permanentlyFenced','outcome','evidenceSha256','issuedMs','expiresMs']);
      if(p.domain!=='nexowire.lifecycle.legacy-terminal.observation.v1'||!common(p)||p.writer!==writer||p.permanentlyFenced!==true||(p.outcome!=='APPLIED'&&p.outcome!=='NO_EFFECT')||!digest(p.evidenceSha256)||(outcome!==undefined&&outcome!==p.outcome))deny('LEGACY_TERMINAL_OBSERVATION_DENIED');
      freshness(p,now,max,expiryNow);outcome=p.outcome;seen.add(writer);
    }
    if(seen.size!==original.required.length)deny('LEGACY_TERMINAL_OBSERVERS_INCOMPLETE');
    return 'TERMINAL_EVIDENCE_MATCHED_MUTATION_UNAVAILABLE';
  }

}
