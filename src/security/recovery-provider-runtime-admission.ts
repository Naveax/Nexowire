// Prepared authenticated provider integration. No issuer, mutation, listener,
// migration, effect, release, or activation entrypoint. The service-side API
// and independent custody/persistence require separate operator acceptance.
import {createHash,createPublicKey,randomBytes,verify,X509Certificate,type KeyObject} from 'node:crypto';
import {request} from 'node:https';
import {checkServerIdentity} from 'node:tls';
import {validateRecoveryRuntimeFreshness,resolveRecoveryRuntimeClock,type RuntimeClock,type RecoveryPreciseClockConfig} from './recovery-runtime-clock.js';
import {Readable,Writable} from 'node:stream';
import {verifyInstallerOrdinaryIntent,type InstallerOriginalBinding,type InstallerEnrolledOriginal} from './installer-ordinary-intent.js';
import type {Head,Scope,EffectAck,Transition,IndependentRecoveryBoundary} from './recovery-authority-contract.js';
import type {DispatchStoreConnection,DispatchStorePool} from '../agent/postgres-broker-dispatch-authority.js';
import {ProtectedRecoveryWitnessReadback,createRecoveryCommitReadback} from './recovery-provider-readback.js';
import {ProtectedRecoveryBoundaryEvidence,type RecoveryBoundaryEvidenceConfig,type RecoveryEvidenceChallenge,type SignedRecoveryProof} from './recovery-boundary-evidence.js';
import {assertOutsideLegacyObserver} from './recovery-legacy-admission.js';
import type {ProtectedTransferServicesStartup} from './protected-transfer-services-startup.js';
import type {InstallerObserverCorrespondenceInput} from './installer-observer-correspondence.js';
import type {ApprovedHelperRollbackReview,HelperRollbackGuardConfig} from './protected-helper-rollback-guard.js';

const sha=(v:string|Uint8Array)=>createHash('sha256').update(v).digest('hex');
const hex=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v)&&v!=='00000000-0000-0000-0000-000000000000';
const sequence=(v:unknown):v is string=>typeof v==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(v)&&BigInt(v)<=9223372036854775807n;
const positive=(v:unknown):v is string=>sequence(v)&&v!=='0';
const deny=(reason:string):never=>{throw Error('RECOVERY_RUNTIME_'+reason);};
const parse=(v:string):unknown=>{try{return JSON.parse(v) as unknown;}catch{return deny('FORMAT_DENIED');}};
const object=(v:unknown):Record<string,unknown>=>v!==null&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,unknown>:deny('FORMAT_DENIED');
const fields=(v:Record<string,unknown>,k:readonly string[])=>{if(Object.keys(v).length!==k.length||!k.every(x=>Object.hasOwn(v,x)))deny('FORMAT_DENIED');};
function sorted(v:unknown):unknown{return Array.isArray(v)?v.map(sorted):v!==null&&typeof v==='object'?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,sorted(x)])):v;}
const json=(v:unknown)=>JSON.stringify(sorted(v));
const same=(a:unknown,b:unknown)=>json(a)===json(b);
const digest=(v:unknown)=>sha(json(v));
export {validateRecoveryRuntimeFreshness,checkRecoveryClockContinuity,createRecoveryRuntimeClock} from './recovery-runtime-clock.js';
export type {RecoveryClockSample,RecoveryPreciseClockConfig} from './recovery-runtime-clock.js';
const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'] as const;
type Writer=typeof writers[number];
// These products require their own native/PG authority, not R9 generic effect.
const operationSpecificWriters=['CORE_WRITER','HELPER_RUNTIME','HELPER_DEPLOYMENT','TRANSFER_SOURCE','TRANSFER_TARGET','SCHEDULER_FORWARD','SCHEDULER_RELEASE'] as const;
export type OperationSpecificReviewWriter=typeof operationSpecificWriters[number];
export type OperationParticipantReviewIdentity=Readonly<{
  registration:RecoveryRuntimeRegistration;tenantId:string;principalSha256:string;participantSignerSpkiSha256:string;
}>;
const scopeIds=['authorityId','storeId','ownerAccountId','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','authorizationId','attemptId','requestId'] as const;
const scopeHashes=['directoryHead','transactionSha256','challenge','requestSha256','bindingSha256','signerSpkiSha256'] as const;
const signedScopeFields=[...scopeIds,...scopeHashes,'ownerEpoch','generation','purpose','deadlineMs'];
const registrationIds=['directoryId','restoreEpoch','installationId','enrollmentId','grantOwnerId','deviceEpoch'] as const;
const registeredScopeFields=['authorityId','storeId','ownerAccountId','ownerEpoch','directoryHead','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','generation'] as const;
export type RecoveryRuntimeRegistration=Readonly<Pick<Scope,typeof registeredScopeFields[number]>&{directoryId:string;directoryGeneration:string;restoreEpoch:string;registrationSha256:string;installationId:string;enrollmentId:string;grantOwnerId:string;deviceEpoch:string}>;
export type PublicSigner=Readonly<{publicKeyPem:string;spkiSha256:string}>;
export type RecoveryProviderEndpoint=Readonly<PublicSigner&{endpoint:string;caPem:string;clientCertificatePem:string;clientKeyPem:string;serverSpkiSha256:string;timeoutMs?:number}>;
export type OrdinaryWriterOperation=Readonly<{writer:Writer;operationId:string;operationNonce:string;intentSha256:string;head:Head}>;
export type OrdinaryWriterSettlement=Readonly<{reservationSha256:string;outcome:'APPLIED'|'NO_EFFECT';terminalEvidenceSha256:string}>;
/** Independently enrolled rollback context, never a consent, grant or
 * archive proof. Provider and native owner must independently verify it. */
export type InstallerRollbackEnrollment=Readonly<{
 /** Full independently enrolled CONSUMED forward record; digest and session must match it. */
 forwardRecord:Readonly<Record<string,unknown>>;
 forwardConsumptionSha256:string;forwardTerminalEvidenceSha256:string;
 forwardSessionBinding:string;currentLedgerEvidenceSha256:string;heldArtifactsSha256:string;
}&({phase:'CONSUME'}|{phase:'SETTLE';rollbackConsumptionSha256:string;rollbackSessionBinding:string;
 rollbackOutcome:'APPLIED'|'NO_EFFECT';rollbackTerminalEvidenceSha256:string})>;
const rollbackPurpose='INSTALLER_SAME_ATTEMPT_ROLLBACK';
const nonzero=(v:unknown):v is string=>hex(v)&&v!=='0'.repeat(64);
/** Independently provisioned existing observer and accepted baseline. Never a request field. */
export type InstallerObserverEnrollment=Readonly<{observer:PublicSigner;approved:ApprovedHelperRollbackReview}>;
export interface RecoveryRuntimeProviderConfig {
  installerObserver?:InstallerObserverEnrollment;
  registration:RecoveryRuntimeRegistration;
  /** Protected, pinned native UTC source required on Windows. */
  preciseClock?:RecoveryPreciseClockConfig;
  sharedClock?:RuntimeClock;
  evidence:RecoveryBoundaryEvidenceConfig;
  originalSigner:PublicSigner;
  directory:RecoveryProviderEndpoint;
  participants:Readonly<Record<Writer,RecoveryProviderEndpoint>>;
  ack:RecoveryProviderEndpoint;
  ackRegistration:Readonly<{serviceIdentity:string;registrationReceiptSha256:string;custodyReceiptSha256:string}>;
  // Explicit independently enrolled configuration; never inferred from owner/device IDs.
  durableOperations?:Readonly<{tenantId:string;fileIdentitySha256:string;writer:RecoveryProviderEndpoint;issuance:RecoveryProviderEndpoint;supervisorStatusPipe?:ProtectedSupervisorStatusPipe;historicalSupervisorStatusPipe?:ProtectedSupervisorStatusPipe;ordinaryEffect?:Readonly<{consentKey:PublicSigner;signerKey:PublicSigner;installerIntent?:Readonly<{binding:InstallerOriginalBinding;original:InstallerEnrolledOriginal}>;installerRollback?:InstallerRollbackEnrollment}>}>;
}
function publicKey(p:PublicSigner):KeyObject{
  if(!p||!hex(p.spkiSha256)||typeof p.publicKeyPem!=='string'||!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/.test(p.publicKeyPem))return deny('PUBLIC_PIN_DENIED');
  const k=createPublicKey(p.publicKeyPem);if(k.type!=='public'||k.asymmetricKeyType!=='ed25519'||sha(k.export({type:'spki',format:'der'}))!==p.spkiSha256)return deny('PUBLIC_PIN_DENIED');return k;
}
function verifiedEnvelope(raw:unknown,key:KeyObject){
  const env=object(raw);fields(env,['payload','signature']);
  if(typeof env.payload!=='string'||env.payload.length>32768||!/^[A-Za-z0-9_-]+$/.test(env.payload)||typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))return deny('SIGNATURE_DENIED');
  const bytes=Buffer.from(env.payload,'base64url'),sig=Buffer.from(env.signature,'base64url');
  if(bytes.toString('base64url')!==env.payload||sig.toString('base64url')!==env.signature||sig.length!==64||!verify(null,bytes,key,sig))return deny('SIGNATURE_DENIED');
  const p=object(parse(bytes.toString('utf8')));if(!bytes.equals(Buffer.from(json(p))))return deny('CANONICAL_DENIED');
  return {value:p,envelope:Object.freeze({payload:env.payload,signature:env.signature})};
}

/** Private inherited process streams supplied only by the protected
 * composition. This is a bounded exact RPC transport, NOT process attestation,
 * an effect executor, or a public IPC listener. The parent owns the exact
 * enrolled supervisor, device TLS principal and fixed provider endpoint. */
// Module-private delivery capability: callers cannot supply ACK digests or
// use a public ACK endpoint. Only the strict R9 verifier invokes this symbol.
const pipePurpose=new WeakMap<ProtectedSupervisorStatusPipe,'ordinary'|'rollback-consume'|'rollback-settle'>();
const verifiedDelivery=new WeakMap<ProtectedSupervisorStatusPipe,(requestSha256:string,receiptSha256:string,assertFresh:()=>void,remainingMs:number,signal?:AbortSignal)=>Promise<void>>();
export class ProtectedSupervisorStatusPipe{
  #used=false;#failed=false;#final=false;
  #pendingDelivery?:Readonly<{requestSha256:string;receiptSha256:string}>;
  #abortCleanup?:()=>void;
  #lost=()=>this.invalidate();
  readonly #input:Readable;readonly #output:Writable;
  constructor(input:Readable,output:Writable,purpose:'ordinary'|'rollback-consume'|'rollback-settle'='ordinary'){
    if(!(input instanceof Readable)||!(output instanceof Writable)||input.destroyed||output.destroyed)throw Error('RECOVERY_RUNTIME_SUPERVISOR_PIPE_REQUIRED');
    this.#input=input;this.#output=output;input.pause();
    // Monitor the whole session, including the gap between RPCs and after ACK.
    input.on('error',this.#lost);input.once('end',this.#lost);input.once('close',this.#lost);
    output.on('error',this.#lost);output.once('finish',this.#lost);output.once('close',this.#lost);
    if(!['ordinary','rollback-consume','rollback-settle'].includes(purpose))deny('SUPERVISOR_PIPE_PURPOSE_DENIED');
    pipePurpose.set(this,purpose);
    verifiedDelivery.set(this,(...args)=>this.#acknowledge(...args));
  }
  invalidate(){if(this.#failed)return;this.#failed=true;this.#pendingDelivery=undefined;this.#abortCleanup?.();this.#input.destroy();this.#output.destroy();}
  #live(){return !this.#failed&&!this.#input.destroyed&&!this.#input.readableEnded&&!this.#output.destroyed&&!this.#output.writableEnded;}
  async exchange(raw:Buffer,timeout:number,signal?:AbortSignal):Promise<Buffer>{
    if(this.#used||this.#final||this.#pendingDelivery||!this.#live()||raw.length<1||raw.length>32768||
      raw.includes(10)||!Number.isSafeInteger(timeout)||timeout<100||timeout>2500)return deny('SUPERVISOR_PIPE_DENIED');
    signal?.throwIfAborted();
    const q=object(parse(raw.toString('utf8')));
    if(!raw.equals(Buffer.from(json(q)))||q.domain!=='nexowire.lifecycle.ordinary-writer.provider.v1'||
      !(pipePurpose.get(this)==='rollback-consume'?q.action==='CONSUME_INSTALLER_ROLLBACK':pipePurpose.get(this)==='rollback-settle'?q.action==='SETTLE_INSTALLER_ROLLBACK':['RESERVE_ORDINARY_WRITER','SETTLE_ORDINARY_WRITER','ISSUE_ORDINARY_EFFECT','CONSUME_ORDINARY_EFFECT','SETTLE_HISTORICAL_ORDINARY_WRITER'].includes(String(q.action))))return deny('SUPERVISOR_PIPE_DENIED');
    fields(q,['domain','action','authorityId','storeId','nonce','payload']);
    this.#used=true;
    try{const reply=await new Promise<Buffer>((resolve,reject)=>{
      let done=false,buf=Buffer.alloc(0),timer:ReturnType<typeof setTimeout>|undefined;
      const finish=(error?:string,result?:Buffer)=>{
        if(done)return;done=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);
        this.#input.pause();this.#input.off('data',data);this.#input.off('error',lost);this.#input.off('end',lost);this.#input.off('close',lost);this.#output.off('error',lost);this.#output.off('close',lost);
        if(error){this.invalidate();reject(Error('RECOVERY_RUNTIME_SUPERVISOR_'+error));}
        else resolve(result!);
      };
      const abort=()=>finish('CANCELLED'),lost=()=>finish('UNKNOWN');
      const data=(chunk:Buffer|string)=>{
        const b=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);
        if(buf.length+b.length>32769){finish('SIZE_DENIED');return;}
        buf=Buffer.concat([buf,b]);const n=buf.indexOf(10);if(n<0)return;
        if(n!==buf.length-1||n===0){finish('FORMAT_DENIED');return;}
        finish(undefined,buf.subarray(0,n));
      };
      signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted){abort();return;}
      this.#input.on('data',data);this.#input.once('error',lost);this.#input.once('end',lost);this.#input.once('close',lost);
      this.#output.once('error',lost);this.#output.once('close',lost);
      timer=setTimeout(()=>finish('TIMEOUT'),timeout);
      this.#input.resume();
      try{this.#output.write(Buffer.concat([raw,Buffer.from([10])]),e=>{if(e)lost();});}catch{lost();}
    });
    if(!this.#live())return deny('SUPERVISOR_PIPE_UNKNOWN');
    if(q.action==='SETTLE_INSTALLER_ROLLBACK')this.#final=true;
    if(q.action==='CONSUME_ORDINARY_EFFECT'||q.action==='CONSUME_INSTALLER_ROLLBACK')this.#pendingDelivery=Object.freeze({requestSha256:sha(raw),receiptSha256:sha(reply)});
    return reply;
    }catch(error){this.invalidate();throw error;}finally{this.#used=false;}
  }
  /** ACK is delivery only; no response, no TAKE, no cached grant. Exact
   * byte digests are captured inside the live exchange, never caller input. */
  async #acknowledge(requestSha256:string,receiptSha256:string,assertFresh:()=>void,remainingMs:number,signal?:AbortSignal):Promise<void>{
    const pending=this.#pendingDelivery;
    if(!pending||this.#used||this.#final||!this.#live()||pending.requestSha256!==requestSha256||pending.receiptSha256!==receiptSha256){this.invalidate();return deny('SUPERVISOR_DELIVERY_DENIED');}
    this.#pendingDelivery=undefined;this.#final=true;this.#used=true;
    try{
      signal?.throwIfAborted();assertFresh();
      if(!Number.isFinite(remainingMs)||remainingMs<=0)return deny('SUPERVISOR_DELIVERY_EXPIRED');
      // Keep cancellation active for the rest of this session, including
      // after the write completes. Host independently checks live custody.
      const cancel=()=>this.invalidate();signal?.addEventListener('abort',cancel,{once:true});
      this.#abortCleanup=()=>signal?.removeEventListener('abort',cancel);
      const raw=Buffer.from(json({domain:'nexowire.native-supervisor.effect-pipe.v1',command:'ACK_CONSUMPTION',...pending})+'\n');
      await new Promise<void>((resolve,reject)=>{
        let done=false;let timer:ReturnType<typeof setTimeout>|undefined;
        const finish=(error?:string)=>{if(done)return;done=true;clearTimeout(timer);signal?.removeEventListener('abort',aborted);this.#input.off('end',lost);this.#input.off('close',lost);this.#output.off('close',lost);this.#output.off('error',lost);if(error)reject(Error('RECOVERY_RUNTIME_SUPERVISOR_'+error));else resolve();};
        const lost=()=>finish('DELIVERY_UNKNOWN'),aborted=()=>finish('CANCELLED');
        signal?.addEventListener('abort',aborted,{once:true});this.#input.once('end',lost);this.#input.once('close',lost);this.#output.once('close',lost);this.#output.once('error',lost);
        timer=setTimeout(()=>finish('DELIVERY_TIMEOUT'),Math.min(2500,Math.ceil(remainingMs)));
        if(signal?.aborted||!this.#live()){lost();return;}
        try{this.#output.write(raw,e=>{if(e)lost();else finish();});}catch{lost();}
      });
      assertFresh();signal?.throwIfAborted();if(!this.#live())return deny('SUPERVISOR_DELIVERY_UNKNOWN');
      // The host sends no ACK-of-ACK. This means bytes written, not host
      // acceptance. Keep the input flowing to detect EOF/unsolicited frames.
      this.#input.on('data',this.#lost);this.#input.resume();
    }catch(error){this.invalidate();throw error;}finally{this.#used=false;}
  }
}

// A remote signer is a pinned transport, never a locally supplied signing
// callback. This transport accepts only bounded request-bound signed replies.
function channel(config:RecoveryProviderEndpoint,path:string,domain:string,r:Pick<RecoveryRuntimeRegistration,'authorityId'|'storeId'>,clock:RuntimeClock,wire:'payload'|'reboot-admin'='payload',supervisor?:ProtectedSupervisorStatusPipe){
  const c=Object.freeze({...config}),key=publicKey(c),url=new URL(c.endpoint),timeout=c.timeoutMs??2200;
  if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||url.pathname!==path||!hex(c.serverSpkiSha256)||c.serverSpkiSha256===c.spkiSha256||!Number.isSafeInteger(timeout)||timeout<100||timeout>2500||!c.caPem?.includes('BEGIN CERTIFICATE')||!c.clientCertificatePem?.includes('BEGIN CERTIFICATE')||!c.clientKeyPem?.includes('PRIVATE KEY-----'))deny('ENDPOINT_DENIED');
  return async(action:string,payload:unknown,signal?:AbortSignal,authenticatedNonce?:string)=>{
    signal?.throwIfAborted();
    if(authenticatedNonce!==undefined&&(wire!=='reboot-admin'||action!=='REGISTER_REBOOT_RECOVERY'||!hex(authenticatedNonce)||authenticatedNonce==='0'.repeat(64)))deny('REBOOT_ENROLLMENT_NONCE_DENIED');
    const base={domain,action,authorityId:r.authorityId,storeId:r.storeId,nonce:authenticatedNonce??randomBytes(32).toString('hex')};
    const req=wire==='payload'?{...base,payload}:(()=>{
      const p=object(payload);
      if(path!=='/v1/directory/devices'||domain!=='nexowire.owner-directory.device-set.v1')return deny('REBOOT_ADMIN_ROUTE_DENIED');
      if(action==='REGISTER_REBOOT_RECOVERY'){fields(p,authenticatedNonce===undefined?['decision']:['decision','enrollmentDecision']);return {...base,...p};}
      if(action==='READ_REBOOT_RECOVERY'){fields(p,['deviceId','reservationSha256']);return {...base,deviceId:p.deviceId,reservationSha256:p.reservationSha256};}
      return deny('REBOOT_ADMIN_ACTION_DENIED');
    })();
    const raw=Buffer.from(json(req));if(raw.length>32768)deny('SIZE_DENIED');const clockStart=clock.sample(),started=process.hrtime.bigint();
    const body=supervisor?await supervisor.exchange(raw,timeout,signal):await new Promise<Buffer>((resolve,reject)=>{
      let http:ReturnType<typeof request>|undefined,timer:ReturnType<typeof setTimeout>|undefined,done=false;
      const finish=(error?:string,bytes?:Buffer)=>{if(done)return;done=true;clearTimeout(timer);signal?.removeEventListener('abort',cancel);if(error){http?.destroy();reject(Error('RECOVERY_RUNTIME_'+error));}else resolve(bytes!);};
      const cancel=()=>finish('CANCELLED');signal?.addEventListener('abort',cancel,{once:true});if(signal?.aborted){cancel();return;}
      try{
        http=request(url,{method:'POST',agent:false,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',rejectUnauthorized:true,ca:c.caPem,cert:c.clientCertificatePem,key:c.clientKeyPem,
          checkServerIdentity(host,cert){const err=checkServerIdentity(host,cert);if(err)return err;try{if(!cert.raw||sha(new X509Certificate(cert.raw).publicKey.export({type:'spki',format:'der'}))!==c.serverSpkiSha256)return Error('RECOVERY_RUNTIME_TLS_PIN_DENIED');}catch{return Error('RECOVERY_RUNTIME_TLS_PIN_DENIED');}},
          headers:{'content-type':'application/json','content-length':raw.length,connection:'close'}},res=>{
          const n=Number(res.headers['content-length']);if(done||res.statusCode!==200||res.headers['content-type']!=='application/json'||res.headers['transfer-encoding']||res.headers['content-encoding']||!Number.isSafeInteger(n)||n<1||n>32768){res.destroy();finish('HTTP_DENIED');return;}
          const parts:Buffer[]=[];let size=0;res.on('data',(chunk:Buffer)=>{size+=chunk.length;if(size>n){res.destroy();finish('SIZE_DENIED');}else parts.push(chunk);});
          res.once('error',()=>finish('UNKNOWN'));res.once('aborted',()=>finish('UNKNOWN'));res.once('end',()=>res.complete&&size===n?finish(undefined,Buffer.concat(parts)):finish('UNKNOWN'));
        });http.once('error',()=>finish('UNKNOWN'));timer=setTimeout(()=>finish('TIMEOUT'),timeout);http.end(raw);
      }catch{finish('UNKNOWN');}
    });
    const late=()=>signal?.aborted||process.hrtime.bigint()-started>=BigInt(timeout)*1000000n;
    try{
    if(late())deny('LATE');const {value:p,envelope:receipt}=verifiedEnvelope(parse(body.toString('utf8')),key);
    fields(p,['domain','action','authorityId','storeId','nonce','requestSha256','issuedMs','expiresMs','result']);
    if(p.domain!==domain||p.action!==action||p.authorityId!==r.authorityId||p.storeId!==r.storeId||p.nonce!==req.nonce||p.requestSha256!==sha(raw)||late())deny('BINDING_DENIED');
    const time=clock.checked(clockStart);const expiresMs=validateRecoveryRuntimeFreshness(p,time.now,undefined,time.expiryNow);
    const assertFresh=()=>{try{signal?.throwIfAborted();if(late())deny('LATE');const current=clock.checked(clockStart);validateRecoveryRuntimeFreshness(p,current.now,undefined,current.expiryNow);}catch(e){supervisor?.invalidate();throw e;}};
    return {value:object(p.result),expiresMs,receipt,assertFresh,requestNonce:req.nonce,requestSha256:sha(raw),receiptSha256:sha(body)};
    }catch(e){supervisor?.invalidate();throw e;}
  };
}
const admissionDomain='nexowire.lifecycle.runtime-admission.v1';
const proofDomain='nexowire.lifecycle.boundary.provider.v1';
const approvalFields=['decision','scopeSha256','envelopeSha256','bindingSha256','directoryId','directoryGeneration','restoreEpoch','registrationSha256','installationId','enrollmentId','ownerAccountId','ownerEpoch','directoryHead','grantOwnerId','deviceEpoch','ackSpkiSha256','ackServiceIdentity','ackRegistrationReceiptSha256','ackCustodyReceiptSha256','issuedMs','expiresMs'];

/** New original authorization format proposal; requires AI03 issuer/service
 * agreement. Scope envelope digest is derived from raw bytes, never signed
 * self-reference. Admission returns verified evidence, not an effect grant. */
export class ProtectedRecoveryRuntimeAdmission {
  readonly #r:RecoveryRuntimeRegistration;
  readonly #clock:RuntimeClock;
  readonly #w:ProtectedRecoveryWitnessReadback;
  readonly #verifier:ProtectedRecoveryBoundaryEvidence;
  readonly #issuer:KeyObject;
  readonly #issuerPin:string;
  readonly #ackPin:string;
  readonly #ackRegistration:RecoveryRuntimeProviderConfig['ackRegistration'];
  readonly #directory:ReturnType<typeof channel>;
  readonly #directoryProof:ReturnType<typeof channel>;
  readonly #ack:ReturnType<typeof channel>;
  readonly #writers:Readonly<Record<Writer,ReturnType<typeof channel>>>;
  readonly #writerKeys:Readonly<Record<Writer,KeyObject>>;
  readonly #participantReviewCerts:Readonly<Record<Writer,string>>;
  readonly #directoryKey:KeyObject;
  readonly #ackPublic:PublicSigner;
  readonly #durable?:Readonly<{tenantId:string;fileIdentitySha256:string;writer:ReturnType<typeof channel>;history:ReturnType<typeof channel>;status:ReturnType<typeof channel>;issuance:ReturnType<typeof channel>}>;
  readonly #effect?:Readonly<{pipe:ProtectedSupervisorStatusPipe;signer:KeyObject;signerPin:string;consentPin:string;principal:string;installerIntent?:Readonly<{binding:InstallerOriginalBinding;original:InstallerEnrolledOriginal}>;installerRollback?:InstallerRollbackEnrollment}>;
  readonly #installerObserver?:InstallerObserverEnrollment;
  #effectAttempted=false;
  constructor(c:RecoveryRuntimeProviderConfig){
    this.#clock=resolveRecoveryRuntimeClock(c.preciseClock,c.sharedClock);
    const r=Object.freeze({...c.registration}),e=c.evidence,ack=Object.freeze({...c.ackRegistration});
    if(e.clock!==undefined&&e.clock!==this.#clock)deny('CLOCK_CONFIG_CONFLICT');
    for(const k of [...registrationIds,'authorityId','storeId','ownerAccountId','deviceId','installationLineageId','resourceId','bootId','sessionEpoch'] as const)if(!uuid(r[k]))deny('REGISTRATION_DENIED');
    if(!positive(r.ownerEpoch)||!positive(r.generation)||!positive(r.directoryGeneration)||!hex(r.registrationSha256)||!hex(r.directoryHead)||!r||typeof ack.serviceIdentity!=='string'||!/^[A-Za-z0-9_.:@/-]{1,128}$/.test(ack.serviceIdentity)||!hex(ack.registrationReceiptSha256)||!hex(ack.custodyReceiptSha256))deny('REGISTRATION_DENIED');
    if(!(e.witness instanceof ProtectedRecoveryWitnessReadback)||e.authorityId!==r.authorityId||e.storeId!==r.storeId||e.directoryId!==r.directoryId||e.installationId!==r.installationId||e.enrollmentId!==r.enrollmentId||!e.witness.matchesSignerRegistration(e.restoreWitnessSpkiSha256,e.recoveryAckSpkiSha256))deny('WITNESS_PIN_DENIED');
    this.#issuer=publicKey(c.originalSigner);this.#issuerPin=c.originalSigner.spkiSha256;this.#ackPin=c.ack.spkiSha256;
    const reserved=[c.directory.spkiSha256,this.#issuerPin,e.restoreWitnessSpkiSha256,this.#ackPin];
    if(!reserved.every(hex)||new Set(reserved).size!==reserved.length||c.directory.spkiSha256!==e.directory.spkiSha256||this.#issuerPin!==e.originalAuthorizationSignerSpkiSha256||this.#ackPin!==e.recoveryAckSpkiSha256)deny('SIGNER_SEPARATION_DENIED');
    fields(object(c.participants),writers);const clients={} as Record<Writer,ReturnType<typeof channel>>,keys={} as Record<Writer,KeyObject>;
    const pins=[...reserved];for(const w of writers){const x=c.participants[w];if(x.spkiSha256!==e.participants[w]?.spkiSha256||(w==='OWNER_DIRECTORY'?x.spkiSha256!==reserved[0]:reserved.includes(x.spkiSha256)))deny('WRITER_PIN_DENIED');if(w!=='OWNER_DIRECTORY')pins.push(x.spkiSha256);keys[w]=publicKey(x);clients[w]=channel(x,'/v1/lifecycle/writer-evidence',proofDomain,r,this.#clock);}
    if([c.directory,c.ack,...writers.map(w=>c.participants[w])].some(x=>pins.includes(x.serverSpkiSha256)))deny('TLS_SIGNER_SEPARATION_DENIED');
    this.#r=r;this.#w=e.witness;this.#w.bindRuntimeClock(this.#clock);this.#verifier=new ProtectedRecoveryBoundaryEvidence({...e,clock:this.#clock});this.#ackRegistration=ack;this.#writers=Object.freeze(clients);this.#writerKeys=Object.freeze(keys);this.#directoryKey=publicKey(c.directory);
    this.#participantReviewCerts=Object.freeze(Object.fromEntries(writers.map(w=>[w,c.participants[w].clientCertificatePem])) as Record<Writer,string>);
    this.#ackPublic=Object.freeze({publicKeyPem:c.ack.publicKeyPem,spkiSha256:c.ack.spkiSha256});
    if(c.durableOperations!==undefined){
      const d=c.durableOperations;
      if((d.supervisorStatusPipe!==undefined&&!(d.supervisorStatusPipe instanceof ProtectedSupervisorStatusPipe))||(d.historicalSupervisorStatusPipe!==undefined&&!(d.historicalSupervisorStatusPipe instanceof ProtectedSupervisorStatusPipe))||(d.supervisorStatusPipe!==undefined&&d.supervisorStatusPipe===d.historicalSupervisorStatusPipe)||!uuid(d.tenantId)||!hex(d.fileIdentitySha256)||d.fileIdentitySha256==='0'.repeat(64)||
        [d.writer,d.issuance].some(x=>x.spkiSha256!==e.restoreWitnessSpkiSha256||pins.includes(x.serverSpkiSha256)))deny('DURABLE_CONFIG_DENIED');
      if(d.ordinaryEffect!==undefined){
        const f=d.ordinaryEffect,pipe=d.supervisorStatusPipe,consent=publicKey(f.consentKey),signer=publicKey(f.signerKey);
        const forbidden=[...pins,...[c.directory,c.ack,d.writer,d.issuance,...writers.map(w=>c.participants[w])].map(x=>x.serverSpkiSha256)];
        const principal=sha(new X509Certificate(d.writer.clientCertificatePem).raw);
        if(!pipe)throw Error('RECOVERY_RUNTIME_EFFECT_SUPERVISOR_REQUIRED');
        if(f.consentKey.spkiSha256===f.signerKey.spkiSha256||[f.consentKey.spkiSha256,f.signerKey.spkiSha256].some(p=>forbidden.includes(p)))deny('EFFECT_SIGNER_SEPARATION_DENIED');
        void consent; // provider and native supervisor verify actual independent consent; only its digest is returned on this wire.
        // Optional independently enrolled installer context. Copy exact
        // original attempt and artifact hashes before any asynchronous RPC.
        let installerIntent:Readonly<{binding:InstallerOriginalBinding;original:InstallerEnrolledOriginal}>|undefined;
        if(f.installerIntent!==undefined){
          const i=f.installerIntent,original=i.original,binding=i.binding;
          if(!original||!binding||original.registrationSha256!==r.registrationSha256||original.fileIdentitySha256!==d.fileIdentitySha256||
             !Array.isArray(original.releaseFileSha256)||original.releaseFileSha256.length!==13||!original.head)deny('INSTALLER_EFFECT_ENROLLMENT_DENIED');
          installerIntent=Object.freeze({binding:Object.freeze({...binding}),original:Object.freeze({...original,head:Object.freeze({...original.head}),releaseFileSha256:Object.freeze([...original.releaseFileSha256])})});
        }
        let installerRollback:InstallerRollbackEnrollment|undefined;
        if(f.installerRollback!==undefined){
          const b=object(parse(json(f.installerRollback))),common=['phase','forwardConsumptionSha256','forwardTerminalEvidenceSha256','forwardSessionBinding','currentLedgerEvidenceSha256','heldArtifactsSha256'];
          fields(b,['forwardRecord',...common,...(b.phase==='SETTLE'?['rollbackConsumptionSha256','rollbackSessionBinding','rollbackOutcome','rollbackTerminalEvidenceSha256']:[])]);
          const record=object(b.forwardRecord);
          fields(record,['state','ticketSha256','principal','sessionBinding','reservationBinding','reservationNonce','consentSpkiSha256','signerSpkiSha256','issuanceNonce','issuanceConsentSha256','expiresMs','consumptionNonce','consumptionConsentSha256','consumptionBinding']);
          if(!installerIntent||!['install','update'].includes(installerIntent.binding.action)||
            !['CONSUME','SETTLE'].includes(String(b.phase))||!common.slice(1).every(k=>nonzero(b[k]))||
            record.state!=='CONSUMED'||record.principal!==principal||record.consentSpkiSha256!==f.consentKey.spkiSha256||
            record.signerSpkiSha256!==f.signerKey.spkiSha256||
            !Object.entries(record).every(([k,v])=>k==='state'||k==='expiresMs'||nonzero(v))||
            typeof record.expiresMs!=='number'||!Number.isSafeInteger(record.expiresMs)||record.expiresMs<=0||
            digest(record)!==b.forwardConsumptionSha256||record.sessionBinding!==b.forwardSessionBinding||
            new Set([installerIntent.original.operationNonce,record.reservationNonce,record.issuanceNonce,record.consumptionNonce]).size!==4||
            pipePurpose.get(pipe)!==(b.phase==='CONSUME'?'rollback-consume':'rollback-settle')||
            (b.phase==='SETTLE'&&(!['rollbackConsumptionSha256','rollbackSessionBinding','rollbackTerminalEvidenceSha256'].every(k=>nonzero(b[k]))||
              b.rollbackConsumptionSha256===b.forwardConsumptionSha256||b.rollbackSessionBinding===b.forwardSessionBinding||!['APPLIED','NO_EFFECT'].includes(String(b.rollbackOutcome)))))
            deny('INSTALLER_ROLLBACK_ENROLLMENT_DENIED');
          installerRollback=Object.freeze({...b,forwardRecord:Object.freeze({...record})}) as InstallerRollbackEnrollment;
        }else if(pipePurpose.get(pipe)!=='ordinary')deny('SUPERVISOR_PIPE_PURPOSE_DENIED');
        this.#effect=Object.freeze({pipe,signer,signerPin:f.signerKey.spkiSha256,consentPin:f.consentKey.spkiSha256,principal,installerIntent,installerRollback});
      }
      this.#durable=Object.freeze({tenantId:d.tenantId,fileIdentitySha256:d.fileIdentitySha256,
        writer:channel(d.writer,'/v1/lifecycle/ordinary-writer','nexowire.lifecycle.ordinary-writer.provider.v1',r,this.#clock,'payload',d.supervisorStatusPipe),
        status:channel(d.writer,'/v1/lifecycle/ordinary-writer','nexowire.lifecycle.ordinary-writer.provider.v1',r,this.#clock),
        history:channel(d.writer,'/v1/lifecycle/ordinary-writer','nexowire.lifecycle.ordinary-writer.provider.v1',r,this.#clock,'payload',d.historicalSupervisorStatusPipe),
        issuance:channel(d.issuance,'/v1/lifecycle/ack-issuance','nexowire.lifecycle.consume-ack-issuance.provider.v1',r,this.#clock)});
    }
    if(c.installerObserver!==undefined){
      const x=c.installerObserver,d=c.durableOperations,eff=d?.ordinaryEffect,ap=x.approved,review=ap?.runtime,helper=ap?.helperPin;
      if(!d||!eff||!this.#effect?.installerIntent||this.#effect.installerRollback||!review||!helper)throw Error('RECOVERY_RUNTIME_INSTALLER_OBSERVER_ENROLLMENT_DENIED');
      const observer=Object.freeze({...x.observer});publicKey(observer);
      const forbidden=[...pins,eff!.consentKey.spkiSha256,eff!.signerKey.spkiSha256,
        ...[c.directory,c.ack,d!.writer,d!.issuance,...writers.map(w=>c.participants[w])].flatMap(ep=>[ep.serverSpkiSha256,sha(new X509Certificate(ep.clientCertificatePem).publicKey.export({type:'spki',format:'der'}))])];
      if(forbidden.includes(observer.spkiSha256)||sha(new X509Certificate(c.participants.MANUAL.clientCertificatePem).raw)!==this.#effect!.principal||
        ![ap.approvedStateSha256,ap.sqliteTreeSha256,review.manifestSha256,helper.sha256,helper.signerSha256].every(nonzero)||
        review.reader!=='sqlite-only'||review.schemaVersion!==1||!Number.isSafeInteger(review.releaseSequence)||review.releaseSequence<1||
        !/^[0-9a-f]{40}$/.test(review.sourceCommit)||!Number.isSafeInteger(ap.sqliteRecords)||ap.sqliteRecords<0)
        deny('INSTALLER_OBSERVER_ENROLLMENT_DENIED');
      this.#installerObserver=Object.freeze({observer,approved:Object.freeze({...ap,runtime:Object.freeze({...review}),helperPin:Object.freeze({...helper})})});
    }
    this.#directory=channel(c.directory,'/v1/lifecycle/owner-directory',admissionDomain,r,this.#clock);this.#directoryProof=channel(c.directory,'/v1/lifecycle/owner-directory',proofDomain,r,this.#clock);this.#ack=channel(c.ack,'/v1/lifecycle/ack',admissionDomain,r,this.#clock);
  }
  #scope(raw:Uint8Array):Scope{
    if(!(raw instanceof Uint8Array)||raw.byteLength<32||raw.byteLength>8192)return deny('AUTHORIZATION_SIZE_DENIED');const bytes=Buffer.from(raw),env=object(parse(bytes.toString('utf8')));
    if(!bytes.equals(Buffer.from(json(env))))deny('AUTHORIZATION_CANONICAL_DENIED');const p=verifiedEnvelope(env,this.#issuer).value;fields(p,['domain','scope']);if(p.domain!=='nexowire.recovery.original-authorization.v1')deny('AUTHORIZATION_DOMAIN_DENIED');
    const s=object(p.scope),now=this.#clock.now();fields(s,signedScopeFields);if(!scopeIds.every(k=>uuid(s[k]))||!scopeHashes.every(k=>hex(s[k]))||!positive(s.ownerEpoch)||!positive(s.generation)||!['rollback','coordinated-uninstall'].includes(String(s.purpose))||s.signerSpkiSha256!==this.#issuerPin||!registeredScopeFields.every(k=>s[k]===this.#r[k])||typeof s.deadlineMs!=='number'||!Number.isSafeInteger(s.deadlineMs)||s.deadlineMs<=now||s.deadlineMs>now+30000)deny('AUTHORIZATION_SCOPE_DENIED');
    return Object.freeze({...s,envelopeSha256:sha(bytes)}) as unknown as Scope;
  }
  #assertWitness(s:Scope,v:Awaited<ReturnType<ProtectedRecoveryWitnessReadback['current']>>){if(v.authorityId!==s.authorityId||v.storeId!==s.storeId||v.state!=='COMMITTED'||!v.head||!sequence(v.head.sequence)||!hex(v.head.hash)||v.ownerAccountId!==s.ownerAccountId||v.ownerEpoch!==s.ownerEpoch||v.directoryHead!==s.directoryHead||v.expiresMs<=this.#clock.now())deny('WITNESS_DIVERGED');}
  #registrationValue(){return {directoryId:this.#r.directoryId,directoryGeneration:this.#r.directoryGeneration,restoreEpoch:this.#r.restoreEpoch,registrationSha256:this.#r.registrationSha256,installationId:this.#r.installationId,enrollmentId:this.#r.enrollmentId,grantOwnerId:this.#r.grantOwnerId,deviceEpoch:this.#r.deviceEpoch};}
  #ackIdentity(){return {ackSpkiSha256:this.#ackPin,ackServiceIdentity:this.#ackRegistration.serviceIdentity,ackRegistrationReceiptSha256:this.#ackRegistration.registrationReceiptSha256,ackCustodyReceiptSha256:this.#ackRegistration.custodyReceiptSha256};}
  async #admit(raw:Uint8Array,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();if(!(raw instanceof Uint8Array)||raw.byteLength<32||raw.byteLength>8192)return deny('AUTHORIZATION_SIZE_DENIED');const operationStart=this.#clock.sample(),bytes=Buffer.from(raw),s=this.#scope(bytes);const before=await this.#w.current();this.#assertWitness(s,before);signal?.throwIfAborted();
    const reply=await this.#directory('VERIFY_ORIGINAL_AUTHORIZATION',{authorization:bytes.toString('base64url'),scope:s},signal),v=reply.value;fields(v,approvalFields);
    const expected={decision:'ADMISSION_EVIDENCE_ONLY',scopeSha256:digest(s),envelopeSha256:s.envelopeSha256,bindingSha256:s.bindingSha256,...this.#registrationValue(),ownerAccountId:s.ownerAccountId,ownerEpoch:s.ownerEpoch,directoryHead:s.directoryHead,...this.#ackIdentity()};
    for(const [k,x] of Object.entries(expected))if(v[k]!==x)deny('DIRECTORY_ADMISSION_DENIED');const time=this.#clock.checked(operationStart);const expiresMs=validateRecoveryRuntimeFreshness(v,time.now,Math.min(reply.expiresMs,s.deadlineMs),time.expiryNow);
    const after=await this.#w.current();this.#assertWitness(s,after);if(!same(before.head,after.head)||before.transitionSha256!==after.transitionSha256||expiresMs<=this.#clock.checked(operationStart).expiryNow||signal?.aborted)deny('ADMISSION_DIVERGED');
    return {scope:s,head:after.head!,transitionSha256:after.transitionSha256,expiresMs,admissionReceipt:reply.receipt};
  }
  async admit(raw:Uint8Array,signal?:AbortSignal):Promise<Scope>{return (await this.#admit(raw,signal)).scope;}
  // Never return a signature usable as an EffectAck. This is only a
  // nonce-bound proof that the registered remote signing domain answered.
  async readAckCustody(raw:Uint8Array,signal?:AbortSignal){const operationStart=this.#clock.sample();const {scope,head,transitionSha256,expiresMs,admissionReceipt}=await this.#admit(raw,signal);
    // The separate signer cannot extend the earlier directory approval. Pass
    // its exact authenticated receipt and deadline, bind both in the reply.
    const admissionReceiptSha256=digest(admissionReceipt),admissionExpiresMs=expiresMs;
    const reply=await this.#ack('ATTEST_SIGNER_CUSTODY',{scopeSha256:digest(scope),head,admissionReceipt,admissionReceiptSha256,admissionExpiresMs,...this.#ackIdentity()},signal),v=reply.value;
    fields(v,['decision','scopeSha256','head','admissionReceiptSha256','admissionExpiresMs','ackSpkiSha256','ackServiceIdentity','ackRegistrationReceiptSha256','ackCustodyReceiptSha256','issuedMs','expiresMs']);
    const expected={decision:'CUSTODY_ATTESTATION_ONLY',scopeSha256:digest(scope),head,admissionReceiptSha256,admissionExpiresMs,...this.#ackIdentity()};for(const [k,x] of Object.entries(expected))if(!same(v[k],x))deny('ACK_CUSTODY_DENIED');const time=this.#clock.checked(operationStart);const expiry=validateRecoveryRuntimeFreshness(v,time.now,Math.min(reply.expiresMs,expiresMs),time.expiryNow);
    const after=await this.#w.current();this.#assertWitness(scope,after);if(!same(after.head,head)||after.transitionSha256!==transitionSha256||expiry<=this.#clock.checked(operationStart).expiryNow||signal?.aborted)deny('ACK_CUSTODY_DIVERGED');
    return Object.freeze({status:'ACK_SIGNER_ATTESTATION_MATCHED' as const,signerSpkiSha256:this.#ackPin,providerCustodyVerified:false as const,effectAuthorized:false as const});
  }
  /** Existing verifier authenticates every inner signed proof; local transport
   * also binds independent registration and response freshness. No writer
   * callback acquires a second DB connection or gets a database handle. */
  async verifyLocked(db:DispatchStoreConnection,raw:Uint8Array,scope:Scope,head:Head,signal?:AbortSignal):ReturnType<IndependentRecoveryBoundary['verifyLocked']>{
    signal?.throwIfAborted();if(!(raw instanceof Uint8Array)||raw.byteLength<32||raw.byteLength>8192)return deny('AUTHORIZATION_SIZE_DENIED');const bytes=Buffer.from(raw),s=this.#scope(bytes);if(!same(s,scope))return deny('AUTHORIZATION_SCOPE_DENIED');
    const operationStart=this.#clock.sample();const admitted=await this.#admit(bytes,signal);if(!same(admitted.head,head))deny('ADMISSION_HEAD_DIVERGED');
    const result=await this.#verifier.verifyLocked(db,s,head,async(challenge:RecoveryEvidenceChallenge,active:AbortSignal)=>{
      const ac=new AbortController(),cancel=()=>ac.abort();active.addEventListener('abort',cancel,{once:true});signal?.addEventListener('abort',cancel,{once:true});if(active.aborted||signal?.aborted)cancel();
      const payload={challenge,scope:s,authorizationEvidence:bytes.toString('base64url')};
      try{
        ac.signal.throwIfAborted();const [d,...ps]=await Promise.all([this.#directoryProof('READ_V3_DIRECTORY_PROOF',payload,ac.signal),...writers.map(writer=>this.#writers[writer]('READ_V3_WRITER_PROOF',{...payload,writer},ac.signal))]);ac.signal.throwIfAborted();
        const proof=(reply:typeof d,key:KeyObject,writer?:Writer):SignedRecoveryProof=>{const p=verifiedEnvelope(reply.value,key);const x=p.value;if(x.nonce!==challenge.nonce||x.requestSha256!==digest(challenge)||x.scopeSha256!==challenge.scopeSha256||x.authorityId!==s.authorityId||x.storeId!==s.storeId)deny('PROOF_BINDING_DENIED');const time=this.#clock.checked(operationStart);validateRecoveryRuntimeFreshness(x,time.now,Math.min(reply.expiresMs,s.deadlineMs),time.expiryNow);if(writer===undefined){const reg=this.#registrationValue();for(const k of ['directoryId','directoryGeneration','restoreEpoch','registrationSha256','installationId','enrollmentId'] as const)if(x[k]!==reg[k])deny('PROOF_REGISTRATION_DENIED');}else if(x.writer!==writer)deny('PROOF_WRITER_DENIED');return p.envelope;};
        const proofs={directory:proof(d,this.#directoryKey),participants:Object.freeze(ps.map((p,i)=>proof(p,this.#writerKeys[writers[i]!],writers[i]!)))};
        if(admitted.expiresMs<=this.#clock.checked(operationStart).expiryNow)deny('ADMISSION_EXPIRED');
        ac.signal.throwIfAborted();return proofs;
      }finally{active.removeEventListener('abort',cancel);signal?.removeEventListener('abort',cancel);ac.abort();}
    });
    signal?.throwIfAborted();
    // Proof collection and the verifier's final witness read are asynchronous.
    // A later fence must never extend the original independent admission.
    const expiresMs=Math.min(result.expiresMs,admitted.expiresMs);
    if(expiresMs<=this.#clock.checked(operationStart).expiryNow)deny('ADMISSION_EXPIRED');
    return Object.freeze({...result,expiresMs});
  }
  /** Historical status only on the SAME witness and caller-owned lock.
   * Original owner/boot/epoch may be historical, but resource and lineage
   * cannot be substituted. No restore, new append, thaw or ACK is exposed.
   * Legacy terminal history remains in the independently accepted review lane
   * pending actual provider API acceptance. */
  async readFrozenHistoryLocked(db:DispatchStoreConnection,local:Head,operatorEvidence:Uint8Array,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();if(!(operatorEvidence instanceof Uint8Array)||operatorEvidence.byteLength<32||operatorEvidence.byteLength>8192)return deny('HISTORY_EVIDENCE_DENIED');
    const operationStart=this.#clock.sample(),h=Object.freeze({...local}),r=this.#r;const history=await this.#w.readFrozenLocked(db,r.authorityId,r.storeId,h,Buffer.from(operatorEvidence));
    const s=history.transition.scope;if(s.authorityId!==r.authorityId||s.storeId!==r.storeId||s.deviceId!==r.deviceId||s.installationLineageId!==r.installationLineageId||s.resourceId!==r.resourceId||history.state!=='FROZEN'||signal?.aborted)deny('HISTORY_SCOPE_DENIED');
    const current=await this.#w.current();if(current.authorityId!==r.authorityId||current.storeId!==r.storeId||current.state!=='FROZEN'||!same(current.head,history.head)||current.transitionSha256!==digest(['nexowire.lifecycle.pending.v1',history.transition])||current.ownerAccountId!==r.ownerAccountId||current.ownerEpoch!==r.ownerEpoch||current.directoryHead!==r.directoryHead||current.expiresMs<=this.#clock.checked(operationStart).expiryNow||signal?.aborted)deny('HISTORY_CURRENT_OWNER_DIVERGED');
    return Object.freeze({status:'FROZEN_HISTORY_MATCHED_NO_MUTATION' as const,history,effectAuthorized:false as const});
  }
  #ordinaryScope(input:OrdinaryWriterOperation):Readonly<Record<string,unknown>>{
    if(!this.#durable)return deny('DURABLE_PROVIDER_REQUIRED');
    const op=object(parse(json(input)));fields(op,['writer','operationId','operationNonce','intentSha256','head']);
    const head=object(op.head);fields(head,['sequence','hash']);
    if(!writers.includes(op.writer as Writer)||!uuid(op.operationId)||!hex(op.operationNonce)||op.operationNonce==='0'.repeat(64)||!hex(op.intentSha256)||op.intentSha256==='0'.repeat(64)||!sequence(head.sequence)||!hex(head.hash))deny('ORDINARY_SCOPE_DENIED');
    const r=this.#r;
    const registered=Object.fromEntries([...registeredScopeFields,'directoryId','directoryGeneration','restoreEpoch','registrationSha256'].map(k=>[k,r[k as keyof RecoveryRuntimeRegistration]]));
    return {...registered,tenantId:this.#durable.tenantId,fileIdentitySha256:this.#durable.fileIdentitySha256,...op};
  }
  /** R4 durable receipts only. Native effect/release remains independently gated.
   * Lost response is UNKNOWN; never retry automatically or synthesize settlement. */
  async reserveOrdinaryWriter(input:OrdinaryWriterOperation,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();if(this.#effect)return deny('EFFECT_CHAIN_REQUIRED');const scope=this.#ordinaryScope(input);
    const {value:v,assertFresh}=await this.#durable!.writer('RESERVE_ORDINARY_WRITER',{scope},signal);
    fields(v,['status','reservationSha256','effectAuthorized']);
    if(v.status!=='PENDING'||v.reservationSha256!==digest(scope)||v.effectAuthorized!==false)deny('ORDINARY_RESERVATION_DENIED');
    signal?.throwIfAborted();assertFresh();
    return Object.freeze({status:'PENDING' as const,reservationSha256:digest(scope),effectAuthorized:false as const});
  }
  async settleOrdinaryWriter(input:OrdinaryWriterOperation,settlement:OrdinaryWriterSettlement,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();if(this.#effect)return deny('EFFECT_HISTORICAL_SETTLEMENT_REQUIRED');const scope=this.#ordinaryScope(input),v=object(parse(json(settlement)));
    fields(v,['reservationSha256','outcome','terminalEvidenceSha256']);
    if(v.reservationSha256!==digest(scope)||!['APPLIED','NO_EFFECT'].includes(String(v.outcome))||!hex(v.terminalEvidenceSha256)||v.terminalEvidenceSha256==='0'.repeat(64))deny('ORDINARY_SETTLEMENT_DENIED');
    const {value:x,assertFresh}=await this.#durable!.writer('SETTLE_ORDINARY_WRITER',{scope,...v},signal);
    fields(x,['status','reservationSha256','effectAuthorized']);
    if(x.status!=='SETTLED'||x.reservationSha256!==v.reservationSha256||x.effectAuthorized!==false)deny('ORDINARY_SETTLEMENT_DENIED');
    signal?.throwIfAborted();assertFresh();
    return Object.freeze({status:'SETTLED' as const,reservationSha256:digest(scope),effectAuthorized:false as const});
  }

  /** Verify AI05's original intent against the protected composition's
   * immutable enrollment. Equality alone is never consent or a permit. */
  verifyEnrolledInstallerIntent(operation:OrdinaryWriterOperation){
    const i=this.#effect?.installerIntent;
    if(!i)return deny('INSTALLER_EFFECT_ENROLLMENT_DENIED');
    return verifyInstallerOrdinaryIntent(i.binding,operation,i.original);
  }
  hasAuthenticatedInstallerObserverEnrollment():boolean{return this.#installerObserver!==undefined;}
  /** Read only through the EXISTING pinned MANUAL writer-evidence RPC.
   * No caller callback, URL, key, alternate transport or raw proof export.
   * The remote MANUAL service must independently obtain the native observation
   * and the existing independent observer's inner signature. No action fallback.
   */
  async observeAuthenticatedInstallerCorrespondence(input:InstallerObserverCorrespondenceInput,
    guard:Pick<HelperRollbackGuardConfig,'observerPublicKeyPem'|'approved'>,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const e=this.#installerObserver,f=this.#effect,i=f?.installerIntent;
    if(!e||!f||!i||f.installerRollback||this.#effectAttempted||guard.observerPublicKeyPem!==e.observer.publicKeyPem||
      !same(guard.approved,e.approved)||!same(input.binding,i.binding))return deny('INSTALLER_OBSERVER_ENROLLMENT_DENIED');
    const operation=Object.freeze({...input.operation,head:Object.freeze({...input.operation.head})});
    this.verifyEnrolledInstallerIntent(operation);
    verifyInstallerOrdinaryIntent(input.binding,operation,input.original);
    const scope=Object.freeze(this.#ordinaryScope(operation)),preparation=Object.freeze({...object(parse(json(input.preparation)))});
    // Lazy dependency: existing rollback owner fixtures do not need the new
    // observer action or any additional runtime loader during their acceptance.
    const {observeInstallerLedgerSqliteCorrespondence}=await import('./installer-observer-correspondence.js');
    signal?.throwIfAborted();if(this.#effectAttempted)return deny('INSTALLER_OBSERVER_ENROLLMENT_DENIED');
    const result=await observeInstallerLedgerSqliteCorrespondence({
      authorityId:this.#r.authorityId,storeId:this.#r.storeId,deviceId:this.#r.deviceId,
      observerPublicKeyPem:e.observer.publicKeyPem,approved:e.approved,clock:this.#clock,
      requestProof:async(challenge,active)=>{
        const reply=await this.#writers.MANUAL('READ_INSTALLER_OBSERVER_CORRESPONDENCE',{
          writer:'MANUAL',scope,challenge,observerSpkiSha256:e.observer.spkiSha256
        },active);
        fields(reply.value,['payload','proof']);
        if(typeof reply.value.payload!=='string'||Buffer.byteLength(reply.value.payload)>8192)return deny('INSTALLER_OBSERVER_REPLY_DENIED');
        const inner=object(parse(reply.value.payload));
        if(typeof inner.expiresMs!=='number'||inner.expiresMs>reply.expiresMs)return deny('INSTALLER_OBSERVER_REPLY_DENIED');
        reply.assertFresh();return reply.value;
      }
    },{binding:i.binding,original:i.original,operation,preparation},signal);
    signal?.throwIfAborted();if(this.#effectAttempted)return deny('INSTALLER_OBSERVER_ENROLLMENT_DENIED');
    return result;
  }
  async consumeInstallerEffectForProtectedHost(input:OrdinaryWriterOperation,issueEvidence:Uint8Array,consumeEvidence:Uint8Array,signal?:AbortSignal){
    const operation=Object.freeze({...input,head:Object.freeze({...input.head})});
    this.verifyEnrolledInstallerIntent(operation);
    return this.consumeOrdinaryEffectForProtectedHost(operation,issueEvidence,consumeEvidence,signal);
  }
  /** R9 reserve -> ISSUE intent ticket -> CONSUME on one existing private
   * supervisor pipe. Ticket bytes never leave this invocation, and neither
   * signed grant nor local execution capability is returned. The native host
   * independently authenticates both signatures and owns the active response
   * slot; only it can take that exact RPC once before its bound action.
   * Any error invalidates the pipe and burns this attempt. No retry.
   */
  async consumeOrdinaryEffectForProtectedHost(input:OrdinaryWriterOperation,issueEvidence:Uint8Array,consumeEvidence:Uint8Array,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const f=this.#effect,d=this.#durable;if(!f||!d||f.installerRollback||this.#effectAttempted)return deny('EFFECT_CHAIN_DENIED');
    const evidence=(v:Uint8Array)=>{if(!(v instanceof Uint8Array)||v.byteLength<32||v.byteLength>8192)return deny('EFFECT_EVIDENCE_DENIED');return Buffer.from(v).toString('base64url');};
    const operation=Object.freeze({...input,head:Object.freeze({...input.head})});
    // A correctly hashed candidate from a product review must never enter
    // generic reserve/ISSUE/CONSUME or burn a native response slot.
    if(operationSpecificWriters.includes(operation.writer as OperationSpecificReviewWriter))
      return deny('OPERATION_SPECIFIC_NATIVE_AUTHORITY_REQUIRED');
    if(f.installerIntent)this.verifyEnrolledInstallerIntent(operation);
    const scope=this.#ordinaryScope(operation),reservationSha256=digest(scope),issue=evidence(issueEvidence),consume=evidence(consumeEvidence);
    this.#effectAttempted=true;
    const start=this.#clock.sample(),nonzero=(v:unknown):v is string=>hex(v)&&v!=='0'.repeat(64);
    try{
      const reserve=await d.writer('RESERVE_ORDINARY_WRITER',{scope},signal);
      fields(reserve.value,['status','reservationSha256','effectAuthorized']);
      if(reserve.value.status!=='PENDING'||reserve.value.reservationSha256!==reservationSha256||reserve.value.effectAuthorized!==false)return deny('ORDINARY_RESERVATION_DENIED');
      reserve.assertFresh();
      const issued=await d.writer('ISSUE_ORDINARY_EFFECT',{scope,reservationSha256,operatorEvidence:issue},signal);
      const v=issued.value;fields(v,['status','reservationSha256','effectAuthorized','ticket']);
      if(v.status!=='ISSUED_INTENT_ONLY'||v.reservationSha256!==reservationSha256||v.effectAuthorized!==false)return deny('EFFECT_TICKET_DENIED');
      const signed=verifiedEnvelope(v.ticket,f.signer),t=signed.value;
      const common={scopeSha256:reservationSha256,reservationSha256,operationNonce:scope.operationNonce,intentSha256:scope.intentSha256,
        principal:f.principal,fileIdentitySha256:d.fileIdentitySha256,registrationSha256:this.#r.registrationSha256,
        sessionBinding:t.sessionBinding,reservationBinding:t.reservationBinding,reservationNonce:reserve.requestNonce,
        consentSpkiSha256:f.consentPin,signerSpkiSha256:f.signerPin};
      fields(t,['domain',...Object.keys(common),'issuanceNonce','consentSha256','issuedMs','expiresMs']);
      if(t.domain!=='nexowire.provider.ordinary-effect-ticket.v1'||!Object.entries(common).every(([k,z])=>nonzero(z)&&t[k]===z)||
        t.issuanceNonce!==issued.requestNonce||issued.requestNonce===reserve.requestNonce||!nonzero(t.consentSha256))return deny('EFFECT_TICKET_DENIED');
      const innerFresh=(p:Record<string,unknown>,max:number)=>{
        const time=this.#clock.checked(start),expiry=validateRecoveryRuntimeFreshness(p,time.now,max,time.expiryNow);
        if(expiry-(p.issuedMs as number)>2000)return deny('EFFECT_DURATION_DENIED');return expiry;
      };
      const ticketExpiry=innerFresh(t,Number.MAX_SAFE_INTEGER),ticketBound=Math.min(ticketExpiry,issued.expiresMs);
      issued.assertFresh();signal?.throwIfAborted();
      if(ticketBound<=this.#clock.checked(start).expiryNow)return deny('EFFECT_TICKET_EXPIRED');
      const reply=await d.writer('CONSUME_ORDINARY_EFFECT',{scope,reservationSha256,operatorEvidence:consume,ticket:signed.envelope},signal);
      const x=reply.value;fields(x,['status','reservationSha256','effectAuthorized','grant']);
      if(x.status!=='CONSUMED_ONCE_UNKNOWN'||x.reservationSha256!==reservationSha256||x.effectAuthorized!==true)return deny('EFFECT_CONSUMPTION_DENIED');
      const g=verifiedEnvelope(x.grant,f.signer).value,cp=object(g.checkpoint);fields(cp,['sequence','hash']);
      fields(g,['domain',...Object.keys(common),'liveBinding','ticketSha256','consumptionSha256','consumptionNonce','requestSha256','consentSha256','checkpoint','issuedMs','expiresMs']);
      if(g.domain!=='nexowire.provider.ordinary-effect-consumed.v1'||!Object.entries(common).every(([k,z])=>g[k]===z)||
        g.consumptionNonce!==reply.requestNonce||new Set([reserve.requestNonce,issued.requestNonce,reply.requestNonce]).size!==3||
        g.requestSha256!==reply.requestSha256||g.ticketSha256!==digest(t)||!nonzero(g.liveBinding)||!nonzero(g.consentSha256)||
        !sequence(cp.sequence)||!nonzero(cp.hash)||!nonzero(g.consumptionSha256))return deny('EFFECT_CONSUMPTION_DENIED');
      const record={state:'CONSUMED',principal:common.principal,sessionBinding:common.sessionBinding,reservationBinding:common.reservationBinding,
        reservationNonce:common.reservationNonce,consentSpkiSha256:common.consentSpkiSha256,signerSpkiSha256:common.signerSpkiSha256,
        ticketSha256:digest(t),issuanceNonce:t.issuanceNonce,issuanceConsentSha256:t.consentSha256,expiresMs:t.expiresMs,
        consumptionNonce:reply.requestNonce,consumptionConsentSha256:g.consentSha256,consumptionBinding:g.liveBinding};
      if(g.consumptionSha256!==digest(record))return deny('EFFECT_CONSUMPTION_DIGEST_DENIED');
      const expiry=Math.min(innerFresh(g,ticketExpiry),reply.expiresMs,ticketBound);
      reply.assertFresh();signal?.throwIfAborted();
      if(expiry<=this.#clock.checked(start).expiryNow)return deny('EFFECT_CONSUMPTION_EXPIRED');
      const deliveryFresh=()=>{reply.assertFresh();signal?.throwIfAborted();if(expiry<=this.#clock.checked(start).expiryNow)deny('EFFECT_CONSUMPTION_EXPIRED');};
      await verifiedDelivery.get(f.pipe)!(reply.requestSha256,reply.receiptSha256,deliveryFresh,expiry-this.#clock.checked(start).expiryNow,signal);
      // Status only. A successful local ACK write does not prove the host
      // accepted delivery or took its native slot.
      // Status only. Never expose the signed grant, a slot handle, callback,
      // or an effectAuthorized:true boolean to an unprotected caller.
      return Object.freeze({status:'CONSUMPTION_OBSERVED_UNKNOWN' as const,reservationSha256,consumptionSha256:g.consumptionSha256 as string,effectAuthorized:false as const});
    }catch(error){f.pipe.invalidate();throw error;}
  }

  /** No new reserve/ISSUE for rollback. The original attempt must be
   * independently proven APPLIED and permanently fenced by the existing
   * provider. This method never returns the signed rollback grant or slot. */
  async consumeInstallerRollbackForProtectedHost(input:OrdinaryWriterOperation,operatorEvidence:Uint8Array,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const f=this.#effect,d=this.#durable,b=f?.installerRollback,i=f?.installerIntent;
    if(!f||!d||!i||!b||b.phase!=='CONSUME'||this.#effectAttempted)return deny('INSTALLER_ROLLBACK_CHAIN_DENIED');
    const op=Object.freeze({...input,head:Object.freeze({...input.head})});this.verifyEnrolledInstallerIntent(op);
    const scope=this.#ordinaryScope(op),reservationSha256=digest(scope);
    if(!(operatorEvidence instanceof Uint8Array)||operatorEvidence.byteLength<32||operatorEvidence.byteLength>8192)return deny('EFFECT_EVIDENCE_DENIED');
    const payload={scope,reservationSha256,purpose:rollbackPurpose,originalBinding:i.binding,releaseFileSha256:i.original.releaseFileSha256,
      forwardConsumptionSha256:b.forwardConsumptionSha256,forwardTerminalEvidenceSha256:b.forwardTerminalEvidenceSha256,
      currentLedgerEvidenceSha256:b.currentLedgerEvidenceSha256,operatorEvidence:Buffer.from(operatorEvidence).toString('base64url')};
    this.#effectAttempted=true;const start=this.#clock.sample();
    try{
      const reply=await d.writer('CONSUME_INSTALLER_ROLLBACK',payload,signal),v=reply.value;
      fields(v,['status','reservationSha256','purpose','effectAuthorized','grant']);
      if(v.status!=='ROLLBACK_CONSUMED_ONCE_UNKNOWN'||v.reservationSha256!==reservationSha256||v.purpose!==rollbackPurpose||v.effectAuthorized!==true)return deny('INSTALLER_ROLLBACK_GRANT_DENIED');
      const g=verifiedEnvelope(v.grant,f.signer).value,c=object(g.consumption),cp=object(g.checkpoint);
      const common={purpose:rollbackPurpose,reservationSha256,principal:f.principal,sessionBinding:g.sessionBinding,
        liveBinding:g.liveBinding,consumptionNonce:reply.requestNonce,requestSha256:reply.requestSha256};
      const grant={domain:'nexowire.provider.installer-rollback-consumed.v1',...common,scopeSha256:reservationSha256,
        attemptId:op.operationId,operationNonce:op.operationNonce,intentSha256:op.intentSha256,
        fileIdentitySha256:d.fileIdentitySha256,registrationSha256:this.#r.registrationSha256,
        rollbackInventorySha256:i.original.releaseFileSha256[11],rollbackArchiveSha256:i.original.releaseFileSha256[8],
        rollbackConsumptionSha256:digest(c)};
      const record={...common,originalBinding:i.binding,releaseFileSha256:i.original.releaseFileSha256,
        forwardConsumptionSha256:b.forwardConsumptionSha256,forwardTerminalEvidenceSha256:b.forwardTerminalEvidenceSha256,
        currentLedgerEvidenceSha256:b.currentLedgerEvidenceSha256,heldArtifactsSha256:b.heldArtifactsSha256,
        consentSpkiSha256:f.consentPin,signerSpkiSha256:f.signerPin};
      fields(g,[...Object.keys(grant),'consumption','checkpoint','issuedMs','expiresMs']);
      fields(c,[...Object.keys(record),'consentSha256','nativeEvidenceSha256','fenceSha256']);fields(cp,['sequence','hash']);
      if(!Object.entries(grant).every(([k,z])=>same(g[k],z))||!Object.entries(record).every(([k,z])=>same(c[k],z))||
        !['sessionBinding','liveBinding','consumptionNonce','requestSha256','rollbackConsumptionSha256'].every(k=>nonzero(g[k]))||
        !['consentSha256','nativeEvidenceSha256','fenceSha256'].every(k=>nonzero(c[k]))||
        g.sessionBinding===b.forwardSessionBinding||[op.operationNonce,b.forwardRecord.reservationNonce,b.forwardRecord.issuanceNonce,b.forwardRecord.consumptionNonce].includes(g.consumptionNonce)||g.rollbackConsumptionSha256===b.forwardConsumptionSha256||
        !sequence(cp.sequence)||!nonzero(cp.hash))return deny('INSTALLER_ROLLBACK_BINDING_DENIED');
      const time=this.#clock.checked(start),expiry=Math.min(reply.expiresMs,validateRecoveryRuntimeFreshness(g,time.now,undefined,time.expiryNow));
      if(expiry<=time.expiryNow||(g.expiresMs as number)-(g.issuedMs as number)>2000)return deny('INSTALLER_ROLLBACK_EXPIRED');
      const fresh=()=>{reply.assertFresh();signal?.throwIfAborted();if(expiry<=this.#clock.checked(start).expiryNow)deny('INSTALLER_ROLLBACK_EXPIRED');};
      fresh();await verifiedDelivery.get(f.pipe)!(reply.requestSha256,reply.receiptSha256,fresh,expiry-this.#clock.checked(start).expiryNow,signal);
      return Object.freeze({status:'ROLLBACK_CONSUMPTION_OBSERVED_UNKNOWN' as const,purpose:rollbackPurpose,reservationSha256,rollbackConsumptionSha256:g.rollbackConsumptionSha256 as string,effectAuthorized:false as const});
    }catch(error){f.pipe.invalidate();throw error;}
  }
  /** Separate fresh settlement-only client/pipe, no effect signature. The
   * native/issuer boundary verifies actual current ledger, original terminal
   * archive and permanent rollback fence; no forward historical fallback. */
  async settleInstallerRollback(input:OrdinaryWriterOperation,operatorEvidence:Uint8Array,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const f=this.#effect,d=this.#durable,b=f?.installerRollback,i=f?.installerIntent;
    if(!f||!d||!i||!b||b.phase!=='SETTLE'||this.#effectAttempted)return deny('INSTALLER_ROLLBACK_SETTLEMENT_DENIED');
    const op=Object.freeze({...input,head:Object.freeze({...input.head})});this.verifyEnrolledInstallerIntent(op);
    const scope=this.#ordinaryScope(op),reservationSha256=digest(scope);
    if(!(operatorEvidence instanceof Uint8Array)||operatorEvidence.byteLength<32||operatorEvidence.byteLength>8192)return deny('EFFECT_EVIDENCE_DENIED');
    this.#effectAttempted=true;
    try{
      const r=await d.writer('SETTLE_INSTALLER_ROLLBACK',{scope,reservationSha256,purpose:rollbackPurpose,originalBinding:i.binding,
        releaseFileSha256:i.original.releaseFileSha256,forwardConsumptionSha256:b.forwardConsumptionSha256,
        forwardTerminalEvidenceSha256:b.forwardTerminalEvidenceSha256,currentLedgerEvidenceSha256:b.currentLedgerEvidenceSha256,
        operatorEvidence:Buffer.from(operatorEvidence).toString('base64url'),rollbackConsumptionSha256:b.rollbackConsumptionSha256,
        rollbackOutcome:b.rollbackOutcome,rollbackTerminalEvidenceSha256:b.rollbackTerminalEvidenceSha256},signal);
      const wanted={status:'SETTLED',reservationSha256,purpose:rollbackPurpose,effectAuthorized:false,rollbackState:'SETTLED',
        rollbackConsumptionSha256:b.rollbackConsumptionSha256,rollbackOutcome:b.rollbackOutcome,rollbackTerminalEvidenceSha256:b.rollbackTerminalEvidenceSha256};
      fields(r.value,Object.keys(wanted));if(!same(r.value,wanted)||[op.operationNonce,b.forwardRecord.reservationNonce,b.forwardRecord.issuanceNonce,b.forwardRecord.consumptionNonce].includes(r.requestNonce))return deny('INSTALLER_ROLLBACK_SETTLEMENT_DENIED');
      r.assertFresh();return Object.freeze(wanted);
    }catch(error){f.pipe.invalidate();throw error;}
  }

  /** R6 historical readback validates the immutable original scope against
   * current independently enrolled stable identity. Never rebind old boot,
   * generation, owner epoch or original registration to the current values. */
  #historicalScope(input:unknown):Readonly<Record<string,unknown>>{
    if(!this.#durable)return deny('DURABLE_PROVIDER_REQUIRED');
    const v=object(parse(json(input))),r=this.#r;
    fields(v,[...registeredScopeFields,'directoryId','directoryGeneration','restoreEpoch','registrationSha256',
      'tenantId','fileIdentitySha256','writer','operationId','operationNonce','intentSha256','head']);
    const head=object(v.head);fields(head,['sequence','hash']);
    if(!['authorityId','storeId','deviceId','installationLineageId','resourceId','ownerAccountId'].every(k=>v[k]===r[k as keyof RecoveryRuntimeRegistration])||
      v.tenantId!==this.#durable.tenantId||v.fileIdentitySha256!==this.#durable.fileIdentitySha256||
      !['bootId','sessionEpoch','directoryId','restoreEpoch','operationId'].every(k=>uuid(v[k]))||
      !['ownerEpoch','generation','directoryGeneration'].every(k=>positive(v[k]))||
      !['directoryHead','registrationSha256','operationNonce','intentSha256'].every(k=>hex(v[k]))||
      v.operationNonce==='0'.repeat(64)||v.intentSha256==='0'.repeat(64)||!writers.includes(v.writer as Writer)||
      !sequence(head.sequence)||!hex(head.hash))return deny('HISTORICAL_SCOPE_DENIED');
    return Object.freeze({...v,head:Object.freeze({...head})});
  }
  #historicalResult(v:Record<string,unknown>,reservation:string,nonce:string,expiresMs:number,signal?:AbortSignal){
    const managed=Object.hasOwn(v,'effectState')||Object.hasOwn(v,'effectConsumptionSha256');
    const rbFields=['rollbackState','rollbackConsumptionSha256','rollbackOutcome','rollbackTerminalEvidenceSha256'];
    const rollback=rbFields.some(k=>Object.hasOwn(v,k));
    fields(v,['originalScope','status','reservationSha256','outcome','terminalEvidenceSha256','currentRegistrationSha256','checkpoint','effectAuthorized',...(managed?['effectState','effectConsumptionSha256']:[]),...(rollback?rbFields:[])]);
    if(rollback&&(!managed||v.effectState!=='CONSUMED'||!nonzero(v.rollbackConsumptionSha256)||v.rollbackConsumptionSha256===v.effectConsumptionSha256||
      (v.rollbackState==='CONSUMED_UNKNOWN'?(v.status!=='UNKNOWN'||v.rollbackOutcome!==null||v.rollbackTerminalEvidenceSha256!==null):
        (v.rollbackState!=='SETTLED'||v.status!=='SETTLED'||v.outcome!=='APPLIED'||!['APPLIED','NO_EFFECT'].includes(String(v.rollbackOutcome))||!nonzero(v.rollbackTerminalEvidenceSha256)))))return deny('HISTORICAL_ROLLBACK_STATE_DENIED');
    if(managed&&(!['RESERVED','ISSUED','CONSUMED'].includes(String(v.effectState))||(v.effectState==='CONSUMED'?(!hex(v.effectConsumptionSha256)||v.effectConsumptionSha256==='0'.repeat(64)):v.effectConsumptionSha256!==null)||(v.status==='UNKNOWN'&&v.effectState!=='CONSUMED')||(v.status==='PENDING'&&v.effectState==='CONSUMED')||(v.outcome==='APPLIED'&&v.effectState!=='CONSUMED')))return deny('HISTORICAL_EFFECT_STATE_DENIED');
    const scope=this.#historicalScope(v.originalScope),checkpoint=object(v.checkpoint);if(rollback&&scope.writer!=='MANUAL')return deny('HISTORICAL_ROLLBACK_SCOPE_DENIED');fields(checkpoint,['sequence','hash']);
    if(v.reservationSha256!==reservation||digest(scope)!==reservation||scope.operationNonce!==nonce||
      v.currentRegistrationSha256!==this.#r.registrationSha256||v.effectAuthorized!==false||!sequence(checkpoint.sequence)||!hex(checkpoint.hash)||
      (v.status==='SETTLED'?(!['APPLIED','NO_EFFECT'].includes(String(v.outcome))||!hex(v.terminalEvidenceSha256)||v.terminalEvidenceSha256==='0'.repeat(64)):
        (!['PENDING','UNKNOWN'].includes(String(v.status))||v.outcome!==null||v.terminalEvidenceSha256!==null)))
      return deny('HISTORICAL_RECEIPT_DENIED');
    signal?.throwIfAborted();if(expiresMs<=this.#clock.now())return deny('HISTORICAL_RECEIPT_EXPIRED');
    return Object.freeze({originalScope:scope,status:v.status,reservationSha256:reservation,outcome:v.outcome,
      terminalEvidenceSha256:v.terminalEvidenceSha256,currentRegistrationSha256:this.#r.registrationSha256,
      checkpoint:Object.freeze({...checkpoint}),...(managed?{effectState:v.effectState,effectConsumptionSha256:v.effectConsumptionSha256}:{}),...(rollback?{rollbackState:v.rollbackState,rollbackConsumptionSha256:v.rollbackConsumptionSha256,rollbackOutcome:v.rollbackOutcome,rollbackTerminalEvidenceSha256:v.rollbackTerminalEvidenceSha256}:{}),effectAuthorized:false as const});
  }
  /** Explicit status-only lookup; not a release, retry or admission permit. */
  async readOrdinaryWriterStatus(reservationSha256:string,operationNonce:string,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();if(!this.#durable)return deny('DURABLE_PROVIDER_REQUIRED');
    if(!hex(reservationSha256)||!hex(operationNonce)||operationNonce==='0'.repeat(64))return deny('HISTORICAL_SCOPE_DENIED');
    const {value,expiresMs,assertFresh}=await this.#durable.status('READ_ORDINARY_WRITER_STATUS',
      {reservationSha256,operationNonce,currentRegistrationSha256:this.#r.registrationSha256},signal);
    const result=this.#historicalResult(value,reservationSha256,operationNonce,expiresMs,signal);assertFresh();return result;
  }
  /** Explicit R6 settlement only. The independent provider must verify live
   * current custody, archived original terminal evidence and permanent old-op
   * fence. A prior status or digest is NEVER a permit. No implicit retry. */
  async settleHistoricalOrdinaryWriter(originalScope:unknown,input:OrdinaryWriterSettlement,operatorEvidence:Uint8Array,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();if(!this.#durable)return deny('DURABLE_PROVIDER_REQUIRED');
    if(this.#effect?.installerRollback)return deny('INSTALLER_ROLLBACK_SETTLEMENT_REQUIRED');
    const scope=this.#historicalScope(originalScope),v=object(parse(json(input)));
    fields(v,['reservationSha256','outcome','terminalEvidenceSha256']);
    if(v.reservationSha256!==digest(scope)||!['APPLIED','NO_EFFECT'].includes(String(v.outcome))||
      !hex(v.terminalEvidenceSha256)||v.terminalEvidenceSha256==='0'.repeat(64)||
      !(operatorEvidence instanceof Uint8Array)||operatorEvidence.byteLength<32||operatorEvidence.byteLength>8192)
      return deny('HISTORICAL_SETTLEMENT_DENIED');
    const {value,expiresMs,assertFresh}=await this.#durable.history('SETTLE_HISTORICAL_ORDINARY_WRITER',
      {scope,...v,currentRegistrationSha256:this.#r.registrationSha256,operatorEvidence:Buffer.from(operatorEvidence).toString('base64url')},signal);
    const result=this.#historicalResult(value,String(v.reservationSha256),String(scope.operationNonce),expiresMs,signal);
    if(Object.hasOwn(result,'rollbackState')||result.status!=='SETTLED'||!same(result.originalScope,scope)||result.outcome!==v.outcome||result.terminalEvidenceSha256!==v.terminalEvidenceSha256)
      return deny('HISTORICAL_SETTLEMENT_DENIED');
    assertFresh();return result;
  }
  /** Explicit issuance attempt for isolated acceptance/audit only. This is a
   * mutation, not readback: the server owns independent PG lock and durable
   * one-use reservation. No cached inspectCommittedConsume result accepted.
   * Do not wire to production or return signed ACK bytes to native callers. */
  async requestCommittedAckForAudit(raw:Uint8Array,input:Transition,expected:EffectAck,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();if(!this.#durable)return deny('DURABLE_PROVIDER_REQUIRED');
    const scope=this.#scope(raw),t=object(parse(json(input))),ack=object(parse(json(expected)));
    fields(t,['kind','scope','leaseId','previous','next']);fields(ack,['domain','scope','leaseId','head','state','issuedMs','expiresMs']);
    const prev=object(t.previous),next=object(t.next);fields(prev,['sequence','hash']);fields(next,['sequence','hash']);
    if(t.kind!=='CONSUME'||!uuid(t.leaseId)||!same(t.scope,scope)||!sequence(prev.sequence)||!sequence(next.sequence)||!hex(prev.hash)||!hex(next.hash)||BigInt(next.sequence)!==BigInt(prev.sequence)+1n||next.hash!==digest(['nexowire.lifecycle.transition.v1',prev.sequence,prev.hash,next.sequence,['CONSUME',scope,t.leaseId]])||
      ack.domain!=='nexowire.recovery.consume-ack.v1'||ack.state!=='CONSUMED'||!same(ack.scope,scope)||ack.leaseId!==t.leaseId||!same(ack.head,next))deny('ISSUANCE_CONSUME_SCOPE_DENIED');
    const operationStart=this.#clock.sample();const expiry=validateRecoveryRuntimeFreshness(ack,operationStart.wallMs,scope.deadlineMs);
    const {value:v}=await this.#durable.issuance('ISSUE_COMMITTED_ACK',{transition:t,ack},signal);
    fields(v,['status','ack','issuanceSha256']);
    if(v.status!=='ACK_ISSUED_ONCE'||!hex(v.issuanceSha256))deny('ISSUANCE_RECEIPT_DENIED');
    const signed=verifiedEnvelope(v.ack,publicKey(this.#ackPublic));
    if(!same(signed.value,ack))deny('ISSUANCE_ACK_DENIED');
    this.#w.verifyAckSignature(Buffer.from(signed.envelope.payload,'base64url'),Buffer.from(signed.envelope.signature,'base64url'),this.#ackPublic.publicKeyPem,ack as unknown as EffectAck);
    signal?.throwIfAborted();if(expiry<=this.#clock.checked(operationStart).expiryNow)deny('ISSUANCE_ACK_EXPIRED');
    return Object.freeze({status:'ACK_ISSUED_ONCE_AUDIT_ONLY' as const,issuanceSha256:v.issuanceSha256,effectAuthorized:false as const});
  }
  /** Bind the existing authenticated client to the existing lifecycle
   * transaction contract. Exact original bytes are captured once. This
   * does not expose a signer, permit, terminal authority or prelogin gate.
   * The separately enrolled native terminal verifier is still required.
   */
  bindLifecycleWitnessTransactions(pool:DispatchStorePool,raw:Uint8Array):Pick<IndependentRecoveryBoundary,'admit'|'verifyLocked'|'preparePending'|'compareAndAppend'|'freezeUnknown'|'readback'>{
    const bytes=Buffer.from(raw),scope=this.#scope(bytes),w=this.#w;
    const check=(t:Transition)=>{if(!same(t.scope,scope)||t.kind!=='CONSUME')deny('LIFECYCLE_CONSUME_SCOPE_DENIED');};
    return Object.freeze({
      admit:async(input:Uint8Array)=>{if(!Buffer.from(input).equals(bytes))return deny('AUTHORIZATION_SCOPE_DENIED');return this.admit(bytes);},
      verifyLocked:(db:DispatchStoreConnection,s:Scope,h:Head)=>this.verifyLocked(db,bytes,s,h),
      preparePending:(t:Transition)=>{check(t);return w.preparePending(t);},
      compareAndAppend:(t:Transition)=>{check(t);return w.compareAndAppend(t);},
      freezeUnknown:(t:Transition,reason:string)=>{check(t);return w.freezeUnknown(t,reason);},
      readback:(t:Transition)=>{check(t);return createRecoveryCommitReadback(pool,w).readback(t);}
    });
  }
  /** Observe the original committed CONSUME using a fresh service-owned PG
   * transaction and the existing authenticated witness readback. This is
   * status, not a reservation or signed consent. The future issuer must
   * independently hold the common PG lock across its own durable reservation;
   * this completed observation must never be used as a cached permit. */
  async inspectCommittedConsume(pool:DispatchStorePool,raw:Uint8Array,input:Transition,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const scope=this.#scope(raw),t=object(parse(json(input)));
    fields(t,['kind','scope','leaseId','previous','next']);
    if(t.kind!=='CONSUME'||!uuid(t.leaseId)||!same(t.scope,scope))deny('ISSUANCE_CONSUME_SCOPE_DENIED');
    const transition=t as unknown as Transition,operationStart=this.#clock.sample();
    await createRecoveryCommitReadback(pool,this.#w).readback(transition);
    signal?.throwIfAborted();if(scope.deadlineMs<=this.#clock.checked(operationStart).expiryNow)deny('ISSUANCE_CONSUME_EXPIRED');
    return Object.freeze({status:'COMMITTED_CONSUME_MATCHED_NO_ISSUANCE' as const,transitionSha256:digest(['nexowire.lifecycle.pending.v1',transition]),head:Object.freeze({...transition.next}),issuanceReserved:false as const,effectAuthorized:false as const});
  }
  /** Signature verification only; NOT native effect verification. The real
   * remote signer must persist one-use issuance in the existing witness record
   * before signing; never reissue after a lost reply. No signer route here. */
  verifyAckForAudit(bytes:Uint8Array,signature:Uint8Array,publicKeyPem:string,expected:EffectAck){
    if(!registeredScopeFields.every(k=>expected.scope[k]===this.#r[k])||expected.scope.signerSpkiSha256!==this.#issuerPin||!hex(expected.scope.envelopeSha256))deny('ACK_SCOPE_DENIED');this.#w.verifyAckSignature(bytes,signature,publicKeyPem,expected);return Object.freeze({status:'ACK_SIGNATURE_MATCHED_NOT_EFFECT_AUTHORIZATION' as const,effectAuthorized:false as const});
  }
  /** Additional reject-only correspondence check for the existing registered
   * NWJOB6 task adapter. The current registration must come from the existing
   * independent authenticated registration authority, NOT an operation
   * request. This method compares it with this provider's immutable configured
   * registration; it does not authenticate the source of that snapshot.
   * No bootEpoch=bootId inference, signer/ledger/pipe access or consumption.
   * It is not an admission or receipt and must not replace live native task,
   * boot association, assignment, durable checkpoint or restore verification.
   */
  assertRegisteredScheduledTaskReviewIdentity(current:RecoveryRuntimeRegistration,
    task:Readonly<{deviceId:string;installationId:string;bootEpoch:string}>):void{
    assertOutsideLegacyObserver();
    const r=object(parse(json(current))),t=object(parse(json(task)));
    fields(r,registrationFields);
    if(!same(r,this.#r)||t.deviceId!==this.#r.deviceId||t.installationId!==this.#r.installationId||
       !uuid(t.bootEpoch)||!nonzero(this.#r.registrationSha256))
      deny('SCHEDULED_TASK_REGISTRATION_DENIED');
  }
  /** Reject-only matching against the actual immutable provider enrollment.
   * The caller must independently authenticate the live peer, registration,
   * and role-specific native custody. Matching configured pins is not proof
   * that the caller holds the peer key, HANDLE, task or transaction lock.
   */
  assertOperationParticipantReviewIdentity(role:OperationSpecificReviewWriter,input:OperationParticipantReviewIdentity):void{
    assertOutsideLegacyObserver();
    const p=structuredClone(input),r=object(parse(json(p.registration)));
    fields(r,registrationFields);
    if(!operationSpecificWriters.includes(role)||!this.#durable||!same(r,this.#r)||
       p.tenantId!==this.#durable.tenantId||!nonzero(p.principalSha256)||!nonzero(p.participantSignerSpkiSha256))
      return deny('OPERATION_PARTICIPANT_REVIEW_DENIED');
    const cert=new X509Certificate(this.#participantReviewCerts[role]);
    if(sha(cert.raw)!==p.principalSha256||
       sha(this.#writerKeys[role].export({type:'spki',format:'der'}))!==p.participantSignerSpkiSha256)
      deny('OPERATION_PARTICIPANT_REVIEW_DENIED');
  }
  /** Additional scheduler-role identity comparison before the existing AI05
   * registered-use adapter. The independent boot association, task/assignment
   * custody and restore-safe consumption remain mandatory at that provider.
   * No use-ledger call, reserve, release, signer or execution grant here.
   */
  assertRegisteredScheduledTaskParticipantReviewIdentity(role:'SCHEDULER_FORWARD'|'SCHEDULER_RELEASE',
    current:RecoveryRuntimeRegistration,task:Readonly<{deviceId:string;installationId:string;bootEpoch:string}>,
    participant:OperationParticipantReviewIdentity):void{
    if(role!=='SCHEDULER_FORWARD'&&role!=='SCHEDULER_RELEASE')return deny('SCHEDULED_TASK_REGISTRATION_DENIED');
    this.assertRegisteredScheduledTaskReviewIdentity(current,task);
    if(!same(current,participant.registration))return deny('SCHEDULED_TASK_REGISTRATION_DENIED');
    this.assertOperationParticipantReviewIdentity(role,participant);
  }
  /** Same caller-owned transaction, existing signed witness, status only.
   * The caller already owns the authority/grant/claim or lease locks.
   * PID/XID continuity is not independent tuple-lock attestation. No extra
   * pool, lock acquisition, native callback, signer, mutation or permit.
   */
  async reviewAnchoredOperationContextLocked(db:DispatchStoreConnection,role:OperationSpecificReviewWriter,
    participant:OperationParticipantReviewIdentity,inputHead:Head,witness:ProtectedRecoveryWitnessReadback,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();
    const p=structuredClone(participant),h=Object.freeze({...inputHead}),r=this.#r,start=this.#clock.sample();
    this.assertOperationParticipantReviewIdentity(role,p);
    fields(object(h),['sequence','hash']);
    if(witness!==this.#w||!sequence(h.sequence)||!nonzero(h.hash))return deny('OPERATION_REVIEW_ANCHOR_DENIED');
    const one=async(sql:string,values?:unknown[])=>{
      signal?.throwIfAborted();const result=await db.query(sql,values);
      if(result.rows.length!==1||!result.rows[0])return deny('OPERATION_REVIEW_TRANSACTION_DENIED');
      return result.rows[0];
    };
    const identity=async()=>{
      const v=await one("SELECT pg_backend_pid()::text AS pid,pg_current_xact_id_if_assigned()::text AS xid");
      if(!positive(v.pid)||!positive(v.xid))return deny('OPERATION_REVIEW_TRANSACTION_DENIED');
      return String(v.pid)+'/'+String(v.xid);
    };
    const anchor=async()=>{
      const v=await one("SELECT lifecycle_store_id,lifecycle_sequence::text AS lifecycle_sequence,lifecycle_head,max_seen_ms::text AS max_seen_ms,FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint::text AS now_ms FROM core_dispatch.authorities WHERE authority_id=$1",[r.authorityId]);
      if(v.lifecycle_store_id!==r.storeId||v.lifecycle_sequence!==h.sequence||v.lifecycle_head!==h.hash||
         !positive(v.max_seen_ms)||!positive(v.now_ms)||BigInt(v.max_seen_ms)>BigInt(v.now_ms)||
         !Number.isSafeInteger(Number(v.now_ms)))return deny('OPERATION_REVIEW_ANCHOR_DENIED');
      return {maxSeenMs:v.max_seen_ms,now:Number(v.now_ms)};
    };
    const transactionIdentity=await identity(),before=await anchor(),current=await this.#w.current(),after=await anchor();
    const lastIdentity=await identity(),time=this.#clock.checked(start);
    if(lastIdentity!==transactionIdentity||before.maxSeenMs!==after.maxSeenMs||after.now<before.now||
       current.authorityId!==r.authorityId||current.storeId!==r.storeId||current.state!=='COMMITTED'||
       !same(current.head,h)||current.ownerAccountId!==r.ownerAccountId||current.ownerEpoch!==r.ownerEpoch||
       current.directoryHead!==r.directoryHead||!nonzero(current.transitionSha256))return deny('OPERATION_REVIEW_ANCHOR_DENIED');
    const expiresMs=Math.min(current.expiresMs,start.wallMs+2500);
    signal?.throwIfAborted();if(expiresMs<=time.expiryNow)return deny('OPERATION_REVIEW_ANCHOR_DENIED');
    return Object.freeze({status:'ANCHORED_OPERATION_CONTEXT_REVIEW_ONLY' as const,transactionIdentity,
      transitionSha256:current.transitionSha256,checkedAtMs:after.now,expiresMs,
      nativeCustodyVerified:false as const,runtimeAuthorized:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
  }
  /** Share the exact configured clock, not a caller timestamp or new loader. */
  runtimeClock():RuntimeClock{return this.#clock;}
  /** Bind read-only evidence clocks in the existing configuration, before any
   * listeners/pools are created. No writer or activation permission. */
  bindCompositionClock(c:ProtectedTransferServicesStartup):ProtectedTransferServicesStartup{
    this.assertComposition(c);const clock=this.#clock;
    if(!this.#w.matchesRuntimeClock(clock)||c.selection.nativeEvidence?.clock!==undefined&&c.selection.nativeEvidence.clock!==clock||c.core.nativeCompletion?.clock!==undefined&&c.core.nativeCompletion.clock!==clock)deny('COMPOSITION_CLOCK_DIVERGED');
    return Object.freeze({...c,selection:Object.freeze({...c.selection,nativeEvidence:Object.freeze({...c.selection.nativeEvidence,clock})}),core:Object.freeze({...c.core,nativeCompletion:c.core.nativeCompletion===undefined?undefined:Object.freeze({...c.core.nativeCompletion,clock})})});
  }
  /** Validate existing three-listener configuration without opening pools or
   * listeners. Do not replace existing provenance or transfer callbacks. */
  assertComposition(c:ProtectedTransferServicesStartup){const r=this.#r,s=c.selection.authority.scope;
    if(c.core.authorityId!==r.authorityId||c.transfer.authority.authorityId!==r.authorityId||c.transfer.server.authorityId!==r.authorityId||s.authorityId!==r.authorityId||s.deviceId!==r.deviceId||s.ownerId!==r.grantOwnerId||s.deviceEpoch!==r.deviceEpoch||s.sessionEpoch!==r.sessionEpoch||String(s.ownerEpoch)!==r.ownerEpoch||String(s.generation)!==r.generation||c.startupScope.ownerId!==r.grantOwnerId||c.startupScope.targetDeviceId!==r.deviceId||c.transfer.authority.recoveryWitness!==this.#w||c.selection.authority.legacyWitness!==this.#w||c.core.recoveryWitness!==this.#w)deny('COMPOSITION_SCOPE_DENIED');
  }
}

const rebootDomain='nexowire.owner-directory.reboot-recovery.v1';
const rebootAdminDomain='nexowire.owner-directory.device-set.v1';
const rebootFields=['domain','tenantId','authorityId','storeId','deviceSetSha256','baseRuntimeRegistrationSha256','previousRecoverySha256','reservationSha256','operationNonce','originalScopeSha256','runtimeRegistration','issuedMs','expiresMs'];
const registrationFields=[...registeredScopeFields,...registrationIds,'directoryGeneration','registrationSha256'];
const rebootChanges=['bootId','sessionEpoch','deviceEpoch','generation','registrationSha256'];
const enrollmentDomain='nexowire.owner-directory.recovery-enrollment.v1';
export interface RecoveryRebootAdminConfig{
  /** Separately provisioned admin certificate and pinned directory signer. */
  endpoint:RecoveryProviderEndpoint;
  registryOperator:PublicSigner;
  /** Independently enrolled R8 certificate authority and base device identity. */
  recoveryEnrollment?:Readonly<{signer:PublicSigner;fileIdentitySha256:string;basePrincipals:readonly string[]}>;
  baseRegistration:RecoveryRuntimeRegistration;
  tenantId:string;
  deviceSetSha256:string;
  preciseClock?:RecoveryPreciseClockConfig;
  sharedClock?:RuntimeClock;
}
export type RecoveryRebootDecision=Readonly<{payload:string;signature:string}>;
export type RecoveryRebootOriginal=Readonly<{reservationSha256:string;operationNonce:string;originalScopeSha256:string}>;
/** R7 admin-only exact existing registry channel. No issuer or normal rotation.
 * A successful registration/read has no settlement or effect authorization. */
export class ProtectedRecoveryRebootAdmin{
  readonly #base:RecoveryRuntimeRegistration;
  readonly #tenant:string;
  readonly #set:string;
  readonly #operator:KeyObject;
  readonly #clock:RuntimeClock;
  readonly #rpc:ReturnType<typeof channel>;
  readonly #adminPrincipal:string;
  readonly #enrollment?:Readonly<{key:KeyObject;file:string;principals:readonly string[]}>;
  constructor(c:RecoveryRebootAdminConfig){
    const b=object(parse(json(c.baseRegistration)));fields(b,registrationFields);
    if(![...registrationIds,'authorityId','storeId','ownerAccountId','deviceId','installationLineageId','resourceId','bootId','sessionEpoch'].every(k=>uuid(b[k]))||
      !['ownerEpoch','generation','directoryGeneration'].every(k=>positive(b[k]))||
      !hex(b.directoryHead)||!hex(b.registrationSha256)||!uuid(c.tenantId)||!hex(c.deviceSetSha256)||
      new Set([c.endpoint.spkiSha256,c.endpoint.serverSpkiSha256,c.registryOperator.spkiSha256]).size!==3)deny('REBOOT_ADMIN_CONFIG_DENIED');
    this.#base=Object.freeze({...b}) as RecoveryRuntimeRegistration;this.#tenant=c.tenantId;this.#set=c.deviceSetSha256;
    this.#operator=publicKey(c.registryOperator);this.#clock=resolveRecoveryRuntimeClock(c.preciseClock,c.sharedClock);
    this.#adminPrincipal=sha(new X509Certificate(c.endpoint.clientCertificatePem).raw);
    if(c.recoveryEnrollment!==undefined){
      const e=c.recoveryEnrollment,principals=Array.from(e.basePrincipals);
      if(!hex(e.fileIdentitySha256)||e.fileIdentitySha256==='0'.repeat(64)||!principals.length||principals.length>128||
        new Set(principals).size!==principals.length||!principals.every(p=>hex(p)&&p!=='0'.repeat(64)&&p!==this.#adminPrincipal)||
        [c.endpoint.spkiSha256,c.endpoint.serverSpkiSha256,c.registryOperator.spkiSha256].includes(e.signer.spkiSha256))deny('REBOOT_ENROLLMENT_CONFIG_DENIED');
      this.#enrollment=Object.freeze({key:publicKey(e.signer),file:e.fileIdentitySha256,principals:Object.freeze(principals)});
    }
    this.#rpc=channel(c.endpoint,'/v1/directory/devices',rebootAdminDomain,this.#base,this.#clock,'reboot-admin');
  }
  #record(input:RecoveryRebootDecision,original:RecoveryRebootOriginal,previous:RecoveryRebootDecision|undefined,register:boolean,certificateChange=false):{env:RecoveryRebootDecision;current:RecoveryRuntimeRegistration;expiresMs:number;reservationSha256:string;recoveryPrincipalSha256?:string;promotionRootSha256?:string}{
    const env=object(parse(json(input)));fields(env,['payload','signature']);
    if(typeof env.payload!=='string'||env.payload.length>24000||!/^[A-Za-z0-9_-]+$/.test(env.payload)||
      typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))return deny('REBOOT_DECISION_DENIED');
    const raw=Buffer.from(env.payload,'base64url'),sig=Buffer.from(env.signature,'base64url');
    if(raw.toString('base64url')!==env.payload||sig.length!==64||sig.toString('base64url')!==env.signature||
      !verify(null,Buffer.concat([Buffer.from(rebootDomain),Buffer.from([0]),raw]),this.#operator,sig))return deny('REBOOT_DECISION_DENIED');
    const v=object(parse(raw.toString('utf8')));fields(v,[...rebootFields,...['recoveryPrincipalSha256','promotionRootSha256'].filter(k=>Object.hasOwn(v,k))]);
    for(const k of ['recoveryPrincipalSha256','promotionRootSha256'])if(Object.hasOwn(v,k)&&(!hex(v[k])||v[k]==='0'.repeat(64)))deny('REBOOT_DECISION_DENIED');
    if(v.recoveryPrincipalSha256!==undefined&&(!this.#enrollment||v.recoveryPrincipalSha256===this.#adminPrincipal))deny('REBOOT_ENROLLMENT_CONFIG_DENIED');
    const rr=object(v.runtimeRegistration);fields(rr,registrationFields.filter(k=>k!=='registrationSha256'));
    const o=object(parse(json(original)));fields(o,['reservationSha256','operationNonce','originalScopeSha256']);
    const now=this.#clock.now(),i=v.issuedMs,e=v.expiresMs,b=this.#base;
    if(!raw.equals(Buffer.from(json(v)))||v.domain!==rebootDomain||v.tenantId!==this.#tenant||v.authorityId!==b.authorityId||v.storeId!==b.storeId||
      v.deviceSetSha256!==this.#set||v.baseRuntimeRegistrationSha256!==digest(b)||!hex(v.previousRecoverySha256)||
      !Object.keys(o).every(k=>hex(o[k])&&o[k]!=='0'.repeat(64)&&o[k]===v[k])||o.reservationSha256!==o.originalScopeSha256||
      !registrationFields.filter(k=>!rebootChanges.includes(k)).every(k=>rr[k]===b[k as keyof RecoveryRuntimeRegistration])||
      !['bootId','sessionEpoch','deviceEpoch'].every(k=>uuid(rr[k])&&rr[k]!==b[k as keyof RecoveryRuntimeRegistration])||
      !positive(rr.generation)||BigInt(rr.generation as string)<=BigInt(b.generation)||
      typeof i!=='number'||typeof e!=='number'||!Number.isSafeInteger(i)||!Number.isSafeInteger(e)||i>now||e<=i||e-i>30000||
      (register&&e<=now))return deny('REBOOT_DECISION_DENIED');
    if(register){
      const prior=previous?this.#record(previous,original,undefined,false):undefined,p=prior?.current??b;
      if(!certificateChange&&v.recoveryPrincipalSha256!==prior?.recoveryPrincipalSha256)deny('REBOOT_ENROLLMENT_REQUIRED');
      if(v.previousRecoverySha256!==(previous?p.registrationSha256:'0'.repeat(64))||
        BigInt(rr.generation as string)!==BigInt(p.generation)+1n||
        !(['bootId','sessionEpoch','deviceEpoch'].every(k=>rr[k]!==p[k as keyof RecoveryRuntimeRegistration])||(certificateChange&&prior&&['bootId','sessionEpoch','deviceEpoch'].every(k=>rr[k]===p[k as keyof RecoveryRuntimeRegistration]))))return deny('REBOOT_CHAIN_DENIED');
    }
    const current=Object.freeze({...rr,registrationSha256:digest(v)}) as RecoveryRuntimeRegistration;
    return {env:Object.freeze({payload:env.payload,signature:env.signature}),current,expiresMs:e,reservationSha256:String(o.reservationSha256),recoveryPrincipalSha256:typeof v.recoveryPrincipalSha256==='string'?v.recoveryPrincipalSha256:undefined,promotionRootSha256:typeof v.promotionRootSha256==='string'?v.promotionRootSha256:undefined};
  }
  #result(reply:Awaited<ReturnType<ReturnType<typeof channel>>>,record:{current:RecoveryRuntimeRegistration;expiresMs:number;reservationSha256:string},register:boolean){
    const v=reply.value;fields(v,['currentRegistration','registrationSha256','reservationSha256','authorityGranted','effectAuthorized','settlementAuthorized']);
    if(!same(v.currentRegistration,record.current)||v.registrationSha256!==record.current.registrationSha256||
      v.reservationSha256!==record.reservationSha256||v.authorityGranted!==false||v.effectAuthorized!==false||v.settlementAuthorized!==false||
      (register&&record.expiresMs<=this.#clock.now()))return deny('REBOOT_RECEIPT_DENIED');
    reply.assertFresh();
    return Object.freeze({status:'REBOOT_RECOVERY_REGISTERED_STATUS_ONLY' as const,currentRegistration:record.current,
      reservationSha256:record.reservationSha256,registrationSha256:record.current.registrationSha256,
      authorityGranted:false as const,effectAuthorized:false as const,settlementAuthorized:false as const});
  }
  async registerRebootRecovery(decision:RecoveryRebootDecision,original:RecoveryRebootOriginal,previous?:RecoveryRebootDecision,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();const r=this.#record(decision,original,previous,true);
    const reply=await this.#rpc('REGISTER_REBOOT_RECOVERY',{decision:r.env},signal);return this.#result(reply,r,true);
  }
  /** The enrollment authority signs a fresh nonce before submission.
   * No callback, local signer, reissue, or automatic certificate enrollment. */
  async registerRebootRecoveryWithEnrollment(decision:RecoveryRebootDecision,original:RecoveryRebootOriginal,enrollmentDecision:RecoveryRebootDecision,previous?:RecoveryRebootDecision,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();const pin=this.#enrollment;
    if(!pin)return deny('REBOOT_ENROLLMENT_CONFIG_DENIED');
    const start=this.#clock.sample(),r=this.#record(decision,original,previous,true,true);
    const prior=previous?this.#record(previous,original,undefined,false):undefined;
    const previousPrincipals=prior?.recoveryPrincipalSha256===undefined?pin.principals:[prior.recoveryPrincipalSha256];
    const env=object(parse(json(enrollmentDecision)));fields(env,['payload','signature']);
    if(typeof env.payload!=='string'||env.payload.length>16000||!/^[A-Za-z0-9_-]+$/.test(env.payload)||
      typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))return deny('REBOOT_ENROLLMENT_DENIED');
    const raw=Buffer.from(env.payload,'base64url'),sig=Buffer.from(env.signature,'base64url');
    if(raw.toString('base64url')!==env.payload||sig.toString('base64url')!==env.signature||sig.length!==64||
      !verify(null,Buffer.concat([Buffer.from(enrollmentDomain),Buffer.from([0]),raw]),pin.key,sig))return deny('REBOOT_ENROLLMENT_DENIED');
    const e=object(parse(raw.toString('utf8'))),expected={domain:enrollmentDomain,decision:'RECOVERY_CERTIFICATE_REPLACEMENT_ONLY',
      tenantId:this.#tenant,authorityId:this.#base.authorityId,storeId:this.#base.storeId,deviceId:r.current.deviceId,
      installationLineageId:r.current.installationLineageId,reservationSha256:r.reservationSha256,
      originalScopeSha256:original.originalScopeSha256,fileIdentitySha256:pin.file,recordSha256:r.current.registrationSha256,
      nonce:e.nonce,previousPrincipals,newPrincipalSha256:r.recoveryPrincipalSha256,oldPrincipalsRevoked:true,possessionVerified:true};
    fields(e,[...Object.keys(expected),'issuedMs','expiresMs']);
    if(!raw.equals(Buffer.from(json(e)))||!Object.entries(expected).every(([k,v])=>same(e[k],v))||!hex(e.nonce)||e.nonce==='0'.repeat(64)||
      !hex(r.recoveryPrincipalSha256)||previousPrincipals.includes(r.recoveryPrincipalSha256)||pin.principals.includes(r.recoveryPrincipalSha256))return deny('REBOOT_ENROLLMENT_DENIED');
    const time=this.#clock.checked(start),expiry=validateRecoveryRuntimeFreshness(e,time.now,Math.min(r.expiresMs,time.now+5000),time.expiryNow);
    signal?.throwIfAborted();
    const reply=await this.#rpc('REGISTER_REBOOT_RECOVERY',{decision:r.env,enrollmentDecision:Object.freeze({payload:env.payload,signature:env.signature})},signal,e.nonce);
    if(expiry<=this.#clock.checked(start).expiryNow)return deny('REBOOT_ENROLLMENT_EXPIRED');
    return this.#result(reply,r,true);
  }
  /** Explicit lookup after lost reply. Requires the original signed record;
   * no automatic retry, re-registration or expiry-based settlement. */
  async readRebootRecovery(decision:RecoveryRebootDecision,original:RecoveryRebootOriginal,signal?:AbortSignal){
    assertOutsideLegacyObserver();signal?.throwIfAborted();const r=this.#record(decision,original,undefined,false);
    const reply=await this.#rpc('READ_REBOOT_RECOVERY',{deviceId:r.current.deviceId,reservationSha256:r.reservationSha256},signal);
    return this.#result(reply,r,false);
  }
  /** Separate device credentials. Only two historical methods are exposed.
   * The provider still checks current boot, original archive, current consent,
   * permanent old-operation fence and live custody on each invocation. */
  async historicalClient(c:RecoveryRuntimeProviderConfig,decision:RecoveryRebootDecision,original:RecoveryRebootOriginal,signal?:AbortSignal){
    if(!c.durableOperations||c.durableOperations.supervisorStatusPipe!==undefined||c.durableOperations.ordinaryEffect!==undefined||c.durableOperations.tenantId!==this.#tenant||
      sha(new X509Certificate(c.durableOperations.writer.clientCertificatePem).raw)===this.#adminPrincipal)return deny('REBOOT_DEVICE_CREDENTIAL_REQUIRED');
    const expected=Object.freeze({...original});
    const live=await this.readRebootRecovery(decision,expected,signal);
    const record=this.#record(decision,expected,undefined,false),principal=sha(new X509Certificate(c.durableOperations.writer.clientCertificatePem).raw);
    if(!same(c.registration,live.currentRegistration))return deny('REBOOT_CURRENT_REGISTRATION_DENIED');
    if(record.recoveryPrincipalSha256!==undefined&&(principal!==record.recoveryPrincipalSha256||c.durableOperations.fileIdentitySha256!==this.#enrollment?.file))return deny('REBOOT_DEVICE_CREDENTIAL_REQUIRED');
    const p=new ProtectedRecoveryRuntimeAdmission(c);
    const reservation=expected.reservationSha256,nonce=expected.operationNonce;
    return Object.freeze({
      readStatus:(active?:AbortSignal)=>p.readOrdinaryWriterStatus(reservation,nonce,active),
      settle:(scope:unknown,v:OrdinaryWriterSettlement,evidence:Uint8Array,active?:AbortSignal)=>{
        if(v.reservationSha256!==reservation||digest(scope)!==reservation||object(scope).operationNonce!==nonce)return deny('REBOOT_ORIGINAL_SCOPE_DENIED');
        return p.settleHistoricalOrdinaryWriter(scope,v,evidence,active);
      },
      effectAuthorized:false as const
    });
  }
}

/** Preparation only. Actual startup factory and all old checks remain intact.
 * The provider persistence and native supervision gates are still external. */
export async function prepareProtectedRecoveryRuntimeComposition(c:ProtectedTransferServicesStartup,provider:ProtectedRecoveryRuntimeAdmission,raw:Uint8Array,signal?:AbortSignal){
  assertOutsideLegacyObserver();if(!(provider instanceof ProtectedRecoveryRuntimeAdmission))deny('PROVIDER_REQUIRED');provider.bindCompositionClock(c);const custody=await provider.readAckCustody(raw,signal);provider.assertComposition(c);signal?.throwIfAborted();return Object.freeze({status:'PROVIDER_COMPOSITION_EVIDENCE_MATCHED' as const,custody,runtimeAuthorized:false as const,activationAuthorized:false as const,releaseAuthorized:false as const,effectAuthorized:false as const});
}
