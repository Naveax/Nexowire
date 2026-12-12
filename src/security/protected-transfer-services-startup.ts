import {isIP} from 'node:net';
import {createPublicKey} from 'node:crypto';
import {ProtectedRecoveryWitnessReadback} from './recovery-provider-readback.js';
import {ProtectedRecoveryRuntimeAdmission} from './recovery-provider-runtime-admission.js';
import {withLegacyAdmissionLocked} from './recovery-legacy-admission.js';
import {createPostgresProtectedTransferService} from './protected-transfer-service.js';
import {createPostgresHelperSelectionService} from './protected-helper-selection-service.js';
import {createProtectedPostgresDispatchPool} from '../agent/protected-postgres-dispatch-pool.js';
import {bindHelperRollbackGuard,type HelperRollbackGuardConfig} from './protected-helper-rollback-guard.js';
import {assertHelperSelectionStartup,composeHelperSelectionRevokeDrain} from './protected-helper-services-startup.js';
import {startProtectedBrokerDispatchService,type ProtectedBrokerDispatchServiceOptions} from '../agent/protected-broker-dispatch-service.js';
import type {LargeTransferScope} from '../mcp/durable-large-transfer.js';

type TransferConfig=Parameters<typeof createPostgresProtectedTransferService>[0];
type SelectionConfig=Parameters<typeof createPostgresHelperSelectionService>[0];
type Database=TransferConfig['database'];
type RevokeRequest=Parameters<ProtectedBrokerDispatchServiceOptions['verifyNativeDrain']>[0];
export interface ProtectedTransferServicesStartup {
  /** Explicit anchored R6 composition request. Never a legacy startup permit.
   * Until the actual protected supervisor and all anchored writers are bound,
   * the real factory must reject this mode before opening a pool/listener. */
  r6RuntimeAdmission?:ProtectedRecoveryRuntimeAdmission;
  transfer:TransferConfig;
  selection:SelectionConfig;
  /** Required independent AI02 reviewed SQLite rollback authority. */
  rollbackGuard:HelperRollbackGuardConfig;
  core:ProtectedBrokerDispatchServiceOptions;
  transferHost:string;
  transferPort:number;
  selectionHost:string;
  selectionPort:number;
  startupScope:LargeTransferScope;
  /** Independent permanent drain of the target Publisher/runtime and helper
   * lifecycle effects, scoped to the actual revoke. Never a socket ACK or
   * empty DB result. Must not call a selection READ while CORE holds its lock. */
  verifyTransferRuntimeDrain:(request:RevokeRequest,signal?:AbortSignal)=>Promise<boolean>;
}
const sameDatabase=(a:Database,b:Database)=>a.host===b.host&&a.port===b.port&&a.database===b.database&&a.caPem===b.caPem;
const endpoint=(host:string,port:number)=>typeof host==='string'&&isIP(host)!==0&&Number.isInteger(port)&&port>0&&port<=65535;
type Listener=ReturnType<typeof createPostgresProtectedTransferService>['server'];
async function listen(server:Listener,host:string,port:number){
  await new Promise<void>((resolve,reject)=>{
    const failed=()=>reject(Error('TRANSFER_AUTHORITY_LISTEN_FAILED'));
    server.once('error',failed);
    server.listen({host,port,exclusive:true},()=>{server.off('error',failed);resolve();});
  });
  const address=server.address();
  if(!address||typeof address==='string')throw Error('TRANSFER_AUTHORITY_LISTEN_FAILED');
  return address;
}
/** This is a configuration denial only. Distinct public keys are not
 * evidence of key custody or an independently installed OS observer. */
export function assertIndependentRecoverySigner(config:{
  recoveryObserverPublicKeyPem:string;
  coreObserverPublicKeyPem:string;
  coreDispatchPrivateKeyPem:string;
  helperObserverPublicKeyPem:string;
}):void{
  const publicSpki=(pem:string)=>{
    if(typeof pem!=='string'||!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/.test(pem))
      throw Error('TRANSFER_RECOVERY_PUBLIC_KEY_REQUIRED');
    const key=createPublicKey(pem);
    if(key.asymmetricKeyType!=='ed25519')throw Error('TRANSFER_RECOVERY_SIGNER_INVALID');
    return key.export({type:'spki',format:'der'});
  };
  const recovery=publicSpki(config.recoveryObserverPublicKeyPem);
  const core=publicSpki(config.coreObserverPublicKeyPem);
  const helper=publicSpki(config.helperObserverPublicKeyPem);
  const dispatch=createPublicKey(config.coreDispatchPrivateKeyPem);
  if(dispatch.asymmetricKeyType!=='ed25519')throw Error('TRANSFER_RECOVERY_SIGNER_INVALID');
  if([core,helper,dispatch.export({type:'spki',format:'der'})].some(key=>recovery.equals(key)))
    throw Error('TRANSFER_RECOVERY_SIGNER_NOT_INDEPENDENT');
}

/** Off-host production entrypoint. Three actual TLS listeners share the
 * independent authority row. No implicit enrollment, migration, signing,
 * native evidence issuer, or local fallback. */
export async function startProtectedTransferAndCoreServices(config:ProtectedTransferServicesStartup){
  // SEC-E7-EFFECT-01: the production entrypoint is never the compatibility
  // listener factory. Missing, forged, or omitted R6 enrollment must fail
  // before reading any legacy config, opening a pool, or binding a socket.
  // An instanceof match alone is not a permit: bindCompositionClock uses the
  // provider's private runtime state and cannot be satisfied by a plain object.
  if(config?.r6RuntimeAdmission===undefined)
    throw Error('TRANSFER_PROTECTED_R6_ADMISSION_REQUIRED');
  // Preserve the existing malformed-R6 error contract for AI02 callers.
  // An explicit mock/JSON object is still never an admission provider.
  if(!(config.r6RuntimeAdmission instanceof ProtectedRecoveryRuntimeAdmission))
    throw Error('TRANSFER_R6_PROVIDER_REQUIRED');
  config.r6RuntimeAdmission.bindCompositionClock(config);
  // Anchored production still requires actual AI01 native supervisor/owner
  // custody and all registered writers. This denial must not be removed by
  // treating signed readback or compatibility mode as activation.
  throw Error('TRANSFER_R6_ANCHORED_WRITER_SUPERVISOR_REQUIRED');
}

/** LEGACY UNANCHORED COMPATIBILITY ONLY, not a production admission path.
 * Retains old fixture/legacy behavior under an explicit different name; no
 * R6 admission/evidence can ever be passed into this compatibility route.
 * Production callers MUST use startProtectedTransferAndCoreServices.
 * This function does not provide anchored production authority or acceptance.
 */
export async function startUnanchoredLegacyTransferAndCoreServices(config:ProtectedTransferServicesStartup){
  if(config?.r6RuntimeAdmission!==undefined)
    throw Error('TRANSFER_LEGACY_R6_MODE_CONFLICT');
  const {core,transfer,selection,transferHost,transferPort,selectionHost,selectionPort,startupScope}=config;
  const scope=selection?.authority?.scope;
  if(!core||!transfer||!selection||!scope||!startupScope||!transfer.database||!core.database||!selection.database||
    !transfer.authority||!transfer.server||core.authorityId!==transfer.authority.authorityId||
    core.authorityId!==transfer.server.authorityId||core.authorityId!==scope.authorityId||
    scope.ownerId!==startupScope.ownerId||scope.deviceId!==startupScope.targetDeviceId||
    !sameDatabase(core.database,transfer.database)||!sameDatabase(core.database,selection.database)||
    !config.rollbackGuard||typeof core.verifyNativeDrain!=='function'||typeof core.readNativeDrainProof!=='function'||typeof config.verifyTransferRuntimeDrain!=='function'||
    typeof transfer.server.verifyIndependentProvenance!=='function'||typeof selection.authority.verifyProvenance!=='function'||
    !endpoint(transferHost,transferPort)||!endpoint(selectionHost,selectionPort)||
    new Set([core.port,transferPort,selectionPort]).size!==3)
    throw Error('TRANSFER_CORE_SHARED_AUTHORITY_STARTUP_REQUIRED');
  // Bind before any DB pool or listener exists. No raw selection fallback.
  if(!core.nativeCompletion)throw Error('TRANSFER_CORE_NATIVE_COMPLETION_POLICY_REQUIRED');
  assertIndependentRecoverySigner({
    recoveryObserverPublicKeyPem:config.rollbackGuard.observerPublicKeyPem,
    coreObserverPublicKeyPem:core.nativeCompletion.observerPublicKeyPem,
    coreDispatchPrivateKeyPem:core.privateKeyPem,
    helperObserverPublicKeyPem:selection.nativeEvidence.observerPublicKeyPem,
  });
  const guardedEvidence=bindHelperRollbackGuard(selection.nativeEvidence,config.rollbackGuard);
  const witness=transfer.authority.recoveryWitness;
  if(!(witness instanceof ProtectedRecoveryWitnessReadback)||witness.authorityId!==scope.authorityId)throw Error('TRANSFER_PG_RECOVERY_WITNESS_REQUIRED');
  if(selection.authority.legacyWitness!==witness||(core.recoveryWitness!==undefined&&core.recoveryWitness!==witness))throw Error('TRANSFER_CORE_RECOVERY_WITNESS_MISMATCH');
  const service=createPostgresProtectedTransferService(transfer);
  const nativeEvidence=service.bindSelectionEvidence(guardedEvidence);
  let readPool:ReturnType<typeof createProtectedPostgresDispatchPool>|undefined;
  let helper:ReturnType<typeof createPostgresHelperSelectionService>|undefined;
  let coreService:Awaited<ReturnType<typeof startProtectedBrokerDispatchService>>|undefined;
  let closing:Promise<void>|undefined;
  const close=():Promise<void>=>{
    if(closing)return closing;
    const pending=(async()=>{
      // CORE's #1340 work gate fences admission before waiting. Its
      // outstanding native drain callback may still read these other pools.
      // On timeout retain dependencies; never report successful shutdown.
      await coreService?.close();
      try{await helper?.close();}finally{try{await service.close();}finally{await readPool?.close();}}
    })();
    closing=pending;
    void pending.catch(()=>{if(closing===pending)closing=undefined;});
    return pending;
  };
  try{
    readPool=createProtectedPostgresDispatchPool(selection.database);
    const pool=readPool.pool;
    if(await withLegacyAdmissionLocked(pool,witness,signal=>transfer.server.verifyIndependentProvenance(signal))!==true)throw Error('TRANSFER_AUTHORITY_PROVENANCE_UNVERIFIED');
    const p=await withLegacyAdmissionLocked(pool,witness,signal=>selection.authority.verifyProvenance(signal));
    if(!p||p.verified!==true||p.authorityId!==scope.authorityId||!Number.isSafeInteger(p.validUntil)||p.validUntil<=Date.now())
      throw Error('HELPER_AUTHORITY_PROVENANCE_UNVERIFIED');
    await service.backend.assertGrant(startupScope);
    await withLegacyAdmissionLocked(pool,witness,signal=>assertHelperSelectionStartup(pool,scope,signal));
    const helperDrain=composeHelperSelectionRevokeDrain({pool:readPool.pool,scope,nativeEvidence,
      verifyExistingNativeDrain:config.verifyTransferRuntimeDrain});
    helper=createPostgresHelperSelectionService({...selection,nativeEvidence});
    const verifyCoreDrain:(request:RevokeRequest,signal?:AbortSignal)=>Promise<boolean>=core.verifyNativeDrain;
    coreService=await startProtectedBrokerDispatchService({...core,recoveryWitness:witness,
      verifyNativeDrain:(input:RevokeRequest,signal?:AbortSignal)=>{
        const request=Object.freeze({...input});
        return service.composeDrain(async(bound,active)=>
          !active?.aborted&&bound.ownerId===request.ownerId&&bound.deviceId===request.deviceId&&
          await verifyCoreDrain(request,active)===true&&!active?.aborted&&await helperDrain(request,active)===true&&!active?.aborted)(request,signal);
      },
    });
    if(await withLegacyAdmissionLocked(pool,witness,signal=>transfer.server.verifyIndependentProvenance(signal))!==true)throw Error('TRANSFER_AUTHORITY_PROVENANCE_UNVERIFIED');
    const transferAddress=await listen(service.server,transferHost,transferPort);
    const helperAddress=await listen(helper.server,selectionHost,selectionPort);
    service.server.on('error',()=>{void close().catch(()=>{});});
    helper.server.on('error',()=>{void close().catch(()=>{});});
    return Object.freeze({transferAddress:transferAddress.address,transferPort:transferAddress.port,
      selectionAddress:helperAddress.address,selectionPort:helperAddress.port,
      coreAddress:coreService.address,corePort:coreService.port,
      reconcileRevoking:coreService.reconcileRevoking,physicalAcceptance:'NOT_PROVEN' as const,close});
  }catch(error){
    await close().catch(()=>{});
    throw error;
  }
}
