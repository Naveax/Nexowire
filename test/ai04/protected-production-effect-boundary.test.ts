// SEC-E7-EFFECT-01 isolated negative production/legacy separation fixtures.
// No database, listener, elevated process, installer, or native effect is started.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  startProtectedTransferAndCoreServices,
  startUnanchoredLegacyTransferAndCoreServices,
  type ProtectedTransferServicesStartup,
} from '../../src/security/protected-transfer-services-startup.js';
import {ProtectedRecoveryRuntimeAdmission} from '../../src/security/recovery-provider-runtime-admission.js';
import {
  brokerRunEffectMode,
  createLocalOwnerBrokerAdmission,
  requestedBrokerEffectMode,
} from '../../src/agent/privileged-broker-local-owner.js';

const failBeforeUntrustedConfig=(
  provider:unknown,
  extra:Record<string,unknown>={},
):ProtectedTransferServicesStartup=>{
  const fixture:Record<string,unknown>={r6RuntimeAdmission:provider,...extra};
  for(const key of ['core','transfer','selection','rollbackGuard',
    'transferHost','selectionHost','startupScope']){
    Object.defineProperty(fixture,key,{enumerable:true,get(){
      assert.fail('PRODUCTION_READ_LEGACY_CONFIG '+key);
    }});
  }
  return fixture as unknown as ProtectedTransferServicesStartup;
};

test('NEG-01/02/04/11/12: missing R6 cannot gain production authority via env, bearer, status, or local-owner mode',async()=>{
  const sources=[
    undefined,null,false,0,'local-owner',
    {localOwnerAdmissionConfigured:true},
    {effectAdmissionConfigured:true},
    {status:'READY',coreEnabled:true},
    {NEXOWIRE_PRIVILEGED_BROKER_EFFECT_MODE:'local-owner'},
    {bearer:'synthetic-disposable-only'},
  ];
  for(const source of sources){
    const config=failBeforeUntrustedConfig(source);
    await assert.rejects(startProtectedTransferAndCoreServices(config),
      {message:source===undefined?'TRANSFER_PROTECTED_R6_ADMISSION_REQUIRED':'TRANSFER_R6_PROVIDER_REQUIRED'});
  }
});

test('NEG-03: explicit forged R6 provider preserves original fail-closed error contract',async()=>{
  await assert.rejects(startProtectedTransferAndCoreServices(failBeforeUntrustedConfig({
    assertComposition(){assert.fail('FORGED_PROVIDER_CALLBACK_MUST_NOT_RUN');},
  })),{message:'TRANSFER_R6_PROVIDER_REQUIRED'});
  await assert.rejects(startProtectedTransferAndCoreServices(
    undefined as unknown as ProtectedTransferServicesStartup),
    {message:'TRANSFER_PROTECTED_R6_ADMISSION_REQUIRED'});
});

test('NEG-03: prototype-looking provider with no private state cannot activate production listeners',async()=>{
  const impostor=Object.create(ProtectedRecoveryRuntimeAdmission.prototype) as ProtectedRecoveryRuntimeAdmission;
  await assert.rejects(startProtectedTransferAndCoreServices(failBeforeUntrustedConfig(impostor)));
});

test('NEG-12: legacy entrypoint rejects anchored provider before reading other configuration',async()=>{
  const impostor=Object.create(ProtectedRecoveryRuntimeAdmission.prototype) as ProtectedRecoveryRuntimeAdmission;
  await assert.rejects(startUnanchoredLegacyTransferAndCoreServices(failBeforeUntrustedConfig(impostor)),
    {message:'TRANSFER_LEGACY_R6_MODE_CONFLICT'});
});

test('normal local-owner compatibility mode still consumes its synthetic UUID exactly once',async()=>{
  assert.equal(requestedBrokerEffectMode({NEXOWIRE_PRIVILEGED_BROKER_EFFECT_MODE:'local-owner'}),'local-owner');
  assert.equal(brokerRunEffectMode(['--local-owner-effects']),'local-owner');
  assert.equal(brokerRunEffectMode([]),'external');
  const seen=new Set<string>();
  const operation='b9255992-5d38-4e37-a121-abc7e512d053';
  const admission=createLocalOwnerBrokerAdmission({
    readStatus:async()=>({active:true,localEnrolled:true,state:'ACTIVE_LOCAL_OWNER'}),
    reserve:async(id:string)=>{if(seen.has(id))throw Object.assign(Error('EEXIST'),{code:'EEXIST'});seen.add(id);},
  });
  try{
    await admission.authorizeOnce(operation);
    await assert.rejects(admission.authorizeOnce(operation),
      {message:'BROKER_LOCAL_OWNER_OPERATION_ALREADY_RECORDED'});
    assert.equal(seen.size,1);
  }finally{admission.close();}
});
