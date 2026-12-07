import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {observeInstallerLedgerSqliteCorrespondence,type InstallerObserverCorrespondenceChallenge,type InstallerObserverCorrespondenceConfig,type InstallerObserverCorrespondenceInput} from '../../src/security/installer-observer-correspondence.js';
import {createRecoveryRuntimeClock} from '../../src/security/recovery-runtime-clock.js';

const sha=(v:string|Uint8Array)=>createHash('sha256').update(v).digest('hex');
function sorted(v:unknown):unknown{return Array.isArray(v)?v.map(sorted):v!==null&&typeof v==='object'?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,sorted(x)])):v;}
const canonical=(v:unknown)=>JSON.stringify(sorted(v));
const h=(s:string)=>sha(s);
function fixture(){
  const observer=generateKeyPairSync('ed25519'),foreign=generateKeyPairSync('ed25519'),clock=createRecoveryRuntimeClock();
  const files=Array.from({length:13},(_,i)=>h('file-'+i));
  const binding={action:'update' as const,attemptId:randomUUID(),operationNonce:h('operation'),registrationSha256:h('registration'),
    fileIdentitySha256:h('identity'),ledgerEvidenceSha256:h('original-ledger-evidence'),policySha256:h('policy'),
    releaseSetSha256:sha(Buffer.concat([Buffer.from('nexowire.installer.release-set.v1\0'),...files.map(x=>Buffer.from(x,'hex'))]))};
  const head={sequence:'17',hash:h('head')},original={...binding,releaseFileSha256:files,head};
  const intentSha256=sha(Buffer.concat([Buffer.from('nexowire.installer.original-intent.v1\0'),Buffer.from([2]),Buffer.from(binding.attemptId,'ascii'),
    ...[binding.operationNonce,binding.registrationSha256,binding.fileIdentitySha256,binding.ledgerEvidenceSha256,binding.policySha256,binding.releaseSetSha256].map(x=>Buffer.from(x,'hex'))]));
  const operation={writer:'MANUAL' as const,operationId:binding.attemptId,operationNonce:binding.operationNonce,intentSha256,head};
  const preparation={status:'INSTALLER_PRODUCT_EVIDENCE_REVIEWED_STATUS_ONLY',attemptId:binding.attemptId,intentSha256,
    releaseSetSha256:binding.releaseSetSha256,policySha256:binding.policySha256,ledgerEvidenceSha256:binding.ledgerEvidenceSha256,
    sqliteBaselineSha256:h('offline-tree'),targetRuntimeManifestSha256:h('target'),rollbackRuntimeManifestSha256:h('rollback'),
    releaseAuthorityId:randomUUID(),releasePublisherSpkiSha256:h('publisher'),acceptedReleaseSequence:8,
    acceptedReleaseManifestSha256:h('rollback'),targetReleaseSequence:9,scheduledForwardSha256:h('scheduled'),
    scheduledForwardExpiresAtMs:clock.now()+5000,reservationStarted:false,activationAuthorized:false,rollbackAuthorized:false,
    effectAuthorized:false,writerQuiescenceVerified:false,productionApproved:false};
  const approved={runtime:{manifestSha256:h('rollback'),sourceCommit:'a'.repeat(40),releaseSequence:8,reader:'sqlite-only' as const,schemaVersion:1 as const},
    helperPin:{sha256:h('helper'),signerSha256:h('helper-signer')},approvedStateSha256:h('approved-state'),sqliteTreeSha256:h('offline-tree'),sqliteRecords:7};
  const pin=observer.publicKey.export({type:'spki',format:'pem'}).toString(),observerSpkiSha256=sha(observer.publicKey.export({type:'spki',format:'der'}));
  const receipt=(q:InstallerObserverCorrespondenceChallenge,change:Record<string,unknown>={},wrong=false)=>{
    const now=clock.now(),payload=canonical({domain:q.domain,decision:'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_STATUS_ONLY',
      nonce:q.nonce,requestSha256:sha(canonical(q)),observerSpkiSha256,observedLedgerEvidenceSha256:q.originalBinding.ledgerEvidenceSha256,
      observedSqliteBaselineSha256:q.preparation.sqliteBaselineSha256,observedApprovedStateSha256:q.approvedStateSha256,
      nativeObservationSha256:h('native-observation'),effectAuthorized:false,issuedMs:now,expiresMs:now+1000,...change});
    return {payload,proof:sign(null,Buffer.from(payload),(wrong?foreign:observer).privateKey).toString('base64url')};
  };
  const config:InstallerObserverCorrespondenceConfig={authorityId:randomUUID(),storeId:randomUUID(),deviceId:randomUUID(),
    observerPublicKeyPem:pin,approved,clock,requestProof:async q=>receipt(q)};
  const input:InstallerObserverCorrespondenceInput={binding,original,operation,preparation};
  return {config,input,preparation,approved,receipt,clock,observerSpkiSha256};
}
test('different ledger and SQLite digest domains accepted only with exact independent signed correspondence',async()=>{
  const f=fixture();assert.notEqual(f.preparation.ledgerEvidenceSha256,f.preparation.sqliteBaselineSha256);
  let calls=0;
  const r=await observeInstallerLedgerSqliteCorrespondence({...f.config,requestProof:async q=>{calls++;assert.ok(Object.isFrozen(q));return f.receipt(q);}},f.input);
  assert.equal(calls,1);assert.equal(r.status,'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_MATCHED_STATUS_ONLY');
  assert.equal(r.ledgerEvidenceSha256,f.preparation.ledgerEvidenceSha256);assert.equal(r.sqliteBaselineSha256,f.preparation.sqliteBaselineSha256);
  for(const k of ['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'] as const)assert.equal(r[k],false);
  assert.ok(!Object.hasOwn(r,'proof')&&!Object.hasOwn(r,'payload')&&!Object.hasOwn(r,'grant'));
});
test('preparation cannot substitute ledger, baseline, release, intent or positive authority before RPC',async()=>{
  for(const change of [{ledgerEvidenceSha256:h('foreign')},{sqliteBaselineSha256:h('foreign')},{acceptedReleaseSequence:7},
    {acceptedReleaseManifestSha256:h('foreign')},{intentSha256:h('foreign')},{effectAuthorized:true},{reservationStarted:true},
    {scheduledForwardExpiresAtMs:1},{extra:true}]){
    const f=fixture();let calls=0;await assert.rejects(observeInstallerLedgerSqliteCorrespondence({...f.config,requestProof:async q=>{calls++;return f.receipt(q);}},
      {...f.input,preparation:{...f.preparation,...change}}),/DENIED/);assert.equal(calls,0);
  }
});
test('signed wrong domains, nonce, request, digest, evidence, signer, time and authorization denied',async()=>{
  const f=fixture();
  for(const change of [{domain:'nexowire.helper-rollback-guard.v2'},{nonce:h('foreign')},{requestSha256:h('foreign')},
    {observedLedgerEvidenceSha256:f.preparation.sqliteBaselineSha256},{observedSqliteBaselineSha256:f.preparation.ledgerEvidenceSha256},
    {observedApprovedStateSha256:h('foreign')},{nativeObservationSha256:'0'.repeat(64)},{observerSpkiSha256:h('foreign')},
    {issuedMs:f.clock.now()+10000},{expiresMs:1},{expiresMs:f.clock.now()+10000},{effectAuthorized:true},{grant:{}}]){
    await assert.rejects(observeInstallerLedgerSqliteCorrespondence({...f.config,requestProof:async q=>f.receipt(q,change)},f.input),/DENIED/);
  }
  await assert.rejects(observeInstallerLedgerSqliteCorrespondence({...f.config,requestProof:async q=>f.receipt(q,{},true)},f.input),/DENIED/);
});
test('old receipt cannot replay for same preparation and fresh challenge',async()=>{
  const f=fixture();let old:unknown;
  const cfg={...f.config,requestProof:async(q:InstallerObserverCorrespondenceChallenge)=>old??(old=f.receipt(q))};
  await observeInstallerLedgerSqliteCorrespondence(cfg,f.input);
  await assert.rejects(observeInstallerLedgerSqliteCorrespondence(cfg,f.input),/DENIED/);
});
test('cancelled observation never returns status; late signed receipt discarded',async()=>{
  const f=fixture(),ac=new AbortController();let aborted=false;
  const p=observeInstallerLedgerSqliteCorrespondence({...f.config,requestProof:async(q,signal)=>{
    signal.addEventListener('abort',()=>{aborted=true;},{once:true});ac.abort();
    await new Promise(resolve=>setTimeout(resolve,5));return f.receipt(q);
  }},f.input,ac.signal);
  await assert.rejects(p,/DENIED/);assert.equal(aborted,true);
});
test('independent baseline is snapshotted; caller mutation cannot replace challenge or output',async()=>{
  const f=fixture(),baseline=f.preparation.sqliteBaselineSha256;
  const r=await observeInstallerLedgerSqliteCorrespondence({...f.config,requestProof:async q=>{
    f.preparation.sqliteBaselineSha256=h('later');f.approved.sqliteTreeSha256=h('later');
    assert.equal(q.preparation.sqliteBaselineSha256,baseline);return f.receipt(q);
  }},f.input);
  assert.equal(r.sqliteBaselineSha256,baseline);
});
test('release publisher cannot serve as independent observer',async()=>{
  const f=fixture();await assert.rejects(observeInstallerLedgerSqliteCorrespondence(f.config,
    {...f.input,preparation:{...f.preparation,releasePublisherSpkiSha256:f.observerSpkiSha256}}),/DENIED/);
});
