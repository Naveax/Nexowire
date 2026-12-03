import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyInstallerOrdinaryIntent,type InstallerEnrolledOriginal,type InstallerOriginalBinding} from '../../src/security/installer-ordinary-intent.js';
import type {OrdinaryWriterOperation} from '../../src/security/recovery-provider-runtime-admission.js';

const binding:InstallerOriginalBinding={action:'update',attemptId:'12345678-1234-1234-1234-123456789abc',
 operationNonce:'1'.repeat(64),registrationSha256:'2'.repeat(64),fileIdentitySha256:'3'.repeat(64),ledgerEvidenceSha256:'4'.repeat(64),policySha256:'5'.repeat(64),
 releaseSetSha256:'b1067b13171924b4bbdf484e307407314f9a0bfbda62ea85f5346e762d5d2c7c'};
const operation:OrdinaryWriterOperation={writer:'MANUAL',operationId:binding.attemptId,operationNonce:binding.operationNonce,
 intentSha256:'aa131f97d6a88cc702914ffc4c180e5ac2e2ed4ecb868154662ad4230903e3fc',head:{sequence:'17',hash:'6'.repeat(64)}};
const original:InstallerEnrolledOriginal={action:binding.action,attemptId:binding.attemptId,operationNonce:binding.operationNonce,
 registrationSha256:binding.registrationSha256,fileIdentitySha256:binding.fileIdentitySha256,ledgerEvidenceSha256:binding.ledgerEvidenceSha256,policySha256:binding.policySha256,
 releaseFileSha256:Array.from({length:13},(_,i)=>createHash('sha256').update('file-'+i).digest('hex')),head:operation.head};
test('independent Python reference digest matches AI05 codec, status only',()=>{
 assert.deepEqual(verifyInstallerOrdinaryIntent(binding,operation,original),{status:'INSTALLER_INTENT_MATCHED_STATUS_ONLY',intentSha256:operation.intentSha256,reservationStarted:false,effectAuthorized:false});
});
test('original identity, ledger, policy, action and attempt cannot be substituted',()=>{
 for(const k of ['operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256'] as const)
  assert.throws(()=>verifyInstallerOrdinaryIntent({...binding,[k]:'9'.repeat(64)},operation,original),/INSTALLER_ORIGINAL_INTENT_DENIED/);
 assert.throws(()=>verifyInstallerOrdinaryIntent({...binding,action:'install'},operation,original));
 assert.throws(()=>verifyInstallerOrdinaryIntent({...binding,attemptId:'22345678-1234-1234-1234-123456789abc'},operation,original));
 assert.throws(()=>verifyInstallerOrdinaryIntent({...binding,effectAuthorized:true},operation,original));
});
test('release order, completeness and exact ordinary writer binding are mandatory',()=>{
 assert.throws(()=>verifyInstallerOrdinaryIntent(binding,operation,{...original,releaseFileSha256:[...original.releaseFileSha256].reverse()}));
 assert.throws(()=>verifyInstallerOrdinaryIntent(binding,operation,{...original,releaseFileSha256:original.releaseFileSha256.slice(0,12)}));
 assert.throws(()=>verifyInstallerOrdinaryIntent(binding,{...operation,writer:'CORE_WRITER'},original));
 assert.throws(()=>verifyInstallerOrdinaryIntent(binding,{...operation,head:{...operation.head,sequence:'18'}},original));
 assert.throws(()=>verifyInstallerOrdinaryIntent(binding,{...operation,intentSha256:'7'.repeat(64)},original));
});
