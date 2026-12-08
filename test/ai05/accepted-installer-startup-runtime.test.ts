import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {mkdtemp,mkdir,writeFile,realpath,rm} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {coreRuntimeManifestBytes,coreRuntimeManifestSigningBytes,coreRuntimeHeldInventorySha256,type CoreRuntimeManifest,type CoreRuntimeReleaseAnchor} from '../../src/security/core-runtime-package-manifest.js';
import {reviewMachineStartupAcceptedRuntime,reviewMachineStartupHeldRuntime,assertMachineStartupStateReadOnly,assertOnlineMachineCutoverAdmission,assertNewSystemHubCutoverAdmission} from '../../src/security/windows-machine-startup-admission.js';

// Disposable software keys and independent-input fixtures only; no native
// loader, real service, task, anchor write or runtime launch.
test('AI05 accepted-only startup prerequisite binds independent installed pin and preserves hard stops',async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'nx-accepted-startup-'));
  t.after(()=>rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100}));
  const payload=path.join(root,'payload');await mkdir(payload);
  const bytes=Buffer.from('inert fixture runtime');await writeFile(path.join(payload,'cli.js'),bytes);
  const sha=(b:Uint8Array)=>createHash('sha256').update(b).digest('hex');
  const keys=generateKeyPairSync('ed25519'),der=keys.publicKey.export({format:'der',type:'spki'}),authorityId=randomUUID();
  const manifest:CoreRuntimeManifest={version:1,kind:'nexowire_core_runtime_manifest_v1',sourceRepository:'Naveax/Nexowire',
    sourceCommit:'b'.repeat(40),releaseVersion:'1.0.9',releaseSequence:9,previousManifestSha256:'a'.repeat(64),
    entrypoint:'cli.js',files:[{path:'cli.js',bytes:bytes.length,sha256:sha(bytes)}]};
  const raw=coreRuntimeManifestBytes(manifest),pin={manifestSha256:sha(raw),sourceCommit:manifest.sourceCommit,releaseSequence:9};
  let anchor:CoreRuntimeReleaseAnchor={authorityId,publisherSpkiSha256:sha(der),acceptedSequence:8,acceptedManifestSha256:manifest.previousManifestSha256};
  const options={payloadRoot:await realpath(payload),manifestUtf8:raw,signatureBase64:sign(null,coreRuntimeManifestSigningBytes(manifest),keys.privateKey).toString('base64'),
    publisherSpkiBase64:der.toString('base64'),expectedSourceCommit:manifest.sourceCommit,expectedEntrypoint:manifest.entrypoint,authorityId,
    readReleaseAnchor:async()=>({...anchor})};
  await assert.rejects(reviewMachineStartupAcceptedRuntime(options,pin),/CORE_RELEASE_ACCEPTED_RELEASE_REQUIRED/);
  anchor={...anchor,acceptedSequence:9,acceptedManifestSha256:pin.manifestSha256};
  const result=await reviewMachineStartupAcceptedRuntime(options,pin);
  assert.equal(result.status,'MACHINE_STARTUP_ACCEPTED_RUNTIME_REVIEW_ONLY');
  assert.equal(result.acceptedReleaseMatches,true);assert.equal(result.manifestSha256,pin.manifestSha256);
  for(const k of ['startupAuthorized','activationAuthorized','effectAuthorized','canAuthorizeCore','runtimeInstalled','protectedAclVerified','releaseAnchorAdvanced'] as const)assert.equal(result[k],false);
  assert.ok(Object.isFrozen(result));
  const signature=Buffer.from(options.signatureBase64+'\n');
  const measured={manifestSha256:pin.manifestSha256,signatureFileSha256:sha(signature),inventorySha256:coreRuntimeHeldInventorySha256(manifest),files:1,payloadBytes:bytes.length};
  const held=await reviewMachineStartupHeldRuntime(options,pin,signature,measured);
  assert.equal(held.nativeCustodyVerified,false);assert.equal(held.startupAuthorized,false);
  await assert.rejects(reviewMachineStartupHeldRuntime(options,pin,signature,{...measured,inventorySha256:'f'.repeat(64)}),/HELD_INVENTORY_CORRESPONDENCE_DENIED/);
  await assert.rejects(reviewMachineStartupAcceptedRuntime(options,{...pin,manifestSha256:'c'.repeat(64)}),/MACHINE_STARTUP_ACCEPTED_RELEASE_PIN_MISMATCH/);
  await assert.rejects(reviewMachineStartupAcceptedRuntime(options,{...pin,releaseSequence:8}),/MACHINE_STARTUP_ACCEPTED_RELEASE_PIN_MISMATCH/);
  await assert.rejects(reviewMachineStartupAcceptedRuntime(options,{...pin,sourceCommit:'c'.repeat(40)}),/MACHINE_STARTUP_ACCEPTED_RELEASE_PIN_REQUIRED/);
  const abort=new AbortController();
  await assert.rejects(reviewMachineStartupAcceptedRuntime({...options,readReleaseAnchor:async()=>{abort.abort();return anchor;}},pin,abort.signal));
  assert.throws(()=>assertMachineStartupStateReadOnly(),/MACHINE_STARTUP_(NATIVE_ISOLATION_REQUIRED|WINDOWS_ONLY)/);
  assert.throws(()=>assertOnlineMachineCutoverAdmission(),/MACHINE_UPDATE_CANONICAL_STARTUP_AUTHORITY_REQUIRED/);
  assert.throws(()=>assertNewSystemHubCutoverAdmission(),/AI04_SIGNED_SQLITE_RECOVERY_AUTHORITY_REQUIRED/);
});
