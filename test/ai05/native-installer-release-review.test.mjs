import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtemp,mkdir,writeFile,readFile,rm,realpath,copyFile,readdir} from 'node:fs/promises';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {DatabaseSync} from 'node:sqlite';
import os from 'node:os';
import path from 'node:path';
import {canonicalAgentManifest,prepareNativeInstallerReview} from '../../scripts/native-installer-release-review.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
async function fixture(t,nativePath){
  const root=await realpath(await mkdtemp(path.join(os.tmpdir(),'nx-installer-manifest-')));t.after(()=>rm(root,{recursive:true,force:true}));
  const key=generateKeyPairSync('ed25519'),other=generateKeyPairSync('ed25519');
  const installerPath=path.join(root,'native.exe');if(nativePath)await copyFile(nativePath,installerPath);else await writeFile(installerPath,'inert native bytes');
  const policyPath=path.join(root,'policy.json');
  const signer={certificateSha256:'a'.repeat(64),thumbprint:'b'.repeat(40),subject:'CN=Nexowire fixture'};
  const p={schemaVersion:1,manifestPublicKeyPem:key.publicKey.export({type:'spki',format:'pem'}).toString(),manifestSpkiSha256:sha(key.publicKey.export({type:'spki',format:'der'})),manifestPublisher:'Nexowire fixture',publisher:signer,installer:{artifactSha256:sha(await readFile(installerPath)),signer},installedAgentVersion:'1.0.5',hubVersion:'1.0.5'};
  for(const slot of ['target','rollback']){
    const d=path.join(root,slot);await mkdir(d);const artifact=nativePath?Buffer.concat([await readFile(installerPath),...(slot==='rollback'?[Buffer.from([1])]:[])]):Buffer.from(slot+' fixture executable'),archive=Buffer.from(slot+' fixture complete archive bytes');
    const m={schemaVersion:1,version:slot==='target'?'1.0.9':'1.0.5',sourceSha:(slot==='target'?'c':'d').repeat(40),artifactSha256:sha(artifact),publisher:p.manifestPublisher,minAgentVersion:'1.0.0',maxAgentVersion:'1.9.0',minHubVersion:'1.0.0',maxHubVersion:'1.9.0'};
    const raw=canonicalAgentManifest(m),sig=Buffer.from(sign(null,raw,key.privateKey).toString('base64'));
    await writeFile(path.join(d,'manifest.json'),raw);await writeFile(path.join(d,'manifest.sig'),sig);await writeFile(path.join(d,'installer.exe'),artifact);await writeFile(path.join(d,'Nexowire-Windows-x64.zip'),archive);
    p[slot]={sourceSha:m.sourceSha,version:m.version,artifactSha256:sha(artifact),archiveSha256:sha(archive),manifestSha256:sha(raw),signatureSha256:sha(sig)};
  }
  const input={policyPath,bundleRoot:root,installerPath,policySha256:''};
  const save=async()=>{const bytes=Buffer.from(JSON.stringify(p));await writeFile(policyPath,bytes);input.policySha256=sha(bytes);};
  await save();return {root,input,p,save,other};
}
test('exact signed manifest pair and complete pinned bytes only yield review arguments, never authorization',async t=>{
  const f=await fixture(t),r=await prepareNativeInstallerReview(f.input);
  assert.equal(r.nativeArguments.length,27);
  assert.equal(r.nativeArguments[1],f.p.installer.artifactSha256);
  assert.equal(r.nativeArguments[6],f.p.target.artifactSha256);
  assert.equal(r.nativeArguments[11],f.p.rollback.artifactSha256);
  assert.equal(r.nativeArguments[20],f.p.target.archiveSha256);
  assert.equal(r.nativeArguments[26],f.p.rollback.archiveSha256);
  for(const k of ['executionSafe','productionApproved','rollbackAuthorized','activationAuthorized','releaseAnchorAdvanced','nativeSignatureVerified','archiveCompletenessVerified'])assert.equal(r[k],false);
});
for(const [name,file] of [['changed target EXE','target/installer.exe'],['changed rollback EXE','rollback/installer.exe'],['changed target archive','target/Nexowire-Windows-x64.zip'],['changed rollback archive','rollback/Nexowire-Windows-x64.zip'],['changed manifest','target/manifest.json'],['changed signature','rollback/manifest.sig']]){
  test(name+' is denied',async t=>{const f=await fixture(t);await writeFile(path.join(f.root,file),'changed bytes');await assert.rejects(prepareNativeInstallerReview(f.input),/NATIVE_INSTALLER_/);});
}
test('forged Ed25519 signature denied even if independent digest matches',async t=>{
  const f=await fixture(t),file=path.join(f.root,'rollback','manifest.sig'),raw=await readFile(path.join(f.root,'rollback','manifest.json'));
  const sig=Buffer.from(sign(null,raw,f.other.privateKey).toString('base64'));await writeFile(file,sig);f.p.rollback.signatureSha256=sha(sig);await f.save();
  await assert.rejects(prepareNativeInstallerReview(f.input),/RELEASE_BINDING_DENIED/);
});
test('policy change cannot self-approve',async t=>{const f=await fixture(t);await writeFile(f.input.policyPath,JSON.stringify({...f.p,hubVersion:'1.0.6'}));await assert.rejects(prepareNativeInstallerReview(f.input),/POLICY_HASH_MISMATCH/);});
test('identical rollback forbidden',async t=>{const f=await fixture(t);f.p.rollback.artifactSha256=f.p.target.artifactSha256;await f.save();await assert.rejects(prepareNativeInstallerReview(f.input),/POLICY_INVALID/);});
test('independently pinned version range remains enforced',async t=>{const f=await fixture(t);f.p.hubVersion='2.0.0';await f.save();await assert.rejects(prepareNativeInstallerReview(f.input),/RELEASE_BINDING_DENIED/);});

const nativePath=process.env.NX_AI05_NATIVE_INSTALLER_FIXTURE_EXE;
test('actual unsigned native EXE consumes signed-pair review arguments and cannot mutate an interrupted attempt or divergent SQLite ledgers',
 {skip:!nativePath?'HOSTED_NATIVE_FIXTURE_ONLY':false,timeout:30000},async t=>{
  assert.equal(process.platform,'win32');assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
  const resolved=await realpath(nativePath),temp=await realpath(process.env.RUNNER_TEMP);
  assert.equal(path.dirname(resolved).toLowerCase(),temp.toLowerCase());assert.equal(path.basename(resolved),'Nexowire-Native-Installer.exe');
  const f=await fixture(t,resolved),run=promisify(execFile);
  const ledger=path.join(f.root,'current-ledger.sqlite'),preserved=path.join(f.root,'preserved-ledger.sqlite'),marker=path.join(f.root,'interrupted-attempt.json');
  let db=new DatabaseSync(ledger);try{db.exec("CREATE TABLE idempotency_records(key TEXT PRIMARY KEY,status TEXT); INSERT INTO idempotency_records VALUES('committed','succeeded')");}finally{db.close();}
  await copyFile(ledger,preserved);
  db=new DatabaseSync(ledger);try{db.exec("INSERT INTO idempotency_records VALUES('ambiguous','unknown')");}finally{db.close();}
  await writeFile(marker,JSON.stringify({attemptId:'fixture-attempt',state:'UNKNOWN',rollbackAuthorized:false}));
  const snapshot=async()=>{const files={};for(const rel of await readdir(f.root,{recursive:true,withFileTypes:true})){
    if(rel.isFile()){const absolute=path.join(rel.parentPath??rel.path,rel.name);files[path.relative(f.root,absolute)]=sha(await readFile(absolute));}}
    return files;};
  const before=await snapshot();assert.notEqual(before['current-ledger.sqlite'],before['preserved-ledger.sqlite']);
  const reviewed=await prepareNativeInstallerReview(f.input);
  const denied=async(args,code,message)=>assert.rejects(run(f.input.installerPath,args,{cwd:f.root,windowsHide:true,timeout:10000,maxBuffer:65536}),
    error=>error.code===code&&error.stderr.trim()===message&&error.stdout.trim()==='');
  // Real compiled PE, real fixture Ed25519 signatures, no Authenticode
  // signer. This must reach native signature denial, never installation.
  await denied(reviewed.nativeArguments,4,'NATIVE_INSTALLER_SIGNATURE_OR_TIMESTAMP_DENIED');
  for(const [arg,code,message] of [
    ['--install',20,'NATIVE_INSTALLER_FORWARD_AUTHORITY_REQUIRED'],
    ['--update',20,'NATIVE_INSTALLER_FORWARD_AUTHORITY_REQUIRED'],
    ['--resume',21,'NATIVE_INSTALLER_TERMINAL_RECONCILIATION_REQUIRED'],
    ['--rollback',21,'NATIVE_INSTALLER_TERMINAL_RECONCILIATION_REQUIRED'],
    ['--uninstall',22,'NATIVE_INSTALLER_COORDINATED_UNINSTALL_REQUIRED']])await denied([arg],code,message);
  assert.deepEqual(await snapshot(),before);
  for(const k of ['executionSafe','productionApproved','rollbackAuthorized','activationAuthorized','releaseAnchorAdvanced'])assert.equal(reviewed[k],false);
  t.diagnostic('Actual native review ingress + real divergent SQLite and UNKNOWN marker preserved; no operating authority');
});
