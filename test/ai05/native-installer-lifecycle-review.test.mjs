import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {mkdtemp,mkdir,writeFile,readFile,rm,realpath,open} from 'node:fs/promises';
import {execFile} from 'node:child_process';
import {createReadStream} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import os from 'node:os';
import path from 'node:path';
import {canonicalAgentManifest,canonicalArchiveInventory,archiveInventorySigningBytes,prepareNativeInstallerLifecycleReview,prepareNativeInstallerReview,buildInstallerOriginalIntent,installerOrdinaryOperation,matchInstallerHistoricalOriginalScope,reviewInstallerProductEvidence,INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES} from '../../scripts/native-installer-release-review.mjs';
const run=promisify(execFile),sha=b=>createHash('sha256').update(b).digest('hex');
const names=['Nexowire/BUILD.txt','Nexowire/Nexowire.vbs','Nexowire/runtime/node.exe','Nexowire/runtime/NODE-LICENSE.txt','Nexowire/app/package.json','Nexowire/app/package-lock.json','Nexowire/app/README.md','Nexowire/app/dist/src/cli.js','Nexowire/app/dist/native/windows-job-owner.exe','Nexowire/app/dist/native/windows-job-owner.sha256','Nexowire/app/node_modules/example/index.js','Nexowire/app/skills/example.md'].sort();
function crc32(bytes){let c=0xffffffff;for(const b of bytes){c^=b;for(let j=0;j<8;j++)c=(c>>>1)^((c&1)?0xedb88320:0);}return (c^0xffffffff)>>>0;}
/* Genuine stored ZIP fixture; content verifier is Windows .NET, not this writer. */
function zip(entries){
 const locals=[],central=[];let offset=0;
 for(const [n,b,attrs=0] of entries){
  const name=Buffer.from(n),h=Buffer.alloc(30),d=Buffer.alloc(46),crc=crc32(b);
  h.writeUInt32LE(0x04034b50);h.writeUInt16LE(20,4);h.writeUInt32LE(crc,14);h.writeUInt32LE(b.length,18);h.writeUInt32LE(b.length,22);h.writeUInt16LE(name.length,26);
  d.writeUInt32LE(0x02014b50);d.writeUInt16LE(0x0314,4);d.writeUInt16LE(20,6);d.writeUInt32LE(crc,16);d.writeUInt32LE(b.length,20);d.writeUInt32LE(b.length,24);d.writeUInt16LE(name.length,28);d.writeUInt32LE(attrs>>>0,38);d.writeUInt32LE(offset,42);
  locals.push(h,name,b);central.push(d,name);offset+=h.length+name.length+b.length;
 }
 const cd=Buffer.concat(central),end=Buffer.alloc(22);end.writeUInt32LE(0x06054b50);end.writeUInt16LE(entries.length,8);end.writeUInt16LE(entries.length,10);end.writeUInt32LE(cd.length,12);end.writeUInt32LE(offset,16);
 return Buffer.concat([...locals,cd,end]);
}
async function fixture(t,mode='valid'){
 assert.equal(process.platform,'win32');assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
 const root=await realpath(await mkdtemp(path.join(os.tmpdir(),'nx-install-r6-')));t.after(()=>rm(root,{recursive:true,force:true}));
 const key=generateKeyPairSync('ed25519'),foreign=generateKeyPairSync('ed25519');
 const exe=process.env.NX_INSTALLER_LIFECYCLE_EXE;assert.ok(exe);
 const installerPath=await realpath(exe),native=await readFile(installerPath);
 const signer={certificateSha256:'a'.repeat(64),thumbprint:'b'.repeat(40),subject:'CN=Nexowire fixture'};
 const p={schemaVersion:1,manifestPublicKeyPem:key.publicKey.export({type:'spki',format:'pem'}).toString(),manifestSpkiSha256:sha(key.publicKey.export({type:'spki',format:'der'})),manifestPublisher:'Nexowire fixture',publisher:signer,installer:{artifactSha256:sha(native),signer},installedAgentVersion:'1.0.5',hubVersion:'1.0.5'};
 const inventoryPins={},product={};
 const coreKeys=mode==='product-evidence'?generateKeyPairSync('ed25519'):undefined;
 let accepted;
 for(const slot of ['target','rollback']){
  const dir=path.join(root,slot);await mkdir(dir);
  const artifact=slot==='target'?native:Buffer.concat([native,Buffer.from([1])]);
  const m={schemaVersion:1,version:slot==='target'?'1.0.9':'1.0.5',sourceSha:(slot==='target'?'c':'d').repeat(40),artifactSha256:sha(artifact),publisher:p.manifestPublisher,minAgentVersion:'1.0.0',maxAgentVersion:'1.9.0',minHubVersion:'1.0.0',maxHubVersion:'1.9.0'};
  const raw=canonicalAgentManifest(m),sig=Buffer.from(sign(null,raw,key.privateKey).toString('base64'));
  const entries=names.map(n=>[n,Buffer.from(slot+':'+n)]);
  if(coreKeys){
   const {coreRuntimeManifestBytes,coreRuntimeManifestSigningBytes}=await import('../../src/security/core-runtime-package-manifest.js');
   const payloadRoot=path.join(root,'core-'+slot);await mkdir(payloadRoot);
   const payloadArchiveRoot='Nexowire/core-runtime',manifestArchivePath='Nexowire/core-runtime.manifest.json';
   const files=[];
   for(const name of ['cli.js','helper.exe','launcher.ps1']){
    const bytes=Buffer.from('inert signed LAB '+slot+':'+name);
    await writeFile(path.join(payloadRoot,name),bytes);files.push({path:name,bytes:bytes.length,sha256:sha(bytes)});
    entries.push([payloadArchiveRoot+'/'+name,bytes]);
   }
   const core={version:1,kind:'nexowire_core_runtime_manifest_v1',sourceRepository:'Naveax/Nexowire',
    sourceCommit:m.sourceSha,releaseVersion:m.version,releaseSequence:slot==='target'?3:2,
    previousManifestSha256:slot==='rollback'?'b'.repeat(64):null,entrypoint:'cli.js',files};
   // Both fixture manifests are independently accepted snapshots, not a
   // request to move the actual release anchor. The target chain is linked
   // below after constructing the rollback manifest.
   product[slot]={core,payloadRoot,manifestArchivePath,payloadArchiveRoot,entries};
  }
  if(coreKeys&&slot==='target'){
   // Build the exact predecessor bytes now; the rollback loop reconstructs
   // the same deterministic fixture manifest.
   const {coreRuntimeManifestBytes}=await import('../../src/security/core-runtime-package-manifest.js');
   const rollbackFiles=['cli.js','helper.exe','launcher.ps1'].map(name=>{
     const bytes=Buffer.from('inert signed LAB rollback:'+name);
     return {path:name,bytes:bytes.length,sha256:sha(bytes)};
   });
   const old={...product.target.core,sourceCommit:'d'.repeat(40),releaseVersion:'1.0.5',releaseSequence:2,previousManifestSha256:'b'.repeat(64),files:rollbackFiles};
   product.target.core.previousManifestSha256=sha(coreRuntimeManifestBytes(old));
  }
  if(coreKeys){
   const {coreRuntimeManifestBytes,coreRuntimeManifestSigningBytes}=await import('../../src/security/core-runtime-package-manifest.js');
   const v=product[slot],rawCore=coreRuntimeManifestBytes(v.core),der=coreKeys.publicKey.export({format:'der',type:'spki'});
   entries.push([v.manifestArchivePath,rawCore]);
   const authorityId=product.authorityId??(product.authorityId=randomUUID());
   v.candidate={payloadRoot:v.payloadRoot,manifestUtf8:rawCore,
    signatureBase64:sign(null,coreRuntimeManifestSigningBytes(v.core),coreKeys.privateKey).toString('base64'),
    publisherSpkiBase64:der.toString('base64'),expectedSourceCommit:v.core.sourceCommit,expectedEntrypoint:'cli.js',authorityId,
    readReleaseAnchor:async()=>({...accepted})};
   if(slot==='rollback')accepted={authorityId,publisherSpkiSha256:sha(der),acceptedSequence:2,acceptedManifestSha256:sha(rawCore)};
   entries.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  }
  let actual=entries.slice();
  if(slot==='rollback'){
   if(mode==='missing')actual=actual.filter(e=>!e[0].includes('node_modules'));
   if(mode==='extra')actual.push(['Nexowire/extra.exe',Buffer.from('extra')]);
   if(mode==='changed')actual[0]=[actual[0][0],Buffer.from('x'.repeat(actual[0][1].length))];
   if(mode==='alias')actual.push([actual[0][0].toUpperCase(),actual[0][1]]);
   if(mode==='symlink')actual[0]=[actual[0][0],actual[0][1],0xa0000000];
  }
  const archive=zip(actual);
  p[slot]={sourceSha:m.sourceSha,version:m.version,artifactSha256:sha(artifact),archiveSha256:sha(archive),manifestSha256:sha(raw),signatureSha256:sha(sig)};
  const inv={schemaVersion:1,kind:'nexowire_windows_archive_inventory_v1',sourceSha:m.sourceSha,version:m.version,artifactSha256:sha(artifact),archiveSha256:sha(archive),manifestSha256:sha(raw),files:entries.map(([n,b])=>({path:n,bytes:b.length,sha256:sha(b)}))};
  if(slot==='rollback'&&mode==='wrong-source')inv.sourceSha='e'.repeat(40);
  const invRaw=canonicalArchiveInventory(inv),invSig=Buffer.from(sign(null,archiveInventorySigningBytes(inv),slot==='rollback'&&mode==='wrong-signer'?foreign.privateKey:key.privateKey).toString('base64'));
  inventoryPins[slot]=sha(invRaw);
  for(const [n,b] of [['installer.exe',artifact],['Nexowire-Windows-x64.zip',archive],['manifest.json',raw],['manifest.sig',sig],['archive-inventory.json',invRaw],['archive-inventory.sig',invSig]])await writeFile(path.join(dir,n),b);
 }
 const policyPath=path.join(root,'policy.json'),policy=Buffer.from(JSON.stringify(p));await writeFile(policyPath,policy);
 return {root,product,input:{policyPath,policySha256:sha(policy),bundleRoot:root,installerPath,inventoryPins}};
}
test('full signed inventory pair checks actual ZIP contents and reaches unsigned native lifecycle denial',async t=>{
 const f=await fixture(t),r=await prepareNativeInstallerLifecycleReview(f.input);
 assert.equal(r.archiveCompletenessVerified,true);assert.equal(r.nativeArguments.length,35);assert.equal(r.nativeArguments[0],'--review-lifecycle');
 for(const k of ['mutationAuthorityAvailable','executionSafe','productionApproved','rollbackAuthorized','activationAuthorized'])assert.equal(r[k],false);
 assert.deepEqual(r.archiveReviews.map(x=>x.files),[12,12]);
 await assert.rejects(run(f.input.installerPath,r.nativeArguments,{windowsHide:true,timeout:30000}),e=>e.code===4&&e.stderr.trim()==='NATIVE_INSTALLER_SIGNATURE_OR_TIMESTAMP_DENIED');
 const changed=r.nativeArguments.slice();changed[34]='0'.repeat(64);
 await assert.rejects(run(f.input.installerPath,changed,{windowsHide:true,timeout:30000}),e=>e.code===3&&e.stderr.trim()==='NATIVE_INSTALLER_ARTIFACT_UNVERIFIED');
 const ledger=path.join(f.root,'current.sqlite'),preserved=path.join(f.root,'preserved.sqlite'),marker=path.join(f.root,'attempt.json');
 const {DatabaseSync}=await import('node:sqlite');let db=new DatabaseSync(ledger);db.exec("CREATE TABLE ledger(k TEXT PRIMARY KEY); INSERT INTO ledger VALUES('committed')");db.close();
 await writeFile(preserved,await readFile(ledger));db=new DatabaseSync(ledger);db.exec("INSERT INTO ledger VALUES('UNKNOWN')");db.close();await writeFile(marker,'{"attempt":"original","state":"UNKNOWN"}');
 const files=[ledger,preserved,marker],before=await Promise.all(files.map(async x=>sha(await readFile(x))));assert.notEqual(before[0],before[1]);
 for(const [op,code] of [['--install',20],['--update',20],['--rollback',21],['--resume',21],['--uninstall',22]])await assert.rejects(run(f.input.installerPath,[op],{cwd:f.root,windowsHide:true,timeout:10000}),e=>e.code===code&&e.stdout.trim()==='');
 assert.deepEqual(await Promise.all(files.map(async x=>sha(await readFile(x)))),before);
});
for(const [mode,reason] of [['missing','ARCHIVE_CONTENT_MISSING'],['extra','ARCHIVE_CONTENT_EXTRA'],['changed','ARCHIVE_CONTENT_DIGEST'],['alias','ARCHIVE_CONTENT_ALIAS'],['symlink','ARCHIVE_CONTENT_TYPE'],['wrong-source','INVENTORY_BINDING_DENIED'],['wrong-signer','INVENTORY_BINDING_DENIED']])test('independently pinned '+mode+' rollback ZIP denied',async t=>{
 const f=await fixture(t,mode);await assert.rejects(prepareNativeInstallerLifecycleReview(f.input),e=>e.message==='NATIVE_INSTALLER_'+reason&&e.cause===undefined);
});
test('pre-cancelled lifecycle review never authorizes',async t=>{const f=await fixture(t);const c=new AbortController();c.abort();await assert.rejects(prepareNativeInstallerLifecycleReview({...f.input,signal:c.signal}),/REVIEW_CANCELLED/);});

test('P0 new original attempt codec matches real AI01 supervisor held-file observation; no status-to-effect conversion',async t=>{
 const f=await fixture(t),review=await prepareNativeInstallerLifecycleReview(f.input);
 const original={action:'update',attemptId:'12345678-1234-1234-1234-123456789abc',operationNonce:'1'.repeat(64),registrationSha256:'2'.repeat(64),fileIdentitySha256:'3'.repeat(64),ledgerEvidenceSha256:'4'.repeat(64)};
 const intent=buildInstallerOriginalIntent(review,original);
 assert.equal(intent.effectAuthorized,false);assert.equal(intent.operationId,original.attemptId);assert.equal(intent.writer,'MANUAL');
 const expectedRelease=sha(Buffer.concat([Buffer.from('nexowire.installer.release-set.v1\0'),...[1,6,11,16,18,20,22,24,26,28,30,32,34].map(i=>Buffer.from(review.nativeArguments[i],'hex'))]));
 assert.equal(intent.binding.releaseSetSha256,expectedRelease);
 for(const [key,value] of [['action','install'],['attemptId','12345678-1234-1234-1234-123456789abd'],['operationNonce','5'.repeat(64)],['registrationSha256','6'.repeat(64)],['fileIdentitySha256','7'.repeat(64)],['ledgerEvidenceSha256','8'.repeat(64)]])
  assert.notEqual(buildInstallerOriginalIntent(review,{...original,[key]:value}).intentSha256,intent.intentSha256);
 assert.throws(()=>buildInstallerOriginalIntent({...review},original),/ORIGINAL_INTENT_INPUT_DENIED/);
 assert.throws(()=>buildInstallerOriginalIntent(review,{...original,action:'rollback'}),/ORIGINAL_INTENT_INPUT_DENIED/);
 const operation=installerOrdinaryOperation(intent,{sequence:'7',hash:'9'.repeat(64)});
 assert.deepEqual(Object.keys(operation).sort(),['head','intentSha256','operationId','operationNonce','writer']);
 // Exact R6 scope layout from AI02; fixture-only original registration
 // and scope values, no claim of authenticated provider readback here.
 const scope={...Object.fromEntries(['authorityId','storeId','ownerAccountId','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','directoryId','restoreEpoch','tenantId'].map(k=>[k,'12345678-1234-1234-1234-123456789aaa'])),
  ownerEpoch:'1',generation:'1',directoryGeneration:'1',directoryHead:'a'.repeat(64),registrationSha256:original.registrationSha256,fileIdentitySha256:original.fileIdentitySha256,...operation};
 const sort=v=>v!==null&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,sort(v[k])])):v;
 const reservation=v=>sha(Buffer.from(JSON.stringify(sort(v))));
 const observed=matchInstallerHistoricalOriginalScope(intent,scope,reservation(scope));
 assert.equal(observed.effectAuthorized,false);assert.equal(observed.rollbackAuthorized,false);
 for(const [k,v] of [['operationId','12345678-1234-1234-1234-123456789abd'],['operationNonce','5'.repeat(64)],['registrationSha256','6'.repeat(64)],['fileIdentitySha256','7'.repeat(64)],['intentSha256','8'.repeat(64)]]){
  const changed={...scope,[k]:v};
  assert.throws(()=>matchInstallerHistoricalOriginalScope(intent,changed,reservation(changed)),/HISTORICAL_ORIGINAL_INTENT_DENIED/);
 }
 assert.throws(()=>matchInstallerHistoricalOriginalScope(intent,scope,'a'.repeat(64)),/HISTORICAL_ORIGINAL_INTENT_DENIED/);
 const supervisor=process.env.NX_INSTALLER_SUPERVISOR_FIXTURE;assert.ok(supervisor);
 const native=await run(supervisor,[...review.nativeArguments,f.input.installerPath,f.root,'2',original.attemptId,original.operationNonce,original.registrationSha256,original.fileIdentitySha256,original.ledgerEvidenceSha256,intent.binding.policySha256,intent.binding.releaseSetSha256,intent.intentSha256],{windowsHide:true,timeout:30000});
 assert.deepEqual(native.stdout.trim().split(/\r?\n/),['PASS installer_cross_language_intent_exact','PASS installer_protected_supervisor_ordinary_observation_only','PASS installer_changed_original_intent_sticky_unknown','PASS installer_historical_original_registration_preserved_status_only','PASS installer_protected_supervisor_cancellation_sticky_unknown']);
 assert.equal(native.stderr.trim(),'');t.diagnostic(native.stdout.trim());
 // A locally derived digest, even with a verified artifact inventory, is not
 // an independently issued effect. All public entrypoints reject it.
 const files=[path.join(f.root,'current.sqlite'),path.join(f.root,'preserved.sqlite'),path.join(f.root,'attempt.json')];
 const {DatabaseSync}=await import('node:sqlite');
 let db=new DatabaseSync(files[0]);db.exec("CREATE TABLE ledger(k TEXT PRIMARY KEY); INSERT INTO ledger VALUES('committed')");db.close();
 await writeFile(files[1],await readFile(files[0]));db=new DatabaseSync(files[0]);db.exec("INSERT INTO ledger VALUES('UNKNOWN')");db.close();
 await writeFile(files[2],JSON.stringify({attemptId:original.attemptId,intentSha256:intent.intentSha256,state:'UNKNOWN'}));
 const before=await Promise.all(files.map(async p=>sha(await readFile(p))));assert.notEqual(before[0],before[1]);
 for(const op of ['--install','--update','--rollback','--uninstall','--resume'])await assert.rejects(run(f.input.installerPath,[op,intent.intentSha256],{cwd:f.root,windowsHide:true,timeout:10000}),e=>e.code===2&&e.stderr.trim()==='NATIVE_INSTALLER_INPUT_INVALID'&&e.stdout.trim()==='');
 assert.deepEqual(await Promise.all(files.map(async p=>sha(await readFile(p)))),before);
});
async function hashFileStreaming(p){const h=createHash('sha256');for await(const b of createReadStream(p,{highWaterMark:65536}))h.update(b);return h.digest('hex');}
test('P0 new 256 MiB stored archive cap exact and plus-one across Node native and PowerShell',async t=>{
 const f=await fixture(t);assert.equal(INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES,268435456);
 const supervisor=process.env.NX_INSTALLER_SUPERVISOR_FIXTURE;assert.ok(supervisor);
 const boundary=path.join(f.root,'boundary.bin');
 const h=await open(boundary,'wx');try{await h.truncate(INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES);}finally{await h.close();}
 const hash=await hashFileStreaming(boundary);
 const ok=await run(supervisor,['--size',boundary,hash],{windowsHide:true,timeout:60000});
 assert.equal(ok.stderr.trim(),'');
 const handle=await open(boundary,'r+');try{await handle.truncate(INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES+1);}finally{await handle.close();}
 // A correct digest for the now larger file must not bypass the cap.
 const largerHash=await hashFileStreaming(boundary);
 await assert.rejects(run(supervisor,['--size',boundary,largerHash],{windowsHide:true,timeout:60000}),e=>e.code===3);
 for(const slot of ['target','rollback']){
  const p=path.join(f.root,slot,'Nexowire-Windows-x64.zip'),original=await readFile(p);
  const zipHandle=await open(p,'r+');try{await zipHandle.truncate(INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES+1);}finally{await zipHandle.close();}
  await assert.rejects(prepareNativeInstallerReview(f.input),{message:'NATIVE_INSTALLER_ARCHIVE_CUSTODY_SIZE_LIMIT'});
  await assert.rejects(prepareNativeInstallerLifecycleReview(f.input),{message:'NATIVE_INSTALLER_ARCHIVE_CUSTODY_SIZE_LIMIT'});
  await writeFile(p,original);
 }
 const inv=path.join(f.root,'rollback','archive-inventory.json');
 const script=fileURLToPath(new URL('../../scripts/native-installer-archive-review.ps1',import.meta.url));
 await assert.rejects(run('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  ['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script,'-Archive',boundary,'-ArchiveSha256',largerHash,'-Inventory',inv,'-InventorySha256',f.input.inventoryPins.rollback],
  {windowsHide:true,timeout:30000}),e=>e.code===1&&/NATIVE_INSTALLER_ARCHIVE_CONTENT_SIZE_LIMIT/.test(e.stderr));
 t.diagnostic('native exact 256MiB matched; 256MiB+1 rejected by native, Node pair and direct PowerShell before content scan');
});

test('P0 product preparation: same original attempt, signed NWJOB6 and both actual ZIP-contained runtimes, preserved SQLite',async t=>{
 const f=await fixture(t,'product-evidence'),review=await prepareNativeInstallerLifecycleReview(f.input);
 const {DatabaseSync}=await import('node:sqlite');
 const {captureLegacyHubStateSnapshotProof}=await import('../../scripts/ai04-state-snapshot-proof.js');
 const {scheduledAgentV6ForwardSigningBytes}=await import('../../src/agent/windows-scheduled-v6-evidence.js');
 const current=path.join(f.root,'current'),preserved=path.join(f.root,'preserved');await mkdir(current);await mkdir(preserved);
 for(const dir of [current,preserved]){
  for(const name of ['audit.jsonl','credentials.json','devices.json','idempotency-records.json'])await writeFile(path.join(dir,name),'{}');
  const db=new DatabaseSync(path.join(dir,'idempotency-records.sqlite'));
  try{db.exec("CREATE TABLE idempotency_records(key TEXT PRIMARY KEY,status TEXT); INSERT INTO idempotency_records VALUES('known','succeeded'); CREATE TABLE idempotency_meta(key TEXT PRIMARY KEY,value TEXT); INSERT INTO idempotency_meta VALUES('schema_version','1')");}finally{db.close();}
 }
 // Preserve the actual byte-identical database, not a reconstructed logical state.
 await writeFile(path.join(preserved,'idempotency-records.sqlite'),await readFile(path.join(current,'idempotency-records.sqlite')));
 const baseline=await captureLegacyHubStateSnapshotProof(current);
 const old=f.product.rollback,target=f.product.target;
 const ledger=path.join(current,'idempotency-records.sqlite'),saved=path.join(preserved,'idempotency-records.sqlite');
 const before=[sha(await readFile(ledger)),sha(await readFile(saved))];
 const original={action:'update',attemptId:randomUUID(),operationNonce:'1'.repeat(64),registrationSha256:'2'.repeat(64),fileIdentitySha256:'3'.repeat(64),ledgerEvidenceSha256:'4'.repeat(64)};
 const intent=buildInstallerOriginalIntent(review,original),head={sequence:'7',hash:'9'.repeat(64)},operation=installerOrdinaryOperation(intent,head);
 const enrolled={...original,policySha256:intent.binding.policySha256,releaseFileSha256:[1,6,11,16,18,20,22,24,26,28,30,32,34].map(i=>review.nativeArguments[i]),head};
 const forwardKey=generateKeyPairSync('ed25519'),releaseKey=generateKeyPairSync('ed25519');
 const fder=forwardKey.publicKey.export({format:'der',type:'spki'}),rder=releaseKey.publicKey.export({format:'der',type:'spki'});
 const observed={deviceId:randomUUID(),installationId:randomUUID(),bootEpoch:randomUUID(),attemptId:original.attemptId,
  sourceCommit:target.core.sourceCommit,fenceGeneration:4,fenceSha256:'5'.repeat(64),taskName:'Nexowire Prelogin Agent',
  taskDefinitionSha256:'6'.repeat(64),principalSid:'S-1-5-18',sessionId:0,runtimeManifestSha256:sha(target.candidate.manifestUtf8),
  launcherSha256:target.core.files.find(x=>x.path==='launcher.ps1').sha256,helperSha256:target.core.files.find(x=>x.path==='helper.exe').sha256,
  launcherIdentity:'1:2:3:4:5',helperIdentity:'1:2:4:4:5'};
 const issued=Date.now()-100,payload={kind:'nexowire.scheduled-agent-v6.forward.v1',binding:observed,issuedAtMs:issued,expiresAtMs:issued+120000};
 const envelope=v=>({payload:v,signature:sign(null,scheduledAgentV6ForwardSigningBytes(v),forwardKey.privateKey).toString('base64url')});
 const scheduled={observed,forwardEnvelope:envelope(payload),forwardSpkiBase64:fder.toString('base64'),releaseSpkiBase64:rder.toString('base64'),forwardSpkiSha256:sha(fder),releaseSpkiSha256:sha(rder)};
 const recovery={candidate:old.candidate,reviewedRuntime:{manifestSha256:sha(old.candidate.manifestUtf8),sourceCommit:old.core.sourceCommit,releaseSequence:2,reader:'sqlite-only',schemaVersion:1},
  currentOfflineRoot:current,preservedOfflineRoot:preserved,
  approved:{treeSha256:baseline.treeSha256,sqliteRecords:baseline.sqliteRecords,runtimeManifestSha256:sha(old.candidate.manifestUtf8)},
  reviewedHelper:{path:'helper.exe',pin:{sha256:old.core.files.find(x=>x.path==='helper.exe').sha256,signerSha256:'7'.repeat(64)}}};
 const input={operation,original:enrolled,scheduled,target:{candidate:target.candidate,manifestArchivePath:target.manifestArchivePath,payloadArchiveRoot:target.payloadArchiveRoot,launcherPath:'launcher.ps1',helperPath:'helper.exe'},
  rollback:{manifestArchivePath:old.manifestArchivePath,payloadArchiveRoot:old.payloadArchiveRoot},recovery};
 const actual=await reviewInstallerProductEvidence(review,intent,input);
 assert.equal(actual.status,'INSTALLER_PRODUCT_EVIDENCE_REVIEWED_STATUS_ONLY');
 assert.equal(actual.attemptId,original.attemptId);assert.equal(actual.intentSha256,intent.intentSha256);assert.equal(actual.releaseSetSha256,intent.binding.releaseSetSha256);
 assert.equal(actual.sqliteBaselineSha256,baseline.treeSha256);assert.equal(actual.targetRuntimeManifestSha256,sha(target.candidate.manifestUtf8));
 assert.equal(actual.rollbackRuntimeManifestSha256,sha(old.candidate.manifestUtf8));
 assert.equal(actual.releaseAuthorityId,old.candidate.authorityId);
 assert.equal(actual.releasePublisherSpkiSha256,sha(Buffer.from(old.candidate.publisherSpkiBase64,'base64')));
 assert.equal(actual.acceptedReleaseSequence,2);assert.equal(actual.targetReleaseSequence,3);
 assert.equal(actual.acceptedReleaseManifestSha256,sha(old.candidate.manifestUtf8));
 assert.equal(actual.ledgerEvidenceSha256,original.ledgerEvidenceSha256);
 assert.notEqual(actual.ledgerEvidenceSha256,actual.sqliteBaselineSha256);
 assert.equal(Object.isFrozen(actual),true);
 for(const key of ['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'])assert.equal(actual[key],false);
 assert.deepEqual([sha(await readFile(ledger)),sha(await readFile(saved))],before);
 const other={...observed,attemptId:randomUUID()};
 await assert.rejects(reviewInstallerProductEvidence(review,intent,{...input,scheduled:{...scheduled,observed:other,forwardEnvelope:envelope({...payload,binding:other})}}),/PRODUCT_SCHEDULED_BINDING_DENIED/);
 await assert.rejects(reviewInstallerProductEvidence(review,intent,{...input,target:{...input.target,manifestArchivePath:'Nexowire/BUILD.txt'}}),/PRODUCT_RUNTIME_INVENTORY_DENIED/);
 // A target with its own valid signed authority/accepted anchor is not the
 // preserved rollback chain. Neither that nor an advanced anchor is admission.
 const foreignAuthority=randomUUID(),accepted=await old.candidate.readReleaseAnchor();
 await assert.rejects(reviewInstallerProductEvidence(review,intent,{...input,target:{...input.target,candidate:{...target.candidate,
  authorityId:foreignAuthority,readReleaseAnchor:async()=>({...accepted,authorityId:foreignAuthority})}}}),/PRODUCT_RELEASE_CHAIN_BINDING_DENIED/);
 const advanced={...accepted,acceptedSequence:3,acceptedManifestSha256:sha(target.candidate.manifestUtf8)};
 await assert.rejects(reviewInstallerProductEvidence(review,intent,{...input,target:{...input.target,candidate:{...target.candidate,
  readReleaseAnchor:async()=>({...advanced})}}}),/PRODUCT_RELEASE_ANCHOR_BINDING_DENIED/);
 let anchorReads=0;
 await assert.rejects(reviewInstallerProductEvidence(review,intent,{...input,target:{...input.target,candidate:{...target.candidate,
  readReleaseAnchor:async()=>({...(++anchorReads>2?advanced:accepted)})}}}),/PRODUCT_RELEASE_ANCHOR_BINDING_DENIED/);
 assert.equal(anchorReads,3);
 assert.deepEqual([sha(await readFile(ledger)),sha(await readFile(saved))],before);
 const cancel=new AbortController(),read=target.candidate.readReleaseAnchor;
 await assert.rejects(reviewInstallerProductEvidence(review,intent,{...input,signal:cancel.signal,target:{...input.target,candidate:{...target.candidate,readReleaseAnchor:async()=>{const v=await read();cancel.abort();return v;}}}}),/PRODUCT_REVIEW_CANCELLED/);
 assert.equal(cancel.signal.aborted,true);
 assert.deepEqual([sha(await readFile(ledger)),sha(await readFile(saved))],before);
 const writer=new DatabaseSync(ledger);try{writer.exec("INSERT INTO idempotency_records VALUES('unknown-attempt','unknown')");}finally{writer.close();}
 const changed=sha(await readFile(ledger));assert.notEqual(changed,before[0]);
 await assert.rejects(reviewInstallerProductEvidence(review,intent,input),/CURRENT_LEDGER_NOT_PRESERVED/);
 assert.deepEqual([sha(await readFile(ledger)),sha(await readFile(saved))],[changed,before[1]]);
 t.diagnostic('Actual ZIP membership + independently signed NWJOB6 + accepted SQLite runtime baseline reviewed; signed foreign attempt, wrong membership, unrelated authority, advanced/final-drift anchor, cancellation and real SQLite divergence denied without authority or write');
});
