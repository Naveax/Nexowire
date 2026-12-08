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

// Real enrolled TS provider, existing precise-clock module and signed
// correspondence verifier. All credentials below are disposable LAB keys;
// no native effect pipe is used and no listener or product writer is started.
async function productObserverFixture(t,f,review,intent,input,baseline){
 const {X509Certificate}=await import('node:crypto');
 const {PassThrough}=await import('node:stream');
 const {createServer}=await import('node:https');
 const {createRecoveryRuntimeClock}=await import('../../src/security/recovery-runtime-clock.js');
 const {ProtectedRecoveryRuntimeAdmission,ProtectedSupervisorStatusPipe}=await import('../../src/security/recovery-provider-runtime-admission.js');
 const {ProtectedRecoveryWitnessReadback}=await import('../../src/security/recovery-provider-readback.js');
 const modulePath=process.env.NX_TEST_PRECISE_CLOCK_PATH;assert.ok(modulePath);
 const clock=createRecoveryRuntimeClock({modulePath,moduleSha256:sha(await readFile(modulePath))});
 const dir=path.join(f.root,'observer-tls');await mkdir(dir);
 const openssl=(...args)=>run('openssl',args,{cwd:dir,windowsHide:true});
 await openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=NX LAB CA');
 for(const side of ['server','client']){
  await openssl('req','-newkey','rsa:2048','-nodes','-keyout',side+'.key','-out',side+'.csr','-subj','/CN='+side);
  await writeFile(path.join(dir,side+'.ext'),side==='server'?'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n':'extendedKeyUsage=clientAuth\n');
  await openssl('x509','-req','-in',side+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',side+'.pem','-days','1','-extfile',side+'.ext');
 }
 const readTls=p=>readFile(path.join(dir,p),'utf8');
 const certificate=await readTls('ca.pem'),serverCert=await readTls('server.pem'),serverKey=await readTls('server.key');
 const tls={caPem:certificate,clientCertificatePem:await readTls('client.pem'),clientKeyPem:await readTls('client.key'),serverSpkiSha256:sha(new X509Certificate(serverCert).publicKey.export({type:'spki',format:'der'}))};
 const key=()=>{const pair=generateKeyPairSync('ed25519');return {...pair,pin:{publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'}).toString(),spkiSha256:sha(pair.publicKey.export({type:'spki',format:'der'}))}};};
 const directory=key(),originalSigner=key(),ack=key(),restore=key(),consent=key(),effectSigner=key(),observer=key(),helper=key(),coreObserver=key(),dispatch=key();
 const writers=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
 const participants=Object.fromEntries(writers.map(w=>[w,w==='OWNER_DIRECTORY'?directory:key()]));
 const r={authorityId:randomUUID(),storeId:randomUUID(),ownerAccountId:randomUUID(),ownerEpoch:'4',
  directoryHead:sha('directory'),deviceId:input.scheduled.observed.deviceId,installationLineageId:randomUUID(),resourceId:randomUUID(),
  bootId:randomUUID(),sessionEpoch:randomUUID(),generation:'7',directoryId:randomUUID(),directoryGeneration:'11',
  restoreEpoch:randomUUID(),registrationSha256:intent.binding.registrationSha256,installationId:randomUUID(),
  enrollmentId:randomUUID(),grantOwnerId:randomUUID(),deviceEpoch:randomUUID()};
 const approved={runtime:input.recovery.reviewedRuntime,helperPin:input.recovery.reviewedHelper.pin,
  approvedStateSha256:baseline.treeSha256,sqliteTreeSha256:baseline.treeSha256,sqliteRecords:baseline.sqliteRecords};
 const sorted=v=>Array.isArray(v)?v.map(sorted):v!==null&&typeof v==='object'?
  Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,sorted(x)])):v;
 const canonical=v=>JSON.stringify(sorted(v)),mode={replay:false,custodyLost:false,afterOuterLoss:false,inventoryMismatch:false,expired:false,rawDrift:false,finishLoss:false,shortBudget:false,cancelled:false},failures=[];
 const {measureEnrolledInstallerCorrespondenceRemaining}=await import('../../scripts/installer-correspondence-measurement.mjs');
 // Explicitly LAB-only custody stand-in. The exact AI03 collector below reads real
 // offline fixture bytes, but this never supplies an enrolled native owner.
 const held=Object.freeze(Object.fromEntries(['sessionBinding','ledgerIdentitySha256','heldArtifactsSha256','stateInventorySha256','anchorReadbackSha256','fenceEvidenceSha256','scopeSha256'].map(k=>[k,sha('LAB-only:'+k)])));
 const {coreRuntimeHeldInventorySha256}=await import('../../src/security/core-runtime-package-manifest.js');
 const candidate=input.recovery.candidate,acceptedManifest=JSON.parse(Buffer.from(candidate.manifestUtf8).toString('utf8'));
 const acceptedManifestPath=path.join(dir,'accepted.manifest.json'),acceptedSignaturePath=path.join(dir,'accepted.manifest.sig');
 await writeFile(acceptedManifestPath,candidate.manifestUtf8);await writeFile(acceptedSignaturePath,candidate.signatureBase64+'\n');
 const originalLedgerBytes=await readFile(path.join(f.root,'original-ledger-evidence.bin'));
 const stages=['BEFORE_MEASUREMENT','AFTER_MEASUREMENT','BEFORE_SIGN','AFTER_SIGN','AFTER_OUTER_SIGN'];
 let measurements=0,completed=0,stageIndex=0,firstMeasurement,requestStart=0n,finalDeadline=0n,preSignDeadline=0n,heldActive=false;
 const budgets=[];
 const elapsed=()=>Number(process.hrtime.bigint()-requestStart)/1e6;
 const observe=async(stage,signal)=>{
  signal?.throwIfAborted();
  if(!heldActive||stage!==stages[stageIndex]||mode.custodyLost||mode.afterOuterLoss&&stage==='AFTER_OUTER_SIGN'||process.hrtime.bigint()>=finalDeadline)throw Error('LAB_CUSTODY_LOST');
  // LAB-only projection from actual fixture bytes. This is NOT SCM custody.
  const files=await Promise.all(acceptedManifest.files.map(async file=>{const bytes=await readFile(path.join(candidate.payloadRoot,file.path));return {...file,bytes:bytes.length,sha256:sha(bytes)};}));
  const acceptedRuntimeMeasurement={manifestSha256:sha(await readFile(acceptedManifestPath)),signatureFileSha256:sha(await readFile(acceptedSignaturePath)),
   inventorySha256:mode.inventoryMismatch?'f'.repeat(64):coreRuntimeHeldInventorySha256({...acceptedManifest,files}),files:files.length,payloadBytes:files.reduce((n,v)=>n+v.bytes,0)};
  const ledgerRawSha256=sha(await readFile(path.join(f.root,'original-ledger-evidence.bin')));
  const measurement={...held,ledgerRawSha256:mode.rawDrift&&stageIndex>0?'e'.repeat(64):ledgerRawSha256,acceptedRuntimeMeasurement,effectAuthorized:false};
  if(stageIndex===0)firstMeasurement=canonical(measurement);
  else if(canonical(measurement)!==firstMeasurement)throw Error('LAB_CUSTODY_LOST');
  if(ledgerRawSha256===intent.binding.ledgerEvidenceSha256||ledgerRawSha256!==sha(originalLedgerBytes))throw Error('LAB_LEDGER_LINKAGE_CHANGED');
  stageIndex++;return measurement;
 };
 const owner={review,intent,input,approved,
  readAcceptedRuntime:async signal=>{signal.throwIfAborted();if(mode.shortBudget){await new Promise(resolve=>setTimeout(resolve,75));signal.throwIfAborted();}return {candidate:{...candidate,manifestUtf8:await readFile(acceptedManifestPath)},signatureFileBytes:await readFile(acceptedSignaturePath)};},
  checkHeld:signal=>observe(stages[stageIndex],signal)};
 let calls=0,receipt;
 const server=createServer({key:serverKey,cert:serverCert,ca:certificate,requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{
  try{
   assert.equal(req.socket.authorized,true);assert.equal(req.socket.getProtocol(),'TLSv1.3');
   assert.equal(sha(req.socket.getPeerCertificate().raw),sha(new X509Certificate(tls.clientCertificatePem).raw));
   assert.equal(req.url,'/v1/lifecycle/writer-evidence');assert.equal(req.method,'POST');
   const parts=[];for await(const chunk of req)parts.push(chunk);const raw=Buffer.concat(parts),outerRequest=JSON.parse(raw);
   assert.equal(raw.toString(),canonical(outerRequest));calls++;
   assert.equal(outerRequest.domain,'nexowire.lifecycle.boundary.provider.v1');
   assert.equal(outerRequest.action,'READ_INSTALLER_OBSERVER_CORRESPONDENCE');
   assert.equal(outerRequest.authorityId,r.authorityId);assert.equal(outerRequest.storeId,r.storeId);
   const p=outerRequest.payload,q=p.challenge;
   assert.equal(p.writer,'MANUAL');assert.equal(p.observerSpkiSha256,observer.pin.spkiSha256);
   assert.equal(p.scope.registrationSha256,r.registrationSha256);assert.equal(p.scope.intentSha256,input.operation.intentSha256);
   assert.deepEqual(q.originalBinding,intent.binding);assert.deepEqual(q.operation,input.operation);
   assert.equal(q.domain,'nexowire.installer.ledger-sqlite-correspondence.v1');
   // AI03 measurement uses independently owned inputs, never q.preparation as input.
   // No real custody or signature key is provisioned in this LAB fixture.
   requestStart=process.hrtime.bigint();stageIndex=0;firstMeasurement=undefined;heldActive=true;
   // Test-local application start; the actual Python ingress/slot deadline is AI03-owned.
   preSignDeadline=requestStart+2000000000n;finalDeadline=requestStart+2200000000n;
   const ac=new AbortController();if(mode.cancelled)ac.abort();
   const remaining=()=>Math.floor(Number(preSignDeadline-process.hrtime.bigint())/1e6);
   try{
   // Never renew the deadline after simulated transport/dispatch time.
   if(mode.shortBudget)preSignDeadline=process.hrtime.bigint()+50000000n;
   const remainingMs=mode.expired?0:remaining();budgets.push(remainingMs);
   const measured=await measureEnrolledInstallerCorrespondenceRemaining(owner,remainingMs,ac.signal);
   measurements++;assert.deepEqual(measured.preparation,q.preparation);
   await observe('BEFORE_SIGN');
   if(process.hrtime.bigint()>=preSignDeadline||ac.signal.aborted)throw Error('LAB_PRE_SIGN_DEADLINE');
   
   // Test-local codec linkage only: never claim this is the production original verifier.
   const ledger=sha(Buffer.concat([Buffer.from('LAB-only original codec domain\0'),await readFile(path.join(f.root,'original-ledger-evidence.bin'))]));
   assert.equal(ledger,intent.binding.ledgerEvidenceSha256);
   const now=clock.now(),payload=canonical({domain:q.domain,decision:'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_STATUS_ONLY',
    nonce:q.nonce,requestSha256:sha(canonical(q)),observerSpkiSha256:observer.pin.spkiSha256,
    observedLedgerEvidenceSha256:ledger,observedSqliteBaselineSha256:measured.sqliteBaselineSha256,
    observedApprovedStateSha256:measured.approvedStateSha256,nativeObservationSha256:sha(firstMeasurement),
    effectAuthorized:false,issuedMs:now,expiresMs:now+1000});
   const result=mode.replay&&receipt?receipt:{payload,proof:sign(null,Buffer.from(payload),observer.privateKey).toString('base64url')};receipt=result;
   await observe('AFTER_SIGN');
   const outer=canonical({domain:outerRequest.domain,action:outerRequest.action,authorityId:r.authorityId,storeId:r.storeId,
    nonce:outerRequest.nonce,requestSha256:sha(raw),issuedMs:now,expiresMs:now+1500,result});
   const body=Buffer.from(canonical({payload:Buffer.from(outer).toString('base64url'),signature:sign(null,Buffer.from(outer),participants.MANUAL.privateKey).toString('base64url')}));
   await observe('AFTER_OUTER_SIGN');
   // Explicit finish corresponds to the existing native finish operation; no sixth stage.
   if(!heldActive||stageIndex!==stages.length||mode.finishLoss||process.hrtime.bigint()>=finalDeadline||clock.now()>=now+1000)throw Error('LAB_FINAL_DEADLINE');
   heldActive=false;
   completed++;t.diagnostic('AI03 collector LAB five stages, total ms='+elapsed().toFixed(3));
   res.writeHead(200,{'content-type':'application/json','content-length':body.length});res.end(body);
   }catch(error){
    heldActive=false;
    if(mode.custodyLost||mode.afterOuterLoss||mode.inventoryMismatch||mode.expired||mode.rawDrift||mode.finishLoss||mode.shortBudget||mode.cancelled){res.writeHead(403);res.end();return;}
    throw error;
   }
  }catch(error){failures.push(error);res.destroy();}
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.deepEqual(failures,[]);});
 const origin='https://127.0.0.1:'+server.address().port;
 const ep=(k,p)=>({...k.pin,...tls,endpoint:origin+p});
 const witness=new ProtectedRecoveryWitnessReadback({...tls,authorityId:r.authorityId,storeId:r.storeId,
  endpoint:origin+'/v1/lifecycle/readback',witnessPublicKeyPem:restore.pin.publicKeyPem,
  witnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256});
 const readPipe=new PassThrough(),writePipe=new PassThrough();let pipeBytes=0;
 writePipe.on('data',b=>{pipeBytes+=b.length;});const pipe=new ProtectedSupervisorStatusPipe(readPipe,writePipe);
 t.after(()=>pipe.invalidate());
 const provider=new ProtectedRecoveryRuntimeAdmission({registration:r,sharedClock:clock,
  evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:directory.pin,directoryId:r.directoryId,
   installationId:r.installationId,enrollmentId:r.enrollmentId,witness,
   participants:Object.fromEntries(writers.map(w=>[w,participants[w].pin])),
   originalAuthorizationSignerSpkiSha256:originalSigner.pin.spkiSha256,
   restoreWitnessSpkiSha256:restore.pin.spkiSha256,recoveryAckSpkiSha256:ack.pin.spkiSha256},
  originalSigner:originalSigner.pin,directory:ep(directory,'/v1/lifecycle/owner-directory'),
  participants:Object.fromEntries(writers.map(w=>[w,ep(participants[w],'/v1/lifecycle/writer-evidence')])),
  ack:ep(ack,'/v1/lifecycle/ack'),
  ackRegistration:{serviceIdentity:'fixture-ack',registrationReceiptSha256:sha('ack-reg'),custodyReceiptSha256:sha('ack-custody')},
  durableOperations:{tenantId:randomUUID(),fileIdentitySha256:intent.binding.fileIdentitySha256,
   writer:ep(restore,'/v1/lifecycle/ordinary-writer'),issuance:ep(restore,'/v1/lifecycle/ack-issuance'),
   supervisorStatusPipe:pipe,ordinaryEffect:{consentKey:consent.pin,signerKey:effectSigner.pin,
    installerIntent:{binding:intent.binding,original:input.original}}},installerObserver:{observer:observer.pin,approved}});
 const forbidden=()=>assert.fail('preparation cannot start a writer or native effect');
 const database={host:'127.0.0.1',port:5432,database:'fixture',caPem:certificate};

 const composition={core:{authorityId:r.authorityId,recoveryWitness:witness,database,host:'127.0.0.1',port:12341,
  privateKeyPem:dispatch.privateKey.export({type:'pkcs8',format:'pem'}).toString(),
  nativeCompletion:{observerPublicKeyPem:coreObserver.pin.publicKeyPem},verifyProvenance:forbidden,
  readProtectedBroker:forbidden,verifyOwnerRevocation:forbidden,verifyNativeDrain:forbidden,readNativeDrainProof:forbidden},
  transfer:{database,authority:{authorityId:r.authorityId,recoveryWitness:witness},
   server:{authorityId:r.authorityId,verifyIndependentProvenance:forbidden}},
  selection:{database,authority:{scope:{authorityId:r.authorityId,deviceId:r.deviceId,ownerId:r.grantOwnerId,
   deviceEpoch:r.deviceEpoch,sessionEpoch:r.sessionEpoch,ownerEpoch:Number(r.ownerEpoch),generation:Number(r.generation)},
   legacyWitness:witness,verifyProvenance:forbidden},nativeEvidence:{observerPublicKeyPem:helper.pin.publicKeyPem}},
  rollbackGuard:{observerPublicKeyPem:observer.pin.publicKeyPem,approved,requestProof:forbidden},
  transferHost:'127.0.0.1',transferPort:12342,selectionHost:'127.0.0.1',selectionPort:12343,
  startupScope:{ownerId:r.grantOwnerId,targetDeviceId:r.deviceId},verifyTransferRuntimeDrain:forbidden};
 return {provider,composition,mode,calls:()=>calls,measurements:()=>measurements,completed:()=>completed,budgets:()=>budgets.slice(),pipeBytes:()=>pipeBytes};
}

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
 const originalLedger=Buffer.from('independent original ledger evidence fixture');await writeFile(path.join(f.root,'original-ledger-evidence.bin'),originalLedger);
 const original={action:'update',attemptId:randomUUID(),operationNonce:'1'.repeat(64),registrationSha256:'2'.repeat(64),fileIdentitySha256:'3'.repeat(64),ledgerEvidenceSha256:sha(Buffer.concat([Buffer.from('LAB-only original codec domain\0'),originalLedger]))};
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
 const {reviewInstallerProductObserverCorrespondence}=await import('../../scripts/native-installer-product-correspondence.mjs');
 const observer=await productObserverFixture(t,f,review,intent,input,baseline);
 // A genuinely signed forward envelope for another enrolled device must not
 // reach the MANUAL route, even though the original attempt is unchanged.
 const foreignScheduled={...observed,deviceId:randomUUID()};
 await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,{...input,scheduled:{...scheduled,observed:foreignScheduled,forwardEnvelope:envelope({...payload,binding:foreignScheduled})}},observer),/INSTALLER_SCHEDULED_DEVICE_BINDING_DENIED/);
 assert.equal(observer.calls(),0);assert.equal(observer.pipeBytes(),0);
 const combined=await reviewInstallerProductObserverCorrespondence(review,intent,input,observer);
 assert.equal(combined.correspondence.status,'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_MATCHED_STATUS_ONLY');
 assert.deepEqual(combined.preparation,actual);
 assert.equal(combined.correspondence.ledgerEvidenceSha256,actual.ledgerEvidenceSha256);
 assert.equal(combined.correspondence.sqliteBaselineSha256,actual.sqliteBaselineSha256);
 for(const k of ['reservationStarted','activationAuthorized','rollbackAuthorized','effectAuthorized','writerQuiescenceVerified','productionApproved'])assert.equal(combined.correspondence[k],false);
 assert.equal(observer.calls(),1);assert.equal(observer.pipeBytes(),0);
 assert.ok(Object.isFrozen(combined)&&Object.isFrozen(combined.correspondence));
 await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,input,{...observer,requestProof:async()=>assert.fail('caller callback used')}),/INSTALLER_OBSERVER_CALLBACK_DENIED/);
 assert.equal(observer.calls(),1);
 observer.mode.replay=true;
 await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,input,observer),/INSTALLER_OBSERVER_CORRESPONDENCE_DENIED/);
 assert.equal(observer.calls(),2);assert.equal(observer.measurements(),2);
 observer.mode.replay=false;observer.mode.custodyLost=true;
 await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,input,observer),/DENIED/);
 assert.equal(observer.calls(),3);assert.equal(observer.measurements(),2);
 observer.mode.custodyLost=false;observer.mode.afterOuterLoss=true;
 await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,input,observer),/DENIED/);
 assert.equal(observer.completed(),2);assert.equal(observer.measurements(),3);
 observer.mode.afterOuterLoss=false;observer.mode.inventoryMismatch=true;
 await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,input,observer),/DENIED/);
 assert.equal(observer.measurements(),3);assert.equal(observer.completed(),2);
 observer.mode.inventoryMismatch=false;observer.mode.expired=true;
 await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,input,observer),/DENIED/);
 assert.equal(observer.measurements(),3);assert.equal(observer.completed(),2);
 observer.mode.expired=false;
 for(const name of ['shortBudget','cancelled','rawDrift','finishLoss']){
  observer.mode[name]=true;
  await assert.rejects(reviewInstallerProductObserverCorrespondence(review,intent,input,observer),/DENIED/);
  observer.mode[name]=false;assert.equal(observer.completed(),2);
 }
 assert.equal(observer.measurements(),4);
 assert.ok(observer.budgets()[0]>0&&observer.budgets()[0]<=2000);
 assert.ok(observer.budgets().some(x=>x<=0));
 assert.ok(observer.budgets().some(x=>x>0&&x<=50));
 assert.notEqual(sha(originalLedger),actual.ledgerEvidenceSha256);
 assert.equal(observer.pipeBytes(),0);
 assert.deepEqual([sha(await readFile(ledger)),sha(await readFile(saved))],before);
 t.diagnostic('Actual AI05 preparation -> enrolled AI02 mTLS MANUAL route -> exact AI03 remaining-budget Windows offline collector; five stages and explicit LAB finish; raw/codec/tree distinct, expiry/cancel/drift/finish denial; no effect pipe');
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
