import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtemp,mkdir,writeFile,readFile,rm,realpath,open} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import os from 'node:os';
import path from 'node:path';
import {canonicalAgentManifest,canonicalArchiveInventory,archiveInventorySigningBytes,prepareNativeInstallerLifecycleReview,buildInstallerOriginalIntent,installerOrdinaryOperation,INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES} from '../../scripts/native-installer-release-review.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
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
 const inventoryPins={};
 for(const slot of ['target','rollback']){
  const dir=path.join(root,slot);await mkdir(dir);
  const artifact=slot==='target'?native:Buffer.concat([native,Buffer.from([1])]);
  const m={schemaVersion:1,version:slot==='target'?'1.0.9':'1.0.5',sourceSha:(slot==='target'?'c':'d').repeat(40),artifactSha256:sha(artifact),publisher:p.manifestPublisher,minAgentVersion:'1.0.0',maxAgentVersion:'1.9.0',minHubVersion:'1.0.0',maxHubVersion:'1.9.0'};
  const raw=canonicalAgentManifest(m),sig=Buffer.from(sign(null,raw,key.privateKey).toString('base64'));
  const entries=names.map(n=>[n,Buffer.from(slot+':'+n)]);let actual=entries.slice();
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
 return {root,input:{policyPath,policySha256:sha(policy),bundleRoot:root,installerPath,inventoryPins}};
}

// Reuses exact existing signed manifest/inventory fixture and verifier.
// These are real fixture Ed25519 signatures, NOT Authenticode production trust.
const scope=JSON.parse(process.argv[2]);
const f=await fixture({after(){}});
const current=path.join(f.root,'current.sqlite'),preserved=path.join(f.root,'preserved.sqlite');
const db=new DatabaseSync(current);
try{db.exec("CREATE TABLE idempotency_records(key TEXT PRIMARY KEY,status TEXT); INSERT INTO idempotency_records VALUES('committed','succeeded')");}finally{db.close();}
await writeFile(preserved,await readFile(current));
const ledgerSha=sha(await readFile(current));
const ledgerEvidenceSha256=sha(Buffer.from(JSON.stringify({domain:'nexowire.lab.installer.original-ledger.v1',attemptId:scope.operationId,currentSha256:ledgerSha,preservedSha256:ledgerSha})));
const review=await prepareNativeInstallerLifecycleReview(f.input);
assert.equal(review.archiveCompletenessVerified,true);
assert.equal(review.nativeSignatureVerified,false);
assert.equal(review.mutationAuthorityAvailable,false);
const original={action:'update',attemptId:scope.operationId,operationNonce:scope.operationNonce,
 registrationSha256:scope.registrationSha256,fileIdentitySha256:scope.fileIdentitySha256,ledgerEvidenceSha256};
const intent=buildInstallerOriginalIntent(review,original);
const operation=installerOrdinaryOperation(intent,scope.head);
const indexes=[1,6,11,16,18,20,22,24,26,28,30,32,34];
const paths=[f.input.installerPath,review.nativeArguments[5],review.nativeArguments[10],...[15,17,19,21,23,25,27,29,31,33].map(i=>review.nativeArguments[i])];
const releaseFileSha256=indexes.map(i=>review.nativeArguments[i]);
assert.equal(paths.length,13);
const module=await import(pathToFileURL(path.join(process.env.NX_AI02,'src/security/installer-ordinary-intent.ts')).href);
const enrolled={...original,policySha256:intent.binding.policySha256,releaseFileSha256,head:scope.head};
const checked=module.verifyInstallerOrdinaryIntent(intent.binding,operation,enrolled);
assert.equal(checked.intentSha256,intent.intentSha256);assert.equal(checked.reservationStarted,false);assert.equal(checked.effectAuthorized,false);
assert.throws(()=>module.verifyInstallerOrdinaryIntent(intent.binding,operation,{...enrolled,head:{...scope.head,hash:'9'.repeat(64)}}),/INSTALLER_ORIGINAL_INTENT_DENIED/);
assert.throws(()=>module.verifyInstallerOrdinaryIntent(intent.binding,operation,{...enrolled,releaseFileSha256:['0'.repeat(64),...releaseFileSha256.slice(1)]}),/INSTALLER_ORIGINAL_INTENT_DENIED/);
process.stdout.write(JSON.stringify({root:f.root,operation,binding:intent.binding,enrolled,releaseFiles:paths.map((p,i)=>[p,releaseFileSha256[i]]),ledgers:[[current,ledgerSha],[preserved,ledgerSha]]}));
