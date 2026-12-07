// Review-only bridge to #551's SignedAgentManifest format. Never invokes
// the candidate, mutates an anchor, provisions a signer or grants installation.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {constants} from 'node:fs';
import {lstat,open,realpath} from 'node:fs/promises';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import os from 'node:os';
// Supported compressed/on-disk cap is the exact existing AI01 native custody cap.
// Uncompressed inventory total and per-entry expansion remain independently bounded.
export const INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES=256*1024*1024;
const sha=b=>createHash('sha256').update(b).digest('hex');
const hex64=/^[a-f0-9]{64}$/, hex40=/^[a-f0-9]{40}$/;
const version=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const fields=['schemaVersion','version','sourceSha','artifactSha256','publisher','minAgentVersion','maxAgentVersion','minHubVersion','maxHubVersion'];
const deny=code=>{throw Error('NATIVE_INSTALLER_'+code);};
function exact(v,keys){return !!v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));}
function ver(v){if(typeof v!=='string'||!version.test(v))deny('VERSION_INVALID');const a=v.split('.').map(Number);if(!a.every(Number.isSafeInteger))deny('VERSION_INVALID');return a;}
function cmp(a,b){const l=ver(a),r=ver(b);for(let i=0;i<3;i++)if(l[i]!==r[i])return l[i]<r[i]?-1:1;return 0;}
function within(x,a,b){return cmp(x,a)>=0&&cmp(x,b)<=0;}
export function canonicalAgentManifest(m){
  if(!exact(m,fields)||m.schemaVersion!==1||typeof m.sourceSha!=='string'||!hex40.test(m.sourceSha)||
     typeof m.artifactSha256!=='string'||!hex64.test(m.artifactSha256)||typeof m.publisher!=='string'||
     !/^[A-Za-z0-9 &,.-]{3,128}$/.test(m.publisher))deny('MANIFEST_INVALID');
  for(const k of ['version','minAgentVersion','maxAgentVersion','minHubVersion','maxHubVersion'])ver(m[k]);
  if(cmp(m.minAgentVersion,m.maxAgentVersion)>0||cmp(m.minHubVersion,m.maxHubVersion)>0)deny('MANIFEST_RANGE_INVALID');
  // Field order and JSON encoding intentionally match #551 exact 5099cd1b.
  return Buffer.from(JSON.stringify(Object.fromEntries(fields.map(k=>[k,m[k]]))),'utf8');
}
function sigBytes(s){
  if(typeof s!=='string'||!/^[A-Za-z0-9+/]+={0,2}$/.test(s))deny('MANIFEST_SIGNATURE_ENCODING');
  const b=Buffer.from(s,'base64');if(b.length!==64||b.toString('base64')!==s)deny('MANIFEST_SIGNATURE_ENCODING');return b;
}
function hashPin(x){return typeof x==='string'&&hex64.test(x);}
function certPin(p){return exact(p,['certificateSha256','thumbprint','subject'])&&hashPin(p.certificateSha256)&&typeof p.thumbprint==='string'&&hex40.test(p.thumbprint)&&typeof p.subject==='string'&&p.subject.length>=3&&p.subject.length<=512&&!/[\x00-\x1f]/.test(p.subject);}
function releasePin(p){return exact(p,['sourceSha','version','artifactSha256','archiveSha256','manifestSha256','signatureSha256'])&&typeof p.sourceSha==='string'&&hex40.test(p.sourceSha)&&[p.artifactSha256,p.archiveSha256,p.manifestSha256,p.signatureSha256].every(hashPin)&&typeof p.version==='string'&&version.test(p.version);}
function parseJson(raw){try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}catch{deny('JSON_INVALID');}}
/** Independent pin is NOT derived from an adjacent downloaded checksum. */
export function verifyReleasePolicy(raw,expectedSha256){
  if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>16384||!hashPin(expectedSha256)||sha(raw)!==expectedSha256)deny('POLICY_HASH_MISMATCH');
  const p=parseJson(raw);
  if(!exact(p,['schemaVersion','manifestPublicKeyPem','manifestSpkiSha256','manifestPublisher','publisher','installer','target','rollback','installedAgentVersion','hubVersion'])||
     p.schemaVersion!==1||typeof p.manifestPublicKeyPem!=='string'||p.manifestPublicKeyPem.length>8192||
     !hashPin(p.manifestSpkiSha256)||typeof p.manifestPublisher!=='string'||! /^[A-Za-z0-9 &,.-]{3,128}$/.test(p.manifestPublisher)||
     !exact(p.installer,['artifactSha256','signer'])||!hashPin(p.installer.artifactSha256)||!certPin(p.installer.signer)||!certPin(p.publisher)||!releasePin(p.target)||!releasePin(p.rollback)||
     p.target.artifactSha256===p.rollback.artifactSha256||p.target.archiveSha256===p.rollback.archiveSha256||
     p.rollback.version!==p.installedAgentVersion||
     cmp(p.target.version,p.rollback.version)<=0)deny('POLICY_INVALID');
  ver(p.hubVersion);
  let key;try{key=createPublicKey(p.manifestPublicKeyPem);}catch{deny('MANIFEST_KEY_INVALID');}
  if(!/^-----BEGIN PUBLIC KEY-----\r?\n/.test(p.manifestPublicKeyPem)||key.asymmetricKeyType!=='ed25519'||
     sha(key.export({type:'spki',format:'der'}))!==p.manifestSpkiSha256||
     [p.publisher.certificateSha256,p.installer.signer.certificateSha256].includes(p.manifestSpkiSha256))deny('MANIFEST_KEY_INVALID');
  return {policy:p,key};
}
function checkRelease(p,key,slot,raw,signature,artifactDigest,archiveDigest){
  const pin=p[slot],m=parseJson(raw),bytes=canonicalAgentManifest(m);
  if(!bytes.equals(raw)||sha(raw)!==pin.manifestSha256||sha(signature)!==pin.signatureSha256||
     m.sourceSha!==pin.sourceSha||m.version!==pin.version||m.artifactSha256!==pin.artifactSha256||
     artifactDigest!==pin.artifactSha256||archiveDigest!==pin.archiveSha256||m.publisher!==p.manifestPublisher||
     !within(p.installedAgentVersion,m.minAgentVersion,m.maxAgentVersion)||!within(p.hubVersion,m.minHubVersion,m.maxHubVersion)||
     !verify(null,bytes,key,sigBytes(signature.toString('utf8').trim())))deny('RELEASE_BINDING_DENIED');
}
const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
const equalPath=(a,b)=>process.platform==='win32'?a.toLowerCase()===b.toLowerCase():a===b;
async function stableRead(file,max,collect){
  if(!path.isAbsolute(file)||!equalPath(path.resolve(file),file)||!equalPath(await realpath(file),file))deny('PATH_UNTRUSTED');
  const before=await lstat(file,{bigint:true});if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n||before.size<1n||before.size>BigInt(max))deny('FILE_UNTRUSTED');
  const handle=await open(file,constants.O_RDONLY|(constants.O_NOFOLLOW??0));
  try{
    if(!same(before,await handle.stat({bigint:true})))deny('FILE_CHANGED');
    const h=createHash('sha256'),buffer=Buffer.alloc(65536),parts=[];let total=0;
    for(;;){const {bytesRead}=await handle.read(buffer,0,buffer.length,null);if(!bytesRead)break;total+=bytesRead;if(total>max)deny('FILE_CHANGED');const part=buffer.subarray(0,bytesRead);h.update(part);if(collect)parts.push(Buffer.from(part));}
    if(BigInt(total)!==before.size||!same(before,await handle.stat({bigint:true}))||!same(before,await lstat(file,{bigint:true}))||!equalPath(await realpath(file),file))deny('FILE_CHANGED');
    return {sha256:h.digest('hex'),bytes:collect?Buffer.concat(parts):undefined};
  }finally{await handle.close();}
}
/** Both manifest signatures, exact EXE digests and independently pinned
 * complete archive bytes must match. Archive completeness/extraction,
 * native signatures, protected custody and operating authorization are NOT
 * inferred. Return review arguments for the separately verified native EXE.
 */
export async function prepareNativeInstallerReview({policyPath,policySha256,bundleRoot,installerPath}){
  const raw=(await stableRead(policyPath,16384,true)).bytes;
  const {policy:p,key}=verifyReleasePolicy(raw,policySha256);
  if((await stableRead(installerPath,256*1024*1024,false)).sha256!==p.installer.artifactSha256)deny('INSTALLER_HASH_MISMATCH');
  const files=[],extras=[];
  // Reject both oversize ZIPs before streaming either one or invoking native review.
  for(const slot of ['target','rollback']){
    const zip=path.join(bundleRoot,slot,'Nexowire-Windows-x64.zip');
    const info=await lstat(zip,{bigint:true});
    if(info.size>BigInt(INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES))deny('ARCHIVE_CUSTODY_SIZE_LIMIT');
  }
  for(const slot of ['target','rollback']){
    const base=path.join(bundleRoot,slot),exe=path.join(base,'installer.exe'),zip=path.join(base,'Nexowire-Windows-x64.zip');
    const manifest=await stableRead(path.join(base,'manifest.json'),32768,true),signature=await stableRead(path.join(base,'manifest.sig'),1024,true);
    const artifact=await stableRead(exe,256*1024*1024,false),archive=await stableRead(zip,INSTALLER_ARCHIVE_CUSTODY_MAX_BYTES,false);
    checkRelease(p,key,slot,manifest.bytes,signature.bytes,artifact.sha256,archive.sha256);
    files.push([exe,artifact.sha256,p.publisher.certificateSha256,p.publisher.thumbprint,p.publisher.subject]);
    extras.push(path.join(base,'manifest.json'),manifest.sha256,path.join(base,'manifest.sig'),signature.sha256,zip,archive.sha256);
  }
  if((await stableRead(policyPath,16384,false)).sha256!==policySha256)deny('POLICY_CHANGED');
  return Object.freeze({status:'signed_manifest_pair_reviewed',nativeArguments:Object.freeze(['--review',p.installer.artifactSha256,p.installer.signer.certificateSha256,p.installer.signer.thumbprint,p.installer.signer.subject,...files[0],...files[1],...extras]),
    executionSafe:false,productionApproved:false,rollbackAuthorized:false,activationAuthorized:false,releaseAnchorAdvanced:false,
    nativeSignatureVerified:false,archiveCompletenessVerified:false});
}

/** Signed complete inventory extension. Original #551 manifest and its
 * canonical bytes remain unchanged. Release owner must independently approve
 * each full inventory, not just a candidate-generated list of ZIP entries. */
const inventoryDomain=Buffer.from('nexowire.installer.archive.inventory.v1\0');
const requiredRuntimeFiles=[
  'Nexowire/BUILD.txt','Nexowire/Nexowire.vbs','Nexowire/runtime/node.exe',
  'Nexowire/runtime/NODE-LICENSE.txt','Nexowire/app/package.json',
  'Nexowire/app/package-lock.json','Nexowire/app/README.md',
  'Nexowire/app/dist/src/cli.js','Nexowire/app/dist/native/windows-job-owner.exe',
  'Nexowire/app/dist/native/windows-job-owner.sha256',
];
function inventoryPath(p){
  return typeof p==='string'&&p.length<=1024&&p.startsWith('Nexowire/')&&
    /^[\x20-\x7e]+$/.test(p)&&!/[\\:*?"<>|]/.test(p)&&
    p.split('/').every(x=>x&&x!=='.'&&x!=='..'&&!/[. ]$/.test(x)&&!/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(x));
}
export function canonicalArchiveInventory(value){
  if(!exact(value,['schemaVersion','kind','sourceSha','version','artifactSha256','archiveSha256','manifestSha256','files'])||
    value.schemaVersion!==1||value.kind!=='nexowire_windows_archive_inventory_v1'||typeof value.sourceSha!=='string'||!hex40.test(value.sourceSha)||
    ![value.artifactSha256,value.archiveSha256,value.manifestSha256].every(hashPin)||!Array.isArray(value.files)||value.files.length<1||value.files.length>25000)deny('INVENTORY_INVALID');
  ver(value.version);
  const aliases=new Set();let previous='',total=0;
  const files=value.files.map(f=>{
    if(!exact(f,['path','bytes','sha256'])||!inventoryPath(f.path)||!Number.isSafeInteger(f.bytes)||f.bytes<0||f.bytes>128*1024*1024||
      !hashPin(f.sha256)||f.path<=previous||aliases.has(f.path.toLowerCase()))deny('INVENTORY_ENTRY_INVALID');
    previous=f.path;aliases.add(f.path.toLowerCase());total+=f.bytes;if(total>1024*1024*1024)deny('INVENTORY_SIZE_LIMIT');
    return {path:f.path,bytes:f.bytes,sha256:f.sha256};
  });
  const names=new Set(files.map(f=>f.path));
  if(!requiredRuntimeFiles.every(x=>names.has(x))||!files.some(f=>f.path.startsWith('Nexowire/app/node_modules/'))||!files.some(f=>f.path.startsWith('Nexowire/app/skills/')))deny('INVENTORY_REQUIRED_RUNTIME_MISSING');
  for(const f of files){let p=f.path;while(p.includes('/')){p=p.slice(0,p.lastIndexOf('/'));if(aliases.has(p.toLowerCase()))deny('INVENTORY_FILE_DIRECTORY_ALIAS');}}
  const bytes=Buffer.from(JSON.stringify({schemaVersion:1,kind:value.kind,sourceSha:value.sourceSha,version:value.version,artifactSha256:value.artifactSha256,archiveSha256:value.archiveSha256,manifestSha256:value.manifestSha256,files}));
  if(bytes.length>8*1024*1024)deny('INVENTORY_SIZE_LIMIT');
  return bytes;
}
export function archiveInventorySigningBytes(value){return Buffer.concat([inventoryDomain,canonicalArchiveInventory(value)]);}
const run=promisify(execFile);
const lifecycleReviewBindings=new WeakMap();
/** Full offline content review, not a mutation grant. Both independent
 * inventory hashes are supplied out of band, not from the archive itself.
 * The original policy pin independently binds all release/archive bytes. */
export async function prepareNativeInstallerLifecycleReview(input){
  if(process.platform!=='win32')deny('WINDOWS_CONTENT_REVIEW_REQUIRED');
  input=Object.freeze({...input,inventoryPins:Object.freeze({...input.inventoryPins})});
  if(input.signal?.aborted)deny('REVIEW_CANCELLED');
  if(!exact(input.inventoryPins,['target','rollback'])||!Object.values(input.inventoryPins).every(hashPin))deny('INVENTORY_PIN_REQUIRED');
  const legacy=await prepareNativeInstallerReview(input);
  const raw=(await stableRead(input.policyPath,16384,true)).bytes;
  const {policy:p,key}=verifyReleasePolicy(raw,input.policySha256);
  const args=legacy.nativeArguments;
  if(args[1]!==p.installer.artifactSha256||args[6]!==p.target.artifactSha256||args[11]!==p.rollback.artifactSha256||
    args[20]!==p.target.archiveSha256||args[26]!==p.rollback.archiveSha256)deny('POLICY_CHANGED');
  if(input.signal?.aborted)deny('REVIEW_CANCELLED');
  const archiveReviews=[],heldExtras=[],releaseInventory={};
  for(const slot of ['target','rollback']){
    if(input.signal?.aborted)deny('REVIEW_CANCELLED');
    const base=path.join(input.bundleRoot,slot),file=path.join(base,'archive-inventory.json'),signature=path.join(base,'archive-inventory.sig');
    const inv=await stableRead(file,8*1024*1024,true),sig=await stableRead(signature,1024,true);
    const value=parseJson(inv.bytes),pin=p[slot],bytes=canonicalArchiveInventory(value);
    if(inv.sha256!==input.inventoryPins[slot]||!bytes.equals(inv.bytes)||
      value.sourceSha!==pin.sourceSha||value.version!==pin.version||value.artifactSha256!==pin.artifactSha256||
      value.archiveSha256!==pin.archiveSha256||value.manifestSha256!==pin.manifestSha256||
      !verify(null,archiveInventorySigningBytes(value),key,sigBytes(sig.bytes.toString('utf8').trim())))deny('INVENTORY_BINDING_DENIED');
    const zip=path.join(base,'Nexowire-Windows-x64.zip');
    const system='C:\\Windows\\System32';
    const script=fileURLToPath(new URL('./native-installer-archive-review.ps1',import.meta.url));
    let result;try{result=await run(system+'\\WindowsPowerShell\\v1.0\\powershell.exe',
      ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script,'-Archive',zip,'-ArchiveSha256',pin.archiveSha256,'-Inventory',file,'-InventorySha256',inv.sha256],
      {cwd:system,env:{SystemRoot:'C:\\Windows',windir:'C:\\Windows',SystemDrive:'C:',PATH:system+';C:\\Windows',PSModulePath:system+'\\WindowsPowerShell\\v1.0\\Modules',USERPROFILE:os.homedir(),TEMP:os.tmpdir(),TMP:os.tmpdir()},timeout:120000,maxBuffer:65536,windowsHide:true,shell:false,signal:input.signal});}
    catch(error){
      // Only fixed non-sensitive structural classes, never child stderr,
      // paths, archive contents, error stack, signer details or cause.
      const reason=typeof error?.code==='number'&&!error.killed&&!error.signal&&typeof error.stderr==='string'?
        /(?:^|[^A-Z_])NATIVE_INSTALLER_ARCHIVE_CONTENT_(MISSING|EXTRA|DIGEST|ALIAS|TYPE|SIZE_LIMIT)(?![A-Z_])/.exec(error.stderr)?.[1]:undefined;
      deny(reason?'ARCHIVE_CONTENT_'+reason:'ARCHIVE_CONTENT_DENIED');
    }
    if(result.stdout.trim()!=='NATIVE_INSTALLER_ARCHIVE_CONTENT_MATCHED '+value.files.length||result.stderr.trim())deny('ARCHIVE_CONTENT_DENIED');
    if((await stableRead(file,8*1024*1024,false)).sha256!==inv.sha256||(await stableRead(signature,1024,false)).sha256!==sig.sha256)deny('INVENTORY_CHANGED');
    heldExtras.push(file,inv.sha256,signature,sig.sha256);
    archiveReviews.push(Object.freeze({slot,archiveSha256:pin.archiveSha256,inventorySha256:inv.sha256,inventorySignatureSha256:sig.sha256,files:value.files.length}));
    releaseInventory[slot]=Object.freeze({sourceSha:pin.sourceSha,version:value.version,files:Object.freeze(value.files.map(f=>Object.freeze({...f})))});
  }
  if(input.signal?.aborted)deny('REVIEW_CANCELLED');
  // Recheck original pair after the blocking content observation. Still no
  // held native loader, independent supervisor or mutation capability.
  const final=await prepareNativeInstallerReview(input);
  if(JSON.stringify(final.nativeArguments)!==JSON.stringify(args)||input.signal?.aborted)deny('REVIEW_CHANGED');
  for(let i=0;i<heldExtras.length;i+=2)if((await stableRead(heldExtras[i],i%4===0?8*1024*1024:1024,false)).sha256!==heldExtras[i+1])deny('INVENTORY_CHANGED');
  if(input.signal?.aborted)deny('REVIEW_CANCELLED');
  const result=Object.freeze({...final,nativeArguments:Object.freeze(['--review-lifecycle',...final.nativeArguments.slice(1),...heldExtras]),archiveCompletenessVerified:true,archiveReviews:Object.freeze(archiveReviews),
    mutationAuthorityAvailable:false,executionSafe:false,productionApproved:false});
  // Exact native order: self, target PE, rollback PE, six original
  // manifest/signature/ZIP inputs, then two inventory/signature pairs.
  const indexes=[1,6,11,16,18,20,22,24,26,28,30,32,34];
  const hashes=indexes.map(i=>result.nativeArguments[i]);
  if(hashes.length!==13||!hashes.every(hashPin))deny('INTENT_RELEASE_BINDING_DENIED');
  lifecycleReviewBindings.set(result,Object.freeze({policySha256:input.policySha256,
    releaseSetSha256:sha(Buffer.concat([Buffer.from('nexowire.installer.release-set.v1\0'),...hashes.map(h=>Buffer.from(h,'hex'))])),
    inventories:Object.freeze(releaseInventory)}));
  return result;
}

const intentDomain=Buffer.from('nexowire.installer.original-intent.v1\0');
const attemptPattern=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const validAttempt=v=>typeof v==='string'&&attemptPattern.test(v)&&v!=='00000000-0000-0000-0000-000000000000';
const nonzeroHash=v=>hashPin(v)&&v!=='0'.repeat(64);
const actionCode=Object.freeze({install:1,update:2,uninstall:3});
const originalIntents=new WeakMap();
/** Proposed exact intent codec for the existing ordinary MANUAL writer;
 * no registration, transport, reservation or effect grant is created.
 * Enrollment + ledger evidence must be independently authenticated by the
 * actual protected supervisor. A historical rollback uses the immutable
 * original forward intent, never a fresh operationId or a new reservation. */
export function buildInstallerOriginalIntent(review,input){
  const pair=lifecycleReviewBindings.get(review);
  if(!pair||!exact(input,['action','attemptId','operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256'])||
    typeof input.action!=='string'||!Object.hasOwn(actionCode,input.action)||!validAttempt(input.attemptId)||
    ![input.operationNonce,input.registrationSha256,input.fileIdentitySha256,input.ledgerEvidenceSha256].every(nonzeroHash))deny('ORIGINAL_INTENT_INPUT_DENIED');
  const binding=Object.freeze({...input,policySha256:pair.policySha256,releaseSetSha256:pair.releaseSetSha256});
  const result=Object.freeze({binding,intentSha256:sha(Buffer.concat([intentDomain,Buffer.from([actionCode[binding.action]]),
    Buffer.from(binding.attemptId,'ascii'),...['operationNonce','registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256','releaseSetSha256'].map(k=>Buffer.from(binding[k],'hex'))])),
    writer:'MANUAL',operationId:binding.attemptId,operationNonce:binding.operationNonce,effectAuthorized:false});
  originalIntents.set(result,pair);return result;
}

function validHead(h){return exact(h,['sequence','hash'])&&typeof h.sequence==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(h.sequence)&&BigInt(h.sequence)<=9223372036854775807n&&hashPin(h.hash);}
/** Exact existing AI02 OrdinaryWriterOperation shape. This is a request
 * proposal only; never reserve an operation until protected effect
 * admission is independently provisioned. */
export function installerOrdinaryOperation(intent,head){
  if(!originalIntents.has(intent)||!validHead(head))deny('ORDINARY_OPERATION_INPUT_DENIED');
  return Object.freeze({writer:intent.writer,operationId:intent.operationId,operationNonce:intent.operationNonce,intentSha256:intent.intentSha256,
    head:Object.freeze({sequence:head.sequence,hash:head.hash})});
}
const originalScopeKeys=['authorityId','storeId','ownerAccountId','ownerEpoch','directoryHead','deviceId','installationLineageId','resourceId','bootId','sessionEpoch','generation','directoryId','directoryGeneration','restoreEpoch','registrationSha256','tenantId','fileIdentitySha256','writer','operationId','operationNonce','intentSha256','head'];
const sortJson=v=>v!==null&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,sortJson(v[k])])):v;
/** Only supplementary equality against the already authenticated R6
 * originalScope returned by AI02; no new reservation, signed receipt
 * verification, permanent fence or settlement authorization is implied. */
export function matchInstallerHistoricalOriginalScope(intent,scope,reservationSha256){
  if(!originalIntents.has(intent)||!exact(scope,originalScopeKeys)||!nonzeroHash(reservationSha256)||!validHead(scope.head)||
    !originalScopeKeys.filter(k=>k!=='head').every(k=>typeof scope[k]==='string')||
    scope.writer!==intent.writer||scope.operationId!==intent.operationId||scope.operationNonce!==intent.operationNonce||
    scope.intentSha256!==intent.intentSha256||scope.registrationSha256!==intent.binding.registrationSha256||
    scope.fileIdentitySha256!==intent.binding.fileIdentitySha256||
    sha(Buffer.from(JSON.stringify(sortJson(scope))))!==reservationSha256)deny('HISTORICAL_ORIGINAL_INTENT_DENIED');
  return Object.freeze({status:'ORIGINAL_INTENT_MATCHED_STATUS_ONLY',reservationSha256,effectAuthorized:false,rollbackAuthorized:false});
}

/**
 * Read-only installer pre-reservation composition. Reuse existing signed
 * distribution inventory, core-runtime verifier, NWJOB6 forward verifier
 * and signed SQLite offline review. The protected owner must independently
 * enroll observations, task/boot identities, release anchor and original
 * ledger evidence. No effect grant or proof of live writer quiescence.
 * In particular a core manifest outside the approved ZIP is not sufficient.
 */
export async function reviewInstallerProductEvidence(review,intent,input){
  const pair=lifecycleReviewBindings.get(review);
  if(!pair||originalIntents.get(intent)!==pair||!['install','update'].includes(intent.binding.action))deny('PRODUCT_REVIEW_CONTEXT_DENIED');
  const {signal}=input;
  let anchorMismatch=false;
  const check=()=>{
    if(signal?.aborted)deny('PRODUCT_REVIEW_CANCELLED');
    if(anchorMismatch)deny('PRODUCT_RELEASE_ANCHOR_BINDING_DENIED');
  };
  check();
  // Capture the entire independently enrolled evidence before any await.
  const operation=structuredClone(input.operation),original=structuredClone(input.original);
  const scheduled=structuredClone(input.scheduled);
  const launcherPath=input.target.launcherPath,helperPath=input.target.helperPath;
  const snapshotCandidate=c=>{
    const read=c.readReleaseAnchor;
    return {...c,manifestUtf8:Buffer.from(c.manifestUtf8),readReleaseAnchor:async()=>{
      check();const a=await read();check();return a;
    }};
  };
  const target={candidate:snapshotCandidate(input.target.candidate),
    manifestArchivePath:input.target.manifestArchivePath,payloadArchiveRoot:input.target.payloadArchiveRoot};
  const recovery={...input.recovery,candidate:snapshotCandidate(input.recovery.candidate),
    reviewedRuntime:Object.freeze({...input.recovery.reviewedRuntime}),
    reviewedHelper:Object.freeze({path:input.recovery.reviewedHelper.path,pin:Object.freeze({...input.recovery.reviewedHelper.pin})}),
    approved:Object.freeze({...input.recovery.approved})};
  const rollback={candidate:recovery.candidate,manifestArchivePath:input.rollback.manifestArchivePath,
    payloadArchiveRoot:input.rollback.payloadArchiveRoot};
  const {verifyInstallerOrdinaryIntent}=await import('../src/security/installer-ordinary-intent.js');
  const {CoreRuntimeManifestSchema,verifyCoreRuntimePackageCandidate}=await import('../src/security/core-runtime-package-manifest.js');
  const {reviewScheduledAgentV6ForwardEvidence}=await import('../src/agent/windows-scheduled-v6-evidence.js');
  const {readSqliteHelperRollbackReview}=await import('./ai05-signed-sqlite-helper-review.js');
  verifyInstallerOrdinaryIntent(intent.binding,operation,original);
  check();
  const membership=(slot,item)=>{
    const inventory=pair.inventories[slot],raw=item.candidate.manifestUtf8;
    if(!inventoryPath(item.manifestArchivePath)||typeof item.payloadArchiveRoot!=='string'||
      !inventoryPath(item.payloadArchiveRoot+'/x'))deny('PRODUCT_RUNTIME_INVENTORY_DENIED');
    const core=CoreRuntimeManifestSchema.parse(parseJson(raw));
    if(core.sourceCommit!==inventory.sourceSha||item.candidate.expectedSourceCommit!==inventory.sourceSha||
      core.releaseVersion!==inventory.version)
      deny('PRODUCT_RUNTIME_INVENTORY_DENIED');
    const byPath=new Map(inventory.files.map(f=>[f.path,f]));
    const match=(name,bytes,digest)=>{
      const f=byPath.get(name);
      if(!f||f.bytes!==bytes||f.sha256!==digest)deny('PRODUCT_RUNTIME_INVENTORY_DENIED');
    };
    match(item.manifestArchivePath,raw.length,sha(raw));
    for(const f of core.files)match(item.payloadArchiveRoot+'/'+f.path,f.bytes,f.sha256);
    return core;
  };
  const manifest=membership('target',target);
  const previous=membership('rollback',rollback);
  // Both candidates belong to the same independently accepted release chain.
  // A separately valid target authority or an already advanced target anchor
  // cannot establish preparation against this preserved rollback baseline.
  // Key rotation or a non-successor migration needs its own reviewed protocol.
  const previousSha256=sha(rollback.candidate.manifestUtf8);
  if(target.candidate.authorityId!==rollback.candidate.authorityId||
    target.candidate.publisherSpkiBase64!==rollback.candidate.publisherSpkiBase64||
    manifest.releaseSequence!==previous.releaseSequence+1||
    manifest.previousManifestSha256!==previousSha256)
    deny('PRODUCT_RELEASE_CHAIN_BINDING_DENIED');
  const expectedAnchor=Object.freeze({authorityId:rollback.candidate.authorityId,
    publisherSpkiSha256:sha(Buffer.from(rollback.candidate.publisherSpkiBase64,'base64')),
    acceptedSequence:previous.releaseSequence,acceptedManifestSha256:previousSha256});
  for(const candidate of [target.candidate,rollback.candidate]){
    const read=candidate.readReleaseAnchor;
    candidate.readReleaseAnchor=async()=>{
      const value=await read();check();
      const snapshot=value&&Object.freeze({...value});
      if(!snapshot||Object.keys(expectedAnchor).some(k=>snapshot[k]!==expectedAnchor[k])){
        anchorMismatch=true;check();
      }
      return snapshot;
    };
  }
  const observed=scheduled.observed;
  const launcher=manifest.files.find(f=>f.path===launcherPath),helper=manifest.files.find(f=>f.path===helperPath);
  if(!observed||!launcher||!helper||launcherPath===helperPath||
    observed.attemptId!==intent.operationId||observed.sourceCommit!==manifest.sourceCommit||
    observed.runtimeManifestSha256!==sha(target.candidate.manifestUtf8)||
    observed.launcherSha256!==launcher.sha256||observed.helperSha256!==helper.sha256||
    !['Nexowire Prelogin Agent','Nexowire Native Agent'].includes(observed.taskName))
    deny('PRODUCT_SCHEDULED_BINDING_DENIED');
  const started=Date.now(),mono=process.hrtime.bigint();
  const forward=reviewScheduledAgentV6ForwardEvidence({...scheduled,nowMs:started});
  const fresh=()=>{
    check();const now=Date.now();
    if(now<started||now>=forward.forwardExpiresAtMs||
      process.hrtime.bigint()-mono>=BigInt(forward.forwardExpiresAtMs-started)*1000000n)
      deny('PRODUCT_SCHEDULED_REVIEW_EXPIRED');
  };
  let verifiedTarget;
  try{verifiedTarget=await verifyCoreRuntimePackageCandidate(target.candidate);}catch(error){check();throw error;}
  fresh();
  if(verifiedTarget.manifestSha256!==observed.runtimeManifestSha256||
    verifiedTarget.sourceCommit!==observed.sourceCommit)deny('PRODUCT_SCHEDULED_BINDING_DENIED');
  let sqlite;
  try{sqlite=await readSqliteHelperRollbackReview(recovery);}catch(error){check();throw error;}
  fresh();
  // Reobserve both independently enrolled readers after the offline SQLite
  // review. This is correspondence at review time, not native launch custody.
  await Promise.all([target.candidate.readReleaseAnchor(),rollback.candidate.readReleaseAnchor()]);
  fresh();
  // Revalidate the same signed forward envelope, without renewing expiry.
  reviewScheduledAgentV6ForwardEvidence({...scheduled,nowMs:Date.now()});
  fresh();
  return Object.freeze({status:'INSTALLER_PRODUCT_EVIDENCE_REVIEWED_STATUS_ONLY',
    attemptId:intent.operationId,intentSha256:intent.intentSha256,
    releaseSetSha256:intent.binding.releaseSetSha256,policySha256:intent.binding.policySha256,
    // The enrolled ledger digest and offline baseline are separate domains.
    // An independent live observer must establish their correspondence.
    ledgerEvidenceSha256:intent.binding.ledgerEvidenceSha256,sqliteBaselineSha256:sqlite.treeSha256,
    targetRuntimeManifestSha256:verifiedTarget.manifestSha256,
    rollbackRuntimeManifestSha256:sqlite.manifestSha256,
    releaseAuthorityId:expectedAnchor.authorityId,releasePublisherSpkiSha256:expectedAnchor.publisherSpkiSha256,
    acceptedReleaseSequence:expectedAnchor.acceptedSequence,acceptedReleaseManifestSha256:expectedAnchor.acceptedManifestSha256,
    targetReleaseSequence:verifiedTarget.releaseSequence,
    scheduledForwardSha256:forward.forwardSha256,scheduledForwardExpiresAtMs:forward.forwardExpiresAtMs,
    reservationStarted:false,activationAuthorized:false,rollbackAuthorized:false,effectAuthorized:false,
    writerQuiescenceVerified:false,productionApproved:false});
}
