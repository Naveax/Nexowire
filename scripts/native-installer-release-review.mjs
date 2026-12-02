// Review-only bridge to #551's SignedAgentManifest format. Never invokes
// the candidate, mutates an anchor, provisions a signer or grants installation.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {constants} from 'node:fs';
import {lstat,open,realpath} from 'node:fs/promises';
import path from 'node:path';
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
  for(const slot of ['target','rollback']){
    const base=path.join(bundleRoot,slot),exe=path.join(base,'installer.exe'),zip=path.join(base,'Nexowire-Windows-x64.zip');
    const manifest=await stableRead(path.join(base,'manifest.json'),32768,true),signature=await stableRead(path.join(base,'manifest.sig'),1024,true);
    const artifact=await stableRead(exe,256*1024*1024,false),archive=await stableRead(zip,1024*1024*1024,false);
    checkRelease(p,key,slot,manifest.bytes,signature.bytes,artifact.sha256,archive.sha256);
    files.push([exe,artifact.sha256,p.publisher.certificateSha256,p.publisher.thumbprint,p.publisher.subject]);
    extras.push(path.join(base,'manifest.json'),manifest.sha256,path.join(base,'manifest.sig'),signature.sha256,zip,archive.sha256);
  }
  if((await stableRead(policyPath,16384,false)).sha256!==policySha256)deny('POLICY_CHANGED');
  return Object.freeze({status:'signed_manifest_pair_reviewed',nativeArguments:Object.freeze(['--review',p.installer.artifactSha256,p.installer.signer.certificateSha256,p.installer.signer.thumbprint,p.installer.signer.subject,...files[0],...files[1],...extras]),
    executionSafe:false,productionApproved:false,rollbackAuthorized:false,activationAuthorized:false,releaseAnchorAdvanced:false,
    nativeSignatureVerified:false,archiveCompletenessVerified:false});
}
