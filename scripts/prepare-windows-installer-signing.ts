import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,readdirSync,realpathSync} from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {assertWindowsReleasePe} from './assert-windows-release-pe.js';
import {reviewInstallerUnsignedFiveImages} from './installer-signing-byte-correspondence.js';

const images=Object.freeze([
  'windows-native-installer.exe','windows-protected-supervisor-worker.exe',
  'nx_recovery_clock.node','windows-job-owner.exe',
] as const);
const originalFiles=Object.freeze([...images,'windows-job-owner.sha256',
  'protected-supervisor-transport.py','windows-protected-supervisor-worker-launch.h',
  'windows-protected-supervisor-service-custody.h','supervisor-staging-manifest.json']);
const digest=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
const hex=(v:unknown,n:number):v is string=>typeof v==='string'&&v.length===n&&/^[0-9a-f]+$/.test(v)&&!/^0+$/.test(v);
const deny=(reason:string):never=>{throw Error('INSTALLER_SIGNING_PREPARATION_DENIED: '+reason);};
type Pins=Readonly<{sourceSha:string;sourceTree:string;packageBlob:string;lockBlob:string;workflowSha:string;runId:string;runAttempt:string}>;

/** Offline unsigned build review. Never a signed release manifest, authority,
 * original release-set digest, or permission to run any artifact. */
export type CombinedInstallerBuildPins=Readonly<{
  buildProvenanceSha256:string;buildChecksumsSha256:string;hostSha256:string;
}>;
const host='windows-protected-supervisor-host.exe' as const;

/** Legacy four-image intake remains historical; combined intake below
 * requires one externally pinned provenance covering all five images. */
export function prepareWindowsInstallerSigning(root:string,pins:Pins){
  return prepare(root,pins);
}
export function prepareCombinedWindowsInstallerSigning(root:string,pins:Pins,combined:CombinedInstallerBuildPins){
  const c=Object.freeze({...combined});
  if(Object.keys(c).length!==3||!hex(c.buildProvenanceSha256,64)||
     !hex(c.buildChecksumsSha256,64)||!hex(c.hostSha256,64))return deny('combined exact pins');
  return prepare(root,pins,c);
}
function prepare(root:string,pins:Pins,combined?:CombinedInstallerBuildPins){
  const keys=['sourceSha','sourceTree','packageBlob','lockBlob','workflowSha','runId','runAttempt'] as const;
  const expected=Object.freeze({...pins});
  if(Object.keys(expected).length!==keys.length||!keys.every(k=>k==='runId'||k==='runAttempt'?typeof expected[k]==='string'&&/^[1-9][0-9]{0,19}$/.test(expected[k]):hex(expected[k],40)))return deny('exact pins');
  const absolute=path.resolve(root);
  const samePath=(a:string,b:string)=>process.platform==='win32'?a.toLowerCase()===b.toLowerCase():a===b;
  const stat=lstatSync(absolute,{bigint:true});
  if(!stat.isDirectory()||stat.isSymbolicLink()||stat.ino===0n||!samePath(realpathSync.native(absolute),absolute))return deny('root');
  const rootId=[stat.dev,stat.ino,stat.birthtimeNs].join(':');
  const expectedFiles=combined?[...originalFiles,host]:[...originalFiles];
  const names=[...expectedFiles,'build-provenance.json','SHA256SUMS.txt'];
  const verifyRoot=()=>{
    const s=lstatSync(absolute,{bigint:true});
    if(!s.isDirectory()||s.isSymbolicLink()||[s.dev,s.ino,s.birthtimeNs].join(':')!==rootId||!samePath(realpathSync.native(absolute),absolute))return deny('root drift');
    if(JSON.stringify(readdirSync(absolute).sort())!==JSON.stringify([...names].sort()))return deny('inventory');
  };
  const read=(name:string)=>{
    const file=path.join(absolute,name);
    const inspect=()=>{
      const s=lstatSync(file,{bigint:true});
      if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1n||s.ino===0n||s.size<=0n||s.size>64n*1024n*1024n||!samePath(realpathSync.native(file),file))return deny('file '+name);
      return [s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs,s.birthtimeNs].join(':');
    };
    const before=inspect(),bytes=readFileSync(file);
    if(inspect()!==before)return deny('file drift '+name);
    return bytes;
  };
  verifyRoot();
  const provenance=read('build-provenance.json'),sums=read('SHA256SUMS.txt');
  if(combined&&(digest(provenance)!==combined.buildProvenanceSha256||digest(sums)!==combined.buildChecksumsSha256))return deny('combined external provenance');
  const p=JSON.parse(provenance.toString('utf8')) as Record<string,unknown>;
  if(p.schema!=='nexowire.ai02.unsigned-build-evidence.v1'||!keys.every(k=>p[k]===expected[k])||
     p.runtimeAuthorized!==false||p.effectAuthorized!==false||p.productionReady!==false||
     !Array.isArray(p.files)||p.files.length!==expectedFiles.length)return deny('provenance');
  const checks=new Map<string,string>();
  for(const line of sums.toString('utf8').trimEnd().split(/\r?\n/)){
    const match=/^([0-9a-f]{64})  ([a-zA-Z0-9_.-]+)$/.exec(line);
    if(!match||checks.has(match[2]!))return deny('checksum syntax');
    checks.set(match[2]!,match[1]!);
  }
  if(checks.size!==expectedFiles.length+1||checks.get('build-provenance.json')!==digest(provenance))return deny('checksum inventory');
  const data=new Map<string,Buffer>();
  for(const row of p.files){
    if(!row||typeof row.name!=='string'||!expectedFiles.some(n=>n===row.name)||data.has(row.name)||
       !hex(row.sha256,64)||!Number.isSafeInteger(row.length)||row.length<=0)return deny('provenance row');
    const bytes=read(row.name);
    if(bytes.length!==row.length||digest(bytes)!==row.sha256||checks.get(row.name)!==row.sha256)return deny('file correspondence '+row.name);
    data.set(row.name,bytes);
  }
  const stage=JSON.parse(data.get('supervisor-staging-manifest.json')!.toString('utf8')) as Record<string,unknown>;
  const stageNames=['windows-protected-supervisor-worker.exe','protected-supervisor-transport.py','windows-protected-supervisor-worker-launch.h','windows-protected-supervisor-service-custody.h'];
  if(stage.domain!=='nexowire.protected-supervisor.staging.v1'||stage.sourceSha!==expected.sourceSha||stage.runtimeAuthorized!==false||stage.effectAuthorized!==false||stage.productionReady!==false||!Array.isArray(stage.files)||stage.files.length!==stageNames.length)return deny('staging manifest');
  const stageSeen=new Set<string>();
  for(const row of stage.files){
    if(!row||!stageNames.includes(row.name)||stageSeen.has(row.name))return deny('staging member');
    const bytes=data.get(row.name)!;
    if(row.length!==bytes.length||row.sha256!==digest(bytes))return deny('staging member correspondence');
    stageSeen.add(row.name);
  }
  if(combined){
    const five=[...images,host];
    const buffers=new Map<string,Buffer>(five.map(name=>[name,data.get(name)!]));
    const pins=new Map<string,string>(five.map(name=>[name,checks.get(name)!]));
    if(pins.get(host)!==combined.hostSha256)return deny('combined host pin');
    reviewInstallerUnsignedFiveImages(buffers,pins);
  }
  const rows=(combined?[...images,host]:[...images]).map(name=>{
    const bytes=data.get(name)!;
    assertWindowsReleasePe(bytes,name.endsWith('.node')?'dll':'exe');
    const o=bytes.readUInt32LE(60)+24;
    if(bytes.readUInt32LE(o+144)!==0||bytes.readUInt32LE(o+148)!==0)return deny('not unsigned '+name);
    return Object.freeze({name,bytes:bytes.length,unsignedSha256:digest(bytes),peHardening:'STATIC_METADATA_MATCHED',authenticode:'UNSIGNED',postSigningSha256:null});
  });
  if(data.get('windows-job-owner.sha256')!.toString('utf8').trim()!==digest(data.get('windows-job-owner.exe')!))return deny('NWJOB6 sidecar');
  for(const [name,bytes] of data)if(!read(name).equals(bytes))return deny('final readback '+name);
  if(!read('build-provenance.json').equals(provenance)||!read('SHA256SUMS.txt').equals(sums))return deny('final provenance readback');
  verifyRoot();
  return Object.freeze({status:'UNSIGNED_STAGING_ONLY' as const,source:expected,buildProvenanceSha256:digest(provenance),buildChecksumsSha256:digest(sums),
    artifacts:Object.freeze(rows),combinedFiveImageBuild:combined!==undefined,signedReleaseManifest:null,releaseSetSha256:null,installationIdentity:null,bootEpoch:null,
    signerAuthorized:false,runtimeAuthorized:false,effectAuthorized:false,productionReady:false});
}

if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  if(process.argv.length!==4&&process.argv.length!==5)throw Error('Usage: prepare-windows-installer-signing <extracted-unsigned-build-root> <independently-pinned-json> [combined-external-pins-json]');
  const pins=JSON.parse(readFileSync(process.argv[3]!,'utf8')) as Pins;
  const result=process.argv.length===5
    ?prepareCombinedWindowsInstallerSigning(process.argv[2]!,pins,JSON.parse(readFileSync(process.argv[4]!,'utf8')) as CombinedInstallerBuildPins)
    :prepareWindowsInstallerSigning(process.argv[2]!,pins);
  process.stdout.write(JSON.stringify(result,null,2)+'\n');
}
