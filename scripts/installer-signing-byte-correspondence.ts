import {createHash} from 'node:crypto';
import {assertWindowsReleasePe} from './assert-windows-release-pe.js';

const sha=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
const hex=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&!/^0+$/.test(v);
const deny=(reason:string):never=>{throw Error('INSTALLER_SIGNING_CORRESPONDENCE_DENIED: '+reason);};

/** Deliberately strict signing transformation, NOT Authenticode verification.
 * Only checksum/security directory and appended aligned certificate bytes
 * may differ. Signers which rewrite other PE bytes are not admitted.
 * Both hashes must be pinned by independent build/release review, not
 * generated from the same untrusted input and treated as authorization. */
export function reviewInstallerSigningBytes(unsigned:Buffer,signed:Buffer,kind:'exe'|'dll',
  expected:Readonly<{unsignedSha256:string;postSigningSha256:string}>){
  if(!hex(expected.unsignedSha256)||!hex(expected.postSigningSha256)||
    expected.unsignedSha256===expected.postSigningSha256||
    sha(unsigned)!==expected.unsignedSha256||sha(signed)!==expected.postSigningSha256)return deny('exact digest');
  assertWindowsReleasePe(unsigned,kind);assertWindowsReleasePe(signed,kind);
  const o=unsigned.readUInt32LE(60)+24;
  if(signed.readUInt32LE(60)+24!==o)return deny('header moved');
  const checksum=o+64,security=o+144;
  if(unsigned.readUInt32LE(security)!==0||unsigned.readUInt32LE(security+4)!==0)return deny('unsigned input contains certificate');
  const offset=signed.readUInt32LE(security),size=signed.readUInt32LE(security+4);
  const aligned=Math.ceil(unsigned.length/8)*8;
  if(offset!==aligned||size<8||size%8!==0||offset+size!==signed.length||
     signed.length<=unsigned.length)return deny('certificate extent');
  if(!signed.subarray(unsigned.length,offset).every(x=>x===0))return deny('nonzero alignment');
  const n=signed.readUInt32LE(offset);
  if(n<=8||n>size||Math.ceil(n/8)*8!==size||
     signed.readUInt16LE(offset+4)!==0x0200||signed.readUInt16LE(offset+6)!==2||
     !signed.subarray(offset+n).every(x=>x===0))return deny('certificate entry');
  // Compare all original bytes, including all raw section data, padding,
  // overlays and header fields, apart from the two signing-owned fields.
  for(const [a,b] of [[0,checksum],[checksum+4,security],[security+8,unsigned.length]] as const){
    if(!unsigned.subarray(a,b).equals(signed.subarray(a,b)))return deny('non-signing byte changed');
  }
  return Object.freeze({status:'SIGNING_BYTE_CORRESPONDENCE_ONLY' as const,unsignedSha256:expected.unsignedSha256,
    postSigningSha256:expected.postSigningSha256,certificateOffset:offset,certificateBytes:size,
    trustedPublisherVerified:false,timestampVerified:false,releaseAuthorized:false});
}

const four=['windows-native-installer.exe','windows-protected-supervisor-worker.exe',
  'nx_recovery_clock.node','windows-job-owner.exe'] as const;
const five=[...four,'windows-protected-supervisor-host.exe'] as const;

/** Exact combined unsigned build intake. Pins come from independently
 * accepted source/tree/build receipts for the same build, not an old
 * four-image ZIP plus an unrelated host. No signer, no signed manifest. */
export function reviewInstallerUnsignedFiveImages(unsigned:ReadonlyMap<string,Buffer>,
  pins:ReadonlyMap<string,string>){
  if(unsigned.size!==five.length||pins.size!==five.length)return deny('five exact images required');
  const seen=new Set<string>();
  const images=five.map(name=>{
    const b=unsigned.get(name),expected=pins.get(name);
    if(!b||!hex(expected)||seen.has(expected)||sha(b)!==expected)return deny('unsigned inventory row '+name);
    assertWindowsReleasePe(b,name.endsWith('.node')?'dll':'exe');
    const o=b.readUInt32LE(60)+24;
    if(b.readUInt32LE(o+144)!==0||b.readUInt32LE(o+148)!==0)return deny('unsigned input contains certificate');
    seen.add(expected);
    return Object.freeze({name,unsignedSha256:expected,postSigningSha256:null});
  });
  return Object.freeze({status:'UNSIGNED_STAGING_ONLY' as const,images:Object.freeze(images),
    signedManifestAuthenticated:false,releaseAuthorized:false});
}

export type InstallerSigningInventoryRow=Readonly<{
  name:string;unsignedSha256:string;postSigningSha256:string;
  publisherDerSha256:string;publisherThumbprint:string;publisherSubject:string;
}>;

/** Input adapter for ALREADY authenticated build and existing signed inventory
 * rows, not a replacement signed manifest format. The host name and digest
 * must be provisioned by AI01/AI02, never inferred from a worker or fixture.
 * Output deliberately does not claim authentication of those inputs. */
export function reviewInstallerFiveImageInventory(hostName:string,
  rows:readonly InstallerSigningInventoryRow[],
  unsigned:ReadonlyMap<string,Buffer>,signed:ReadonlyMap<string,Buffer>){
  if(hostName!=='windows-protected-supervisor-host.exe')return deny('host identity');
  const names=[...four,hostName];
  if(rows.length!==5||unsigned.size!==5||signed.size!==5)return deny('five exact images required');
  const seen=new Set<string>(),seenUnsigned=new Set<string>();
  const result=names.map(name=>{
    const matches=rows.filter(r=>r.name===name);
    const row=matches[0],a=unsigned.get(name),b=signed.get(name);
    if(matches.length!==1||!row||!a||!b||!hex(row.publisherDerSha256)||
       !/^[a-f0-9]{40}$/.test(row.publisherThumbprint)||/^0+$/.test(row.publisherThumbprint)||
       typeof row.publisherSubject!=='string'||row.publisherSubject.length<3||row.publisherSubject.length>512||/[\x00-\x1f]/.test(row.publisherSubject)||
       seen.has(row.postSigningSha256)||seenUnsigned.has(row.unsignedSha256))return deny('inventory row '+name);
    seen.add(row.postSigningSha256);seenUnsigned.add(row.unsignedSha256);
    const review=reviewInstallerSigningBytes(a,b,name.endsWith('.node')?'dll':'exe',row);
    return Object.freeze({name,...review,publisherDerSha256:row.publisherDerSha256,
      publisherThumbprint:row.publisherThumbprint,publisherSubject:row.publisherSubject});
  });
  reviewInstallerUnsignedFiveImages(unsigned,new Map(result.map(row=>[row.name,row.unsignedSha256])));
  return Object.freeze({status:'FIVE_IMAGE_CORRESPONDENCE_ONLY' as const,images:Object.freeze(result),
    signedManifestAuthenticated:false,originalReleaseSetSha256:null,
    providerEnrollmentAuthenticated:false,releaseAuthorized:false});
}
