import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {reviewInstallerSigningBytes,reviewInstallerFiveImageInventory,type InstallerSigningInventoryRow} from '../../scripts/installer-signing-byte-correspondence.js';
const sha=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
function pe(dll=false){
  const b=Buffer.alloc(0xa00),p=0x80,o=p+24,q=0x400,base=0x140000000n;
  b.writeUInt16LE(0x5a4d,0);b.writeUInt32LE(p,60);b.writeUInt32LE(0x4550,p);
  b.writeUInt16LE(0x8664,p+4);b.writeUInt16LE(3,p+6);b.writeUInt16LE(240,p+20);b.writeUInt16LE(dll?0x2002:2,p+22);
  b.writeUInt16LE(0x20b,o);b.writeBigUInt64LE(base,o+24);b.writeUInt32LE(0x4000,o+56);b.writeUInt32LE(0x200,o+60);
  b.writeUInt16LE(0x4160,o+70);b.writeUInt32LE(16,o+108);b.writeUInt32LE(0x3000,o+152);b.writeUInt32LE(12,o+156);b.writeUInt32LE(0x2000,o+192);b.writeUInt32LE(148,o+196);
  for(const [i,va,vs,raw,rs,flags] of [[0,0x1000,0x200,0x200,0x200,0x60000020],[1,0x2000,0x400,0x400,0x400,0x40000040],[2,0x3000,0x200,0x800,0x200,0x42000040]]){
    const z=o+240+40*i!;
    for(const [v,off] of [[vs,8],[va,12],[rs,16],[raw,20],[flags,36]])b.writeUInt32LE(v!,z+off!);
  }
  b.writeUInt32LE(148,q);
  for(const [field,rva] of [[88,0x2100],[112,0x2108],[120,0x2110],[128,0x2120]])b.writeBigUInt64LE(base+BigInt(rva!),q+field!);
  b.writeBigUInt64LE(2n,q+136);b.writeUInt32LE(0x10000500,q+144);b.writeUInt32LE(0x1000,0x520);b.writeUInt32LE(0x1010,0x525);
  return b;
}
// Structural certificate-table bytes only. Never a PKCS7 signature or a
// trusted certificate. Every result is explicitly correspondence-only.
function append(u:Buffer){
  const offset=Math.ceil(u.length/8)*8,s=Buffer.alloc(offset+16);u.copy(s);
  const o=u.readUInt32LE(60)+24;
  s.writeUInt32LE(0x1234,o+64);s.writeUInt32LE(offset,o+144);s.writeUInt32LE(16,o+148);
  s.writeUInt32LE(12,offset);s.writeUInt16LE(0x200,offset+4);s.writeUInt16LE(2,offset+6);
  s.writeUInt32LE(0x12345678,offset+8);return s;
}
const review=(u:Buffer,s:Buffer,kind:'exe'|'dll'='exe')=>reviewInstallerSigningBytes(u,s,kind,{unsignedSha256:sha(u),postSigningSha256:sha(s)});
test('only signing-owned fields and an appended certificate extent may differ',()=>{
  const u=pe(),s=append(u),r=review(u,s);
  assert.equal(r.trustedPublisherVerified,false);assert.equal(r.timestampVerified,false);assert.equal(r.releaseAuthorized,false);
  assert.equal(review(pe(true),append(pe(true)),'dll').status,'SIGNING_BYTE_CORRESPONDENCE_ONLY');
  const drift=Buffer.from(s);drift[0x250]=1;
  assert.throws(()=>review(u,drift),/non-signing byte changed/);
  assert.throws(()=>reviewInstallerSigningBytes(u,s,'exe',{unsignedSha256:'a'.repeat(64),postSigningSha256:sha(s)}),/exact digest/);
});
test('reject nonterminal certificate, wrong length, nonzero padding, and already signed input',()=>{
  const u=pe(),s=append(u),o=0x80+24;
  assert.throws(()=>review(u,Buffer.concat([s,Buffer.alloc(8)])),/certificate extent/);
  for(const mutate of [(b:Buffer)=>b.writeUInt32LE(u.length-8,o+144),(b:Buffer)=>b.writeUInt32LE(8,u.length),(b:Buffer)=>{b[b.length-1]=1;}]){
    const b=Buffer.from(s);mutate(b);assert.throws(()=>review(u,b),/certificate extent|certificate entry/);
  }
  assert.throws(()=>review(s,append(s)),/unsigned input contains certificate/);
});
test('five-image inventory requires distinct actual host and all pinned rows; never authorizes',()=>{
  const host='windows-protected-supervisor-host.exe',names=['windows-native-installer.exe','windows-protected-supervisor-worker.exe','nx_recovery_clock.node','windows-job-owner.exe',host];
  const u=new Map<string,Buffer>(),s=new Map<string,Buffer>(),rows:InstallerSigningInventoryRow[]=[];
  for(const [i,name] of names.entries()){
    const a=pe(name.endsWith('.node'));a[0x250]=i+1;const b=append(a);u.set(name,a);s.set(name,b);
    rows.push({name,unsignedSha256:sha(a),postSigningSha256:sha(b),publisherDerSha256:'a'.repeat(64),publisherThumbprint:'b'.repeat(40),publisherSubject:'CN=metadata-only'});
  }
  const result=reviewInstallerFiveImageInventory(host,rows,u,s);
  assert.equal(result.images.length,5);assert.equal(result.originalReleaseSetSha256,null);assert.equal(result.releaseAuthorized,false);
  assert.throws(()=>reviewInstallerFiveImageInventory(names[1]!,rows,u,s),/host identity/);
  assert.throws(()=>reviewInstallerFiveImageInventory(host,rows.slice(0,4),u,s),/five exact images/);
  const changed=[...rows];changed[4]={...rows[4]!,postSigningSha256:rows[1]!.postSigningSha256};
  assert.throws(()=>reviewInstallerFiveImageInventory(host,changed,u,s),/inventory row/);
});
