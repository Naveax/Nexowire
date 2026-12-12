import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,realpathSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {prepareWindowsInstallerSigning,prepareCombinedWindowsInstallerSigning} from '../../scripts/prepare-windows-installer-signing.js';
const sha=(b:Buffer|string)=>createHash('sha256').update(b).digest('hex');
const pins={sourceSha:'1'.repeat(40),sourceTree:'2'.repeat(40),packageBlob:'3'.repeat(40),lockBlob:'4'.repeat(40),workflowSha:'5'.repeat(40),runId:'123',runAttempt:'1'};
const names=['windows-native-installer.exe','windows-protected-supervisor-worker.exe','nx_recovery_clock.node','windows-job-owner.exe','windows-protected-supervisor-host.exe'];
// Synthetic PE metadata only; no valid executable instructions or certificates.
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
function fixture(t:TestContext){
  const root=realpathSync.native(mkdtempSync(path.join(os.tmpdir(),'nx-signing-prep-')));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const data=new Map<string,Buffer>(names.map((n,i)=>{const b=pe(n.endsWith('.node'));b[0x250]=i+1;return [n,b];}));
  for(const n of ['protected-supervisor-transport.py','windows-protected-supervisor-worker-launch.h','windows-protected-supervisor-service-custody.h'])data.set(n,Buffer.from('synthetic '+n));
  const flags={runtimeAuthorized:false,effectAuthorized:false,productionReady:false};
  const rows=(ns:string[])=>ns.map(name=>({name,length:data.get(name)!.length,sha256:sha(data.get(name)!)}));
  const stageNames=[names[1]!,'protected-supervisor-transport.py','windows-protected-supervisor-worker-launch.h','windows-protected-supervisor-service-custody.h'];
  function rebuild(updateStage=true){
    data.set('windows-job-owner.sha256',Buffer.from(sha(data.get(names[3]!)!)+'\n'));
    if(updateStage)data.set('supervisor-staging-manifest.json',Buffer.from(JSON.stringify({domain:'nexowire.protected-supervisor.staging.v1',sourceSha:pins.sourceSha,...flags,files:rows(stageNames)})));
    const files=rows([...data.keys()].filter(n=>n!=='build-provenance.json'&&n!=='SHA256SUMS.txt'));
    data.set('build-provenance.json',Buffer.from(JSON.stringify({schema:'nexowire.ai02.unsigned-build-evidence.v1',...pins,...flags,files})));
    data.set('SHA256SUMS.txt',Buffer.from([...data].filter(([n])=>n!=='SHA256SUMS.txt').map(([n,b])=>sha(b)+'  '+n).join('\n')+'\n'));
    for(const [n,b] of data)writeFileSync(path.join(root,n),b);
  }
  rebuild();
  const external=()=>({buildProvenanceSha256:sha(data.get('build-provenance.json')!),
    buildChecksumsSha256:sha(data.get('SHA256SUMS.txt')!),hostSha256:sha(data.get(names[4]!)!)});
  return {root,data,rebuild,external};
}
}

test('combined intake requires one exact five-image provenance and never authorizes release',t=>{
  const f=fixture(t),r=prepareCombinedWindowsInstallerSigning(f.root,pins,f.external());
  assert.equal(r.combinedFiveImageBuild,true);
  assert.deepEqual(r.artifacts.map(a=>a.name),names);
  assert.ok(r.artifacts.every(a=>a.postSigningSha256===null&&a.authenticode==='UNSIGNED'));
  assert.equal(r.signedReleaseManifest,null);assert.equal(r.releaseSetSha256,null);
  assert.equal(r.signerAuthorized,false);assert.equal(r.productionReady,false);
  assert.throws(()=>prepareWindowsInstallerSigning(f.root,pins),/inventory/);
});
test('recomputed internal provenance cannot replace independently pinned receipt or host',t=>{
  const f=fixture(t),approved=f.external();
  const replacement=Buffer.from(f.data.get(names[4]!)!);replacement[0x250]=99;
  f.data.set(names[4]!,replacement);f.rebuild();
  assert.throws(()=>prepareCombinedWindowsInstallerSigning(f.root,pins,approved),/combined external provenance/);
  assert.throws(()=>prepareCombinedWindowsInstallerSigning(f.root,pins,{...f.external(),hostSha256:approved.hostSha256}),/combined host pin/);
  assert.throws(()=>prepareCombinedWindowsInstallerSigning(f.root,{...pins,sourceTree:'9'.repeat(40)},f.external()),/provenance/);
});
test('combined intake denies missing host, duplicated image bytes and weakened host',t=>{
  const f=fixture(t);
  rmSync(path.join(f.root,names[4]!));
  assert.throws(()=>prepareCombinedWindowsInstallerSigning(f.root,pins,f.external()),/inventory/);
  f.data.set(names[4]!,Buffer.from(f.data.get(names[0]!)!));f.rebuild();
  assert.throws(()=>prepareCombinedWindowsInstallerSigning(f.root,pins,f.external()),/unsigned inventory row/);
  const weak=pe();weak.writeUInt16LE(0x160,0x80+24+70);
  f.data.set(names[4]!,weak);f.rebuild();
  assert.throws(()=>prepareCombinedWindowsInstallerSigning(f.root,pins,f.external()),/WINDOWS_RELEASE_PE_DENIED/);
});
