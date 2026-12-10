import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {promises as fs} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {assertWindowsReleasePe} from '../../scripts/assert-windows-release-pe.js';
import {assertWindowsReleaseJobBytes,assertTrustedWindowsJobPublisher} from '../../scripts/build-windows-user-bundle.js';
import {assertWindowsReleaseArchiveReceipt,windowsReleaseArchiveReadbackPowerShell} from '../../scripts/windows-release-archive.js';
import {assertNoReviewOutputs,assertReleaseReviewPaths} from '../../scripts/release-review-isolation.js';

const digest=(b:Buffer|string)=>createHash('sha256').update(b).digest('hex');
const base=0x140000000n,p=0x80,o=p+24,q=0x400,tr=0x520;
const deny=/WINDOWS_RELEASE_PE_DENIED/;
// Synthetic bytes: never an executable fixture and never launched.
function fixture():Buffer{
  const b=Buffer.alloc(0xa00);
  b.writeUInt16LE(0x5a4d,0);b.writeUInt32LE(p,60);
  b.writeUInt32LE(0x4550,p);b.writeUInt16LE(0x8664,p+4);
  b.writeUInt16LE(3,p+6);b.writeUInt16LE(240,p+20);b.writeUInt16LE(2,p+22);
  b.writeUInt16LE(0x20b,o);b.writeBigUInt64LE(base,o+24);
  b.writeUInt32LE(0x4000,o+56);b.writeUInt32LE(0x200,o+60);
  b.writeUInt16LE(0x4160,o+70);b.writeUInt32LE(16,o+108);
  b.writeUInt32LE(0x3000,o+152);b.writeUInt32LE(12,o+156);
  b.writeUInt32LE(0x2000,o+192);b.writeUInt32LE(148,o+196);
  for(const [i,va,vs,raw,rs,flags] of [
    [0,0x1000,0x200,0x200,0x200,0x60000020],
    [1,0x2000,0x400,0x400,0x400,0x40000040],
    [2,0x3000,0x200,0x800,0x200,0x42000040],
  ]){
    const z=o+240+40*i!;
    for(const [v,off] of [[vs,8],[va,12],[rs,16],[raw,20],[flags,36]])b.writeUInt32LE(v!,z+off!);
  }
  b.writeUInt32LE(148,q);
  for(const [field,rva] of [[88,0x2100],[112,0x2108],[120,0x2110],[128,0x2120]])b.writeBigUInt64LE(base+BigInt(rva!),q+field!);
  b.writeBigUInt64LE(2n,q+136);b.writeUInt32LE(0x10000500,q+144);
  b.writeUInt32LE(0x1000,tr);b.writeUInt32LE(0x1010,tr+5);
  b.writeUInt32LE(0x1000,0x800);b.writeUInt32LE(12,0x804);
  return b;
}
test('actual release PE gate rejects malformed headers and every missing required flag',()=>{
  assert.doesNotThrow(()=>assertWindowsReleasePe(fixture()));
  for(const length of [0,63,p+3,o+10,0x1ff,0x9ff])
    assert.throws(()=>assertWindowsReleasePe(fixture().subarray(0,length)),deny);
  for(const bit of [0x4000,0x40,0x100,0x20]){
    const b=fixture();b.writeUInt16LE(0x4160&~bit,o+70);
    assert.throws(()=>assertWindowsReleasePe(b),deny);
  }
  const bad:((b:Buffer)=>void)[]=[
    b=>b.writeUInt32LE(0xffffffff,60),
    b=>b.writeUInt16LE(0x14c,p+4),
    b=>b.writeUInt16LE(0x10b,o),
    b=>b.writeUInt16LE(0x2002,p+22),
    b=>b.writeUInt16LE(3,p+22),
    b=>b.writeUInt16LE(239,p+20),
    b=>b.writeUInt32LE(0,o+152),
    b=>b.writeUInt32LE(0,o+192),
    b=>b.writeUInt32LE(147,o+196),
    b=>b.writeUInt32LE(149,q),
    b=>b.writeUInt32LE(0x1000,o+240+40+12),
    b=>b.writeUInt32LE(0x200,o+240+40+20),
    b=>b.writeUInt32LE(0x9ff,o+240+40+20),
  ];
  for(const mutate of bad){const b=fixture();mutate(b);assert.throws(()=>assertWindowsReleasePe(b),deny);}
});
test('GFID gate rejects instrumentation-only flags, empty/oversized table, wrong stride bounds and invalid targets',()=>{
  const bad:((b:Buffer)=>void)[]=[
    b=>b.writeUInt32LE(0x10000100,q+144), // original baseline false positive
    b=>b.writeUInt32LE(0x10000400,q+144),
    b=>b.writeBigUInt64LE(0n,q+136),
    b=>b.writeBigUInt64LE(100001n,q+136),
    b=>b.writeBigUInt64LE(base-1n,q+128),
    b=>b.writeBigUInt64LE(base+0x23fcn,q+128),
    b=>{b.writeUInt32LE(0xf0000500,q+144);b.writeBigUInt64LE(base+0x23f0n,q+128);},
    b=>b.writeUInt32LE(0x2000,tr),
    b=>b.writeUInt32LE(0x1200,tr),
    b=>b.writeUInt32LE(0x4000,tr),
    b=>b.writeUInt32LE(0x1000,tr+5),
    b=>b.writeUInt32LE(0x0fff,tr+5),
    b=>b.writeBigUInt64LE(base+0x4000n,q+112),
    b=>b.writeBigUInt64LE(0n,q+88),
  ];
  for(const mutate of bad){const b=fixture();mutate(b);assert.throws(()=>assertWindowsReleasePe(b),deny);}
});
test('source/stage correspondence requires original approved bytes even for another valid CFG PE',()=>{
  const original=fixture(),approved=digest(original),manifest=approved+'\n';
  const other=Buffer.from(original);other[0x250]=1;
  assert.doesNotThrow(()=>assertWindowsReleasePe(other));
  assert.equal(assertWindowsReleaseJobBytes(original,manifest,approved),approved);
  for(const stage of ['source','staged'] as const){
    assert.throws(()=>assertWindowsReleaseJobBytes(other,manifest,approved),/WINDOWS_JOB_POST_SIGNING_DIGEST_MISMATCH/,stage);
    assert.throws(()=>assertWindowsReleaseJobBytes(other,digest(other)+'\n',approved),/WINDOWS_JOB_POST_SIGNING_DIGEST_MISMATCH/,stage);
  }
  const weak=fixture();weak.writeUInt16LE(0x160,o+70);
  assert.throws(()=>assertWindowsReleaseJobBytes(weak,digest(weak),digest(weak)),deny);
  assert.throws(()=>assertTrustedWindowsJobPublisher('unused',{GITHUB_REF_TYPE:'tag'}),/WINDOWS_JOB_TRUSTED_PUBLISHER_NOT_CONFIGURED/);
});
const job='Nexowire/app/dist/native/windows-job-owner.exe';
const side='Nexowire/app/dist/native/windows-job-owner.sha256';
const approved=digest(fixture());
const goodRows=()=>[
  {name:job,length:fixture().length,sha256:approved},
  {name:side,length:65,sha256:digest(approved+'\n')},
  {name:'Nexowire/runtime/node.exe',length:123,sha256:null},
];
test('actual archive receipt gate rejects wrong PE/sidecar hashes, missing, duplicate, aliased and diagnostic members',()=>{
  const archiveSha256='a'.repeat(64);
  const check=(entries:ReturnType<typeof goodRows>)=>assertWindowsReleaseArchiveReceipt({archiveSha256,entries},approved);
  assert.equal(check(goodRows()),archiveSha256);
  const wrong=goodRows();wrong[0]!.sha256='b'.repeat(64);
  assert.throws(()=>check(wrong),/Job member correspondence/);
  const stale=goodRows();stale[1]!.sha256='c'.repeat(64);
  assert.throws(()=>check(stale),/Job manifest correspondence/);
  assert.throws(()=>check(goodRows().slice(1)),/required members/);
  for(const name of [job.toUpperCase().replace('NEXOWIRE','Nexowire'),job.replaceAll('/','\\'),side+'/', 'Nexowire/app/../bad','Nexowire/app/evil:stream','Nexowire/app/dist/native/windows-job-owner.exe/child','Nexowire/app/dist/src/CL.command.1.tlog','Nexowire/app/skills/JOB-OWNER.OBJ','Nexowire/app/skills/cfg-evidence/report.json','Nexowire/app/node_modules/.bin/job-owner-build.cmd','Nexowire/app/node_modules/.bin/arbitrary.cmd','Nexowire/app/skills/cfg-provenance.json','Nexowire/app/dist/src/windows-scheduled-v6-provider-review.js']){
    assert.throws(()=>check([...goodRows(),{name,length:1,sha256:null}]),/WINDOWS_RELEASE_ARCHIVE_DENIED|RELEASE_DIAGNOSTIC_OUTPUT_FORBIDDEN|RELEASE_REVIEW_OUTPUT_FORBIDDEN/,name);
  }
  assert.equal(check([...goodRows(),{name:'Nexowire/app/node_modules/.bin/node-which.cmd',length:42,sha256:null}]),archiveSha256);
  const ps=windowsReleaseArchiveReadbackPowerShell("C:\\temp\\a'b.zip");
  assert.match(ps,/FileShare\]::Read/);
  assert.ok(ps.includes("a''b.zip"));
  assert.ok(ps.includes('$e.Open()'));
});
test('diagnostic source-tree and npm ignore-scripts package isolation',async t=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'nx-release-diagnostic-'));
  t.after(()=>fs.rm(root,{recursive:true,force:true}));
  await fs.copyFile(path.resolve('package.json'),path.join(root,'package.json'));
  await fs.mkdir(path.join(root,'dist','src'),{recursive:true});
  await fs.mkdir(path.join(root,'skills','fixture'),{recursive:true});
  await fs.writeFile(path.join(root,'dist','src','cli.js'),'// disposable');
  await fs.writeFile(path.join(root,'skills','fixture','SKILL.md'),'# disposable');
  const leaks=['dist/src/JOB-OWNER.OBJ','dist/src/job-owner-build.cmd','skills/fixture/CL.command.1.tlog','skills/fixture/nx_recovery_clock.vcxproj','skills/fixture/cfg-static-report.json','skills/fixture/cfg-evidence/receipt.json','dist/src/job-owner.obj.coff.txt','dist/src/windows-job-owner.exe.disasm.txt','dist/src/windows-job-owner.exe.headers.txt','skills/fixture/build-provenance.json','skills/fixture/SHA256SUMS.txt'];
  for(const leak of leaks){
    const full=path.join(root,leak);await fs.mkdir(path.dirname(full),{recursive:true});await fs.writeFile(full,'fixture');
    await assert.rejects(assertNoReviewOutputs(root),/RELEASE_DIAGNOSTIC_OUTPUT_FORBIDDEN/);
    await fs.unlink(full);
    if(leak.includes('cfg-evidence/'))await fs.rmdir(path.dirname(full));
  }
  await assertNoReviewOutputs(root);
  for(const leak of leaks){const full=path.join(root,leak);await fs.mkdir(path.dirname(full),{recursive:true});await fs.writeFile(full,'fixture');}
  const npm=process.env.npm_execpath;
  const args=['pack','--ignore-scripts','--json'];
  const x=npm?spawnSync(process.execPath,[npm,...args],{cwd:root,encoding:'utf8',timeout:60000}):
    process.platform==='win32'?spawnSync(process.env.ComSpec??'cmd.exe',['/d','/s','/c','npm.cmd '+args.join(' ')],{cwd:root,encoding:'utf8',timeout:60000}):
    spawnSync('npm',args,{cwd:root,encoding:'utf8',timeout:60000});
  assert.ifError(x.error);assert.equal(x.status,0,x.stdout+'\n'+x.stderr);
  const pack=JSON.parse(x.stdout)[0] as {filename:string;files:{path:string}[]};
  assertReleaseReviewPaths(pack.files.map(f=>f.path));
  const tar=spawnSync('tar',['-tzf',path.join(root,pack.filename)],{encoding:'utf8',timeout:60000});
  assert.ifError(tar.error);assert.equal(tar.status,0,tar.stderr);
  const members=tar.stdout.split(/\r?\n/).filter(Boolean);
  assertReleaseReviewPaths(members);
  assert.ok(members.includes('package/dist/src/cli.js'));
  assert.ok(members.includes('package/skills/fixture/SKILL.md'));
});

test('Windows actual ZIP stream readback rejects member substitution and diagnostic leakage',{skip:process.platform!=='win32'},async t=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'nx-release-zip-fixture-'));
  t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const image=path.join(root,'image.fixture'),manifest=path.join(root,'hash.fixture');
  const bytes=fixture();
  await fs.writeFile(image,bytes);await fs.writeFile(manifest,approved+'\n');
  const literal=(v:string)=>"'"+v.replaceAll("'","''")+"'";
  const ps=(script:string)=>{
    const x=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:60000,windowsHide:true});
    assert.ifError(x.error);assert.equal(x.status,0,x.stdout+'\n'+x.stderr);return x.stdout;
  };
  const zip=async (name:string,entries:[string,string][])=>{
    const file=path.join(root,name+'.zip');
    ps(["$ErrorActionPreference='Stop'","Add-Type -AssemblyName System.IO.Compression","Add-Type -AssemblyName System.IO.Compression.FileSystem",
      "$z=[IO.Compression.ZipFile]::Open("+literal(file)+",[IO.Compression.ZipArchiveMode]::Create)",
      "try {",...entries.map(([src,dst])=>"[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,"+literal(src)+","+literal(dst)+")"),"} finally {$z.Dispose()}"].join('\n'));
    const receipt:unknown=JSON.parse(ps(windowsReleaseArchiveReadbackPowerShell(file)));
    return {receipt,digest:digest(await fs.readFile(file))};
  };
  const normal=await zip('normal',[[image,job],[manifest,side]]);
  assert.equal(assertWindowsReleaseArchiveReceipt(normal.receipt,approved),normal.digest);
  const leak=await zip('leak',[[image,job],[manifest,side],[image,'Nexowire/app/skills/fixture/JOB-OWNER.OBJ']]);
  assert.throws(()=>assertWindowsReleaseArchiveReceipt(leak.receipt,approved),/RELEASE_DIAGNOSTIC_OUTPUT_FORBIDDEN/);
  const duplicate=await zip('duplicate',[[image,job],[manifest,side],[image,job.replaceAll('/','\\')]]);
  assert.throws(()=>assertWindowsReleaseArchiveReceipt(duplicate.receipt,approved),/WINDOWS_RELEASE_ARCHIVE_DENIED/);
  bytes[0x250]=1;await fs.writeFile(image,bytes);
  const swapped=await zip('substitution',[[image,job],[manifest,side]]);
  assert.throws(()=>assertWindowsReleaseArchiveReceipt(swapped.receipt,approved),/Job member correspondence/);
});
