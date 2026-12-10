import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,rmSync,existsSync,readdirSync} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {assertNoReviewOutputs,assertReleaseReviewPaths} from '../../scripts/release-review-isolation.js';

const root=process.cwd(),scheduled='windows-scheduled-v6-provider-review',drain='windows-prelogin-native-drain-review';
const forbidden=[scheduled,drain];
const enabled=process.platform==='linux'&&process.env.NX_AI05_SCHEDULED_DISTRIBUTION_LAB==='1'&&process.env.GITHUB_ACTIONS==='true'&&process.env.RUNNER_ENVIRONMENT==='github-hosted';
function run(command,args,deny=false){
 const r=spawnSync(command,args,{cwd:root,encoding:'utf8',timeout:180000,maxBuffer:16*1024*1024});
 assert.ifError(r.error);assert.equal(r.signal,null);
 if(deny){assert.notEqual(r.status,0);assert.ok((r.stdout+'\n'+r.stderr).includes('RELEASE_REVIEW_OUTPUT_FORBIDDEN'),r.stdout+'\n'+r.stderr);}
 else assert.equal(r.status,0,r.stdout+'\n'+r.stderr);
 return r.stdout;
}
const npm=(args,deny=false)=>run('npm',args,deny);
function pack(dir,ignore){
 mkdirSync(dir);
 const out=JSON.parse(npm(['pack','--json','--pack-destination',dir,ignore?'--ignore-scripts':'--ignore-scripts=false']))[0];
 assert.ok(out.files.some(f=>f.path==='dist/src/cli.js'));
 assertReleaseReviewPaths(out.files.map(f=>f.path));
 const members=run('tar',['-tzf',path.join(dir,out.filename)]).split(/\r?\n/).filter(Boolean);
 assert.ok(members.includes('package/dist/src/cli.js'));
 assertReleaseReviewPaths(members);
 for(const base of forbidden)assert.ok(!members.some(p=>p.toLowerCase().includes('/'+base+'.')),base);
 return members.length;
}
test('actual assembled overlay excludes scheduled and prelogin drain review outputs including stale files',{skip:!enabled,timeout:540000},async t=>{
 const temp=mkdtempSync(path.join(os.tmpdir(),'nx-ai05-review-pack-')),runtime=path.join(root,'dist','src');
 const cli=path.join(root,'src','cli.ts'),original=readFileSync(cli,'utf8');
 const stale=forbidden.flatMap(base=>['.js','.d.ts','.js.map'].map(ext=>path.join(runtime,base===scheduled?'agent':'security',base+ext)));
 const injected=new Set();
 try{
  assert.ok(existsSync(path.join(root,'src','agent',scheduled+'.ts')),'original review retained');
  npm(['run','build']);await assertNoReviewOutputs(root);
  for(const f of stale)assert.ok(!existsSync(f),f);
  for(const base of forbidden)for(const ext of ['.js','.d.ts','.js.map'])
   assert.throws(()=>assertReleaseReviewPaths(['APP\\DIST\\SRC\\AGENT\\'+base.toUpperCase()+ext.toUpperCase()+'. ']),/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
  for(const p of ['cli.js','agent/windows-prelogin-lifecycle.js','agent/windows-scheduled-v6-evidence.js','security/recovery-provider-runtime-admission.js'])
   assert.ok(existsSync(path.join(runtime,p)),p);
  const count=pack(path.join(temp,'clean'),false);
  t.diagnostic('NX_AI05_SCHEDULED_REVIEW_CLEAN_BUILD_TARBALL PASS members='+count);
  for(const f of stale){
   writeFileSync(f,'disposable stale review fixture\n',{flag:'wx'});injected.add(f);
   await assert.rejects(assertNoReviewOutputs(root),/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
   run(process.execPath,['--import','tsx','scripts/check-release-package.ts'],true);
   rmSync(f);injected.delete(f);
  }
  for(const f of stale){writeFileSync(f,'disposable stale review fixture\n',{flag:'wx'});injected.add(f);}
  const denied=path.join(temp,'denied');mkdirSync(denied);
  npm(['pack','--json','--pack-destination',denied,'--ignore-scripts=false'],true);
  assert.deepEqual(readdirSync(denied),[]);
  assert.equal(pack(path.join(temp,'ignored'),true),count);
  t.diagnostic('NX_AI05_BOTH_REVIEW_STALE_CHECKER_PREPACK_IGNORE_SCRIPTS PASS');
  for(const f of injected)rmSync(f);injected.clear();
  // TS exclude alone is not a transitive firewall; type-only imports
  // can emit the review again. The existing post-build guard must deny.
  writeFileSync(cli,original+'\nimport type {bindRegisteredScheduledProviderReview as NXReviewLeak} from "./agent/'+scheduled+'.js";\nexport type NXReviewLeakFixture = typeof NXReviewLeak;\n');
  npm(['run','build'],true);
  assert.ok(existsSync(path.join(runtime,'agent',scheduled+'.js')));
  writeFileSync(cli,original);
  npm(['run','build']);await assertNoReviewOutputs(root);
  for(const f of stale)assert.ok(!existsSync(f),f);
  t.diagnostic('NX_AI05_SCHEDULED_REVIEW_TRANSITIVE_IMPORT_DENIED_REBUILD_CLEAN PASS');
 }finally{
  writeFileSync(cli,original);
  for(const f of injected)rmSync(f,{force:true});
  rmSync(temp,{recursive:true,force:true});
 }
});
