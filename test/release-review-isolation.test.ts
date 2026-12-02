import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { assertNoReviewOutputs, assertReleaseReviewPaths, cleanReleaseRuntime } from '../scripts/release-review-isolation.js';

const require = createRequire(import.meta.url);
const review = 'recovery-anchored-authority-review';
const nativeReview = 'windows-prelogin-native-drain-review';
const stale = [review+'.js', review+'.d.ts', review+'.js.map',
  nativeReview+'.js', nativeReview+'.d.ts', nativeReview+'.js.map', nativeReview+'.d.ts.map',
  'legacy-terminal-cas-review.sql', 'legacy-terminal-cas-orchestration-review.cjs',
  'legacy-terminal-cas-orchestration.test.cjs', 'run-legacy-terminal-cas-review.py'];
const root = process.cwd();

function run(command: string, args: string[], cwd: string) {
  const r = spawnSync(command,args,{cwd,encoding:'utf8',windowsHide:true,timeout:30000});
  if (r.error) throw r.error;
  assert.equal(r.status,0,r.stdout+'\n'+r.stderr);
  return r.stdout;
}
function pack(cwd: string, dry: boolean) {
  const args = ['pack','--ignore-scripts','--json',...(dry?['--dry-run']:[])];
  const npm = process.env.npm_execpath;
  const stdout = npm ? run(process.execPath,[npm,...args],cwd) :
    process.platform==='win32' ? run(process.env.ComSpec??'cmd.exe',['/d','/s','/c','npm.cmd '+args.join(' ')],cwd) : run('npm',args,cwd);
  return JSON.parse(stdout)[0] as {filename:string;files:{path:string}[]};
}

test('clean release build excludes review module; stale outputs rejected before staging and excluded even with npm ignore-scripts',async t=>{
  const dir=await fs.mkdtemp(path.join(tmpdir(),'nx-release-review-'));
  t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const source=path.join(dir,'src','security');
  const emitted=path.join(dir,'dist','src','security');
  await fs.mkdir(source,{recursive:true});
  for(const name of ['package.json','tsconfig.json','tsconfig.release.json'])
    await fs.copyFile(path.join(root,name),path.join(dir,name));
  // Minimal independent compiler fixture uses exact package/build configuration.
  // No production runtime or credentials.
  await fs.writeFile(path.join(source,review+'.ts'),'export const reviewOnly = true;\n');
  await fs.writeFile(path.join(source,nativeReview+'.ts'),'export const nativeReviewOnly = true;\n');
  await fs.writeFile(path.join(source,'recovery-authority-contract.ts'),'export type Contract = {scope:string};\n');
  await fs.writeFile(path.join(dir,'src','cli.ts'),'import type {Contract} from "./security/recovery-authority-contract.js";\nexport const valid:Contract={scope:"fixture"};\n');
  await fs.mkdir(emitted,{recursive:true});
  for(const name of stale)await fs.writeFile(path.join(emitted,name),'stale');
  await fs.mkdir(path.join(dir,'dist','native'),{recursive:true});
  await fs.writeFile(path.join(dir,'dist','native','keep.fixture'),'preserve');
  await assert.rejects(assertNoReviewOutputs(dir),/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
  await cleanReleaseRuntime(dir);
  assert.equal(await fs.readFile(path.join(dir,'dist','native','keep.fixture'),'utf8'),'preserve');
  run(process.execPath,[require.resolve('typescript/bin/tsc'),'-p','tsconfig.release.json'],dir);
  await assertNoReviewOutputs(dir);
  await fs.access(path.join(emitted,'recovery-authority-contract.d.ts'));
  for(const name of stale)await assert.rejects(fs.access(path.join(emitted,name)),{code:'ENOENT'});
  // TS exclude is not a transitive import firewall. An accidental future
  // type-only import can reintroduce the excluded implementation; the
  // post-build boundary must catch it, not silently ship the output.
  const cliSource=path.join(dir,'src','cli.ts');
  const originalCli=await fs.readFile(cliSource,'utf8');
  for(const [name,exportName] of [[review,'reviewOnly'],[nativeReview,'nativeReviewOnly']] as const){
    await fs.writeFile(cliSource,originalCli+'import type {'+exportName+'} from "./security/'+name+'.js";\nexport type Leaked = typeof '+exportName+';\n');
    run(process.execPath,[require.resolve('typescript/bin/tsc'),'-p','tsconfig.release.json'],dir);
    await assert.rejects(assertNoReviewOutputs(dir),error=>error instanceof Error&&
      error.message.startsWith('RELEASE_REVIEW_OUTPUT_FORBIDDEN: ')&&error.message.includes(name));
    await fs.writeFile(cliSource,originalCli);
    await cleanReleaseRuntime(dir);
    run(process.execPath,[require.resolve('typescript/bin/tsc'),'-p','tsconfig.release.json'],dir);
    await assertNoReviewOutputs(dir);
  }
  const clean=pack(dir,true);
  assertReleaseReviewPaths(clean.files.map(f=>f.path));
  assert.ok(clean.files.some(f=>f.path==='dist/src/cli.js'));
  for(const name of stale){
    await fs.writeFile(path.join(emitted,name),'stale');
    await assert.rejects(assertNoReviewOutputs(dir),/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
    assert.throws(()=>assertReleaseReviewPaths(['dist/src/security/'+name]),/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
    await fs.unlink(path.join(emitted,name));
  }
  // Bypass lifecycle scripts intentionally: package allowlist still denies.
  for(const name of stale)await fs.writeFile(path.join(emitted,name),'stale');
  const dirty=pack(dir,false);
  assertReleaseReviewPaths(dirty.files.map(f=>f.path));
  await fs.access(path.join(dir,dirty.filename));
  assert.ok(dirty.files.some(f=>f.path==='dist/src/cli.js'));
  const stage=path.join(dir,'windows-stage','app');
  await fs.mkdir(stage,{recursive:true});
  await fs.cp(path.join(dir,'dist'),path.join(stage,'dist'),{recursive:true});
  await assert.rejects(assertNoReviewOutputs(stage),/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
});

test('release manifest rejects review SQL, mixed-case and Windows paths, permits contract',()=>{
  assertReleaseReviewPaths(['dist/src/security/recovery-authority-contract.js']);
  for(const p of ['app\\dist\\src\\security\\WINDOWS-PRELOGIN-NATIVE-DRAIN-REVIEW.JS.MAP','dist/src/security/windows-prelogin-native-drain-review.d.ts','dist/src/security/windows-prelogin-native-drain-review.js. ', 'app\\dist\\src\\security\\RECOVERY-ANCHORED-AUTHORITY-REVIEW.JS.MAP','dist/src/security/recovery-anchored-authority-review.d.ts','sql/helper-selection-lifecycle-review.sql', 'sql/legacy-terminal-cas-review.sql',
    'test/ai02/legacy-terminal-cas-orchestration-review.cjs', 'test/ai02/legacy-terminal-cas-orchestration.test.cjs',
    'test/ai02/run-legacy-terminal-cas-review.py'])
    assert.throws(()=>assertReleaseReviewPaths([p]),/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
});

test('actual release checker fails closed before CLI/package installation when a stale review output exists',async t=>{
  const dir=await fs.mkdtemp(path.join(tmpdir(),'nx-release-checker-'));
  t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  await fs.copyFile(path.join(root,'package.json'),path.join(dir,'package.json'));
  const out=path.join(dir,'dist','src','security');
  await fs.mkdir(out,{recursive:true});
  const typescript:typeof import('typescript')=require('typescript');
  for(const file of ['check-release-package','release-review-isolation']){
    const source=await fs.readFile(path.join(root,'scripts',file+'.ts'),'utf8');
    const compiled=typescript.transpileModule(source,{compilerOptions:{target:typescript.ScriptTarget.ES2022,module:typescript.ModuleKind.ESNext},reportDiagnostics:true});
    assert.equal(compiled.diagnostics?.length,0);
    await fs.writeFile(path.join(dir,file+'.js'),compiled.outputText);
  }
  for(const name of stale){
    const forbidden=path.join(out,name);
    await fs.writeFile(forbidden,'stale');
    const result=spawnSync(process.execPath,[path.join(dir,'check-release-package.js')],{cwd:dir,encoding:'utf8',windowsHide:true,timeout:30000});
    if(result.error)throw result.error;
    assert.notEqual(result.status,0);
    assert.match(result.stderr,/RELEASE_REVIEW_OUTPUT_FORBIDDEN/);
    assert.ok(result.stderr.includes(name),result.stderr);
    await fs.unlink(forbidden);
  }
});
