// Disposable GitHub-hosted acceptance only. Never publish or activate.
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,readdirSync,lstatSync,mkdirSync,rmSync,mkdtempSync,existsSync} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
const root=process.cwd(),expected=process.env.NEXOWIRE_EXPECTED_COMMIT_SHA;
const git=(...args)=>execFileSync('git',args,{encoding:'utf8',cwd:root}).trim();
assert.equal(process.env.GITHUB_ACTIONS,'true');
assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
assert.match(expected??'',/^[a-f0-9]{40}$/);
assert.equal(git('rev-parse','HEAD'),expected);
assert.equal(git('status','--porcelain','--untracked-files=no'),'');
// Pending final AI02 union: accepted donor pins deliberately reject the older checkout.
const pins=Object.freeze({
  "package-lock.json": "5693196a6f10e94980ed41ba577d59a5ac999bf3",
  "src/agent/windows-scheduled-v6-provider-review.ts": "c4face81329298b75f77ea6213dccd54ddaa8154",
  "package.json": "9773d8ffaf6f1b5598598b005d5db59657abbf1a",
  "tsconfig.release.json": "8d5199e379fc2f695d4b088e20012da69af3d9db",
  "scripts/release-review-isolation.ts": "08234c9abe191e274cdab49b1b574ab8eb712e62",
  "scripts/check-release-package.ts": "b88d7003ad637b322ee891e7f57410e848fd1fc7",
  "scripts/build-windows-user-bundle.ts": "8defd0ce4766d430a206348e8c7771ca135ca395",
  "test/release-review-isolation.test.ts": "b4a738cc3de530be897fa7e1f425242554e00fca",
  "src/security/recovery-anchored-authority-review.ts": "417a1265dd6097ffedd01286aa58c07a2bbc0257",
  "src/security/recovery-authority-contract.ts": "73d92a65a02505354ecacb1d1e7f27a5bdf7bf06",
  "src/security/recovery-provider-readback.ts": "dbd9fb21d51cee2822258eb6e40e57f448ef21b4",
  "src/security/recovery-boundary-evidence.ts": "e2159acd9f0cc284f296520890cecd7434707a9e",
  "sql/helper-selection-lifecycle-review.sql": "09a18ac5f64d282b5964740edddd6ad5d65cd866",
  "sql/legacy-terminal-cas-review.sql": "fb6746cb1a81ff4894033df6bb8d36be36c1bf5d",
  "test/ai02/legacy-terminal-cas-orchestration-review.cjs": "86faa062b1cc577f8766b70f8cfe545c8c74aeac",
  "test/ai02/legacy-terminal-cas-orchestration.test.cjs": "ad6b7191a4ac3795535b5d9b78c1fbeffe86028a",
  "test/ai02/run-legacy-terminal-cas-review.py": "5ceceb4493192a8368965b36a818b171bfa12e15"
});
for(const [file,blob] of Object.entries(pins)){
 assert.equal(git('rev-parse','HEAD:'+file),blob,file);
 assert.equal(git('hash-object','--path='+file,file),blob,file);
}
assert.ok(process.env.RUNNER_TEMP);
const dir=mkdtempSync(path.join(os.tmpdir(),'nx-final-pack-'));
const receiptDir=path.join(process.env.RUNNER_TEMP,'nx-final-release-receipts');
mkdirSync(receiptDir,{recursive:true});
const receipt={sourceCommitSha:expected,sourceTree:git('rev-parse','HEAD^{tree}'),platform:process.platform,node:process.version,runId:process.env.GITHUB_RUN_ID,runAttempt:process.env.GITHUB_RUN_ATTEMPT,pins,scope:'HOSTED_RELEASE_SOURCE_AND_PACKAGING_ONLY',steps:{},physicalAcceptance:'NOT_INFERRED'};
const save=()=>writeFileSync(path.join(receiptDir,'receipt.json'),JSON.stringify(receipt,null,2)+'\n');
const sha=b=>createHash('sha256').update(b).digest('hex');
const forbidden=p=>p.replace(/\\/g,'/').split('/').some(part=>/^(?:recovery-anchored-authority-review|helper-selection-lifecycle-review|windows-prelogin-native-drain-review|windows-scheduled-v6-provider-review|legacy-terminal-cas-review|legacy-terminal-cas-orchestration(?:-review)?|run-legacy-terminal-cas-review)(?:\.|$)/i.test(part.replace(/[. ]+$/,'')));
function run(label,command,args,{deny=false,needle}={}){
 const x=spawnSync(command,args,{cwd:root,encoding:'utf8',windowsHide:true,timeout:600000,maxBuffer:32*1024*1024});
 const log=(x.stdout??'')+'\n'+(x.stderr??'');
 writeFileSync(path.join(receiptDir,label+'.log'),log);
 receipt.steps[label]={status:'FAIL',exitCode:x.status,logSha256:sha(log)};save();
 assert.ifError(x.error);assert.equal(x.signal,null,label);
 if(deny){assert.notEqual(x.status,0,label);assert.ok(log.includes(needle),label);}
 else assert.equal(x.status,0,label+'\n'+log.slice(-4000));
 receipt.steps[label].status=deny?'PASS_EXPECTED_DENIAL':'PASS';save();
 return x.stdout??'';
}
const candidates=process.platform==='win32'?[path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js')]:[path.join(path.dirname(process.execPath),'..','lib','node_modules','npm','bin','npm-cli.js')];
const npmCli=candidates.find(existsSync);assert.ok(npmCli,'hosted npm CLI not found');
const npm=(label,args,opt)=>run(label,process.execPath,[npmCli,...args],opt);
const node=(label,args,opt)=>run(label,process.execPath,args,opt);
function inventory(dir){
 const result=[];
 const walk=d=>{for(const name of readdirSync(d).sort()){
  const f=path.join(d,name),s=lstatSync(f),rel=path.relative(dir,f).split(path.sep).join('/');
  assert.ok(!s.isSymbolicLink(),rel);assert.ok(!forbidden(rel),rel);
  if(s.isDirectory())walk(f);else{assert.ok(s.isFile(),rel);result.push([rel,sha(readFileSync(f))]);}
 }};walk(dir);return result;
}
function pack(label,ignore){
 const out=mkdtempSync(path.join(dir,label+'-'));
 const metadata=JSON.parse(npm(label,['pack','--json','--pack-destination',out,ignore?'--ignore-scripts':'--ignore-scripts=false']));
 assert.equal(metadata.length,1);const p=metadata[0];
 assert.ok(p.files.some(f=>f.path==='dist/src/cli.js'));
 assert.ok(p.files.every(f=>!forbidden(f.path)));
 assert.equal(path.basename(p.filename),p.filename);
 const tar=path.join(out,p.filename),members=run(label+'-tar-members','tar',['-tzf',tar]).split(/\r?\n/).filter(Boolean);
 assert.ok(members.includes('package/dist/src/cli.js'));assert.ok(members.every(f=>!forbidden(f)),'review output in actual tarball');
 assert.deepEqual([...members].sort(),p.files.map(f=>'package/'+f.path).sort(),'actual tar members differ from pack metadata');
 const tarBytes=readFileSync(tar);
 receipt.steps[label].tarSha256=sha(tarBytes);receipt.steps[label].memberCount=members.length;
 // Preserve actual unsigned tarball bytes in the QA receipt artifact, not a release.
 writeFileSync(path.join(receiptDir,label+'.tgz'),tarBytes,{flag:'wx'});save();
}
const runtime=path.join(root,'dist','src'),stale=["recovery-anchored-authority-review.js","recovery-anchored-authority-review.d.ts","recovery-anchored-authority-review.js.map","helper-selection-lifecycle-review.sql","legacy-terminal-cas-review.sql","legacy-terminal-cas-orchestration-review.cjs","legacy-terminal-cas-orchestration.test.cjs","run-legacy-terminal-cas-review.py"].map(n=>path.join(runtime,'security',n));
for(const [folder,stem] of [['agent','windows-scheduled-v6-provider-review'],['security','windows-prelogin-native-drain-review']]){
 for(const ext of ['.js','.d.ts','.js.map'])stale.push(path.join(runtime,folder,stem+ext));
}
assert.equal(stale.length,14);
const injected=new Set();
function inject(f){assert.ok(!existsSync(f),f);writeFileSync(f,'AI08 disposable stale output fixture\n',{flag:'wx'});injected.add(f);}
function remove(f){rmSync(f);injected.delete(f);}
try{
 save();
 const tap=node('fixture',['--test','--test-reporter=tap','--import','tsx','test/release-review-isolation.test.ts']);
 assert.match(tap,/^# pass 3\r?$/m);assert.match(tap,/^# fail 0\r?$/m);assert.match(tap,/^# skipped 0\r?$/m);
 npm('clean-build',['run','build']);
 const clean=inventory(runtime);assert.ok(clean.some(([p])=>p==='cli.js'));assert.ok(clean.some(([p])=>p==='security/recovery-authority-contract.d.ts'));
 receipt.cleanRuntimeSha256=sha(JSON.stringify(clean));receipt.runtimeFiles=clean.length;save();
 node('clean-release-checker',['--import','tsx','scripts/check-release-package.ts']);pack('clean-pack',false);
 for(const f of stale){
  inject(f);const tag=path.basename(f).replaceAll('.','-');
  node('deny-checker-'+tag,['--import','tsx','scripts/check-release-package.ts'],{deny:true,needle:'RELEASE_REVIEW_OUTPUT_FORBIDDEN'});
  const denied=mkdtempSync(path.join(dir,'denied-'));
  npm('deny-prepack-'+tag,['pack','--json','--ignore-scripts=false','--pack-destination',denied],{deny:true,needle:'RELEASE_REVIEW_OUTPUT_FORBIDDEN'});
  assert.deepEqual(readdirSync(denied),[]);remove(f);
 }
 for(const f of stale)inject(f);
 pack('stale-ignore-scripts-pack',true);
 npm('stale-rebuild',['run','build']);
 const rebuilt=inventory(runtime);assert.deepEqual(rebuilt,clean);for(const f of stale){assert.ok(!existsSync(f));injected.delete(f);}
 receipt.rebuiltRuntimeSha256=sha(JSON.stringify(rebuilt));save();
 node('rebuilt-release-checker',['--import','tsx','scripts/check-release-package.ts']);pack('rebuilt-pack',false);
 assert.equal(git('status','--porcelain','--untracked-files=no'),'');
 receipt.result='PASS';save();console.log('AI08_FINAL_RELEASE_ISOLATION PASS; actual clean/stale build and tarball; physical NOT_INFERRED');
}finally{for(const f of injected)rmSync(f,{force:true});rmSync(dir,{recursive:true,force:true});}
