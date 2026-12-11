import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,existsSync,renameSync,linkSync,rmSync,realpathSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {capturePreloginStageObject,removeFailedPreloginStage} from '../../src/agent/windows-prelogin-stage-cleanup.js';

function fixture(t:TestContext){
  const parent=realpathSync.native(mkdtempSync(path.join(os.tmpdir(),'nx-stage-cleanup-')));
  t.after(()=>rmSync(parent,{recursive:true,force:true}));
  const root=path.join(parent,'stage');mkdirSync(root);
  const identity=capturePreloginStageObject(root,true);
  const file=path.join(root,'launch.ps1'),state=path.join(root,'state');
  writeFileSync(file,'inert synthetic fixture',{flag:'wx'});mkdirSync(state);
  const inventory=new Map([
    ['launch.ps1',capturePreloginStageObject(file,false)],
    ['state',capturePreloginStageObject(state,true)],
  ]);
  return {root,file,state,identity,inventory,run:(absent=()=>{},acl=(_file:string)=>{})=>removeFailedPreloginStage(root,identity,inventory,absent,acl)};
}
test('failed staging removes only the exact recorded inert stage with positive absence and ACL readback',t=>{
  const f=fixture(t);let reads=0;
  f.run(()=>{reads++});
  assert.ok(reads>=4);assert.equal(existsSync(f.root),false);
});
test('unacknowledged or ambiguous Scheduler observation preserves all files',t=>{
  const f=fixture(t);
  assert.throws(()=>f.run(()=>{throw Error('PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED')}),/VISIBILITY_UNVERIFIED/);
  assert.equal(readFileSync(f.file,'utf8'),'inert synthetic fixture');assert.ok(existsSync(f.state));
});
test('unexpected ACL, changed bytes, unrecorded partial files and nonempty state are denied before first removal',t=>{
  const f=fixture(t);
  assert.throws(()=>f.run(()=>{},file=>{if(file===f.state)throw Error('ACL_DENIED')}),/ACL_DENIED/);
  assert.ok(existsSync(f.file));
  const partial=path.join(f.root,'agent.json');writeFileSync(partial,'unacknowledged');
  assert.throws(()=>f.run(),/STAGING_NEEDS_MANUAL_RECOVERY/);
  assert.ok(existsSync(partial));rmSync(partial);
  const stateFile=path.join(f.state,'state.db');writeFileSync(stateFile,'unexpected');
  assert.throws(()=>f.run(),/STAGING_NEEDS_MANUAL_RECOVERY/);
  assert.ok(existsSync(f.file));rmSync(stateFile);
  writeFileSync(f.file,'changed');
  assert.throws(()=>f.run(),/STAGING_NEEDS_MANUAL_RECOVERY/);
  assert.equal(readFileSync(f.file,'utf8'),'changed');
});
test('same-byte replacement and hardlink aliases cannot inherit original cleanup ownership',t=>{
  const f=fixture(t),old=path.join(path.dirname(f.root),'old');
  renameSync(f.file,old);writeFileSync(f.file,'inert synthetic fixture');
  assert.throws(()=>f.run(),/STAGING_NEEDS_MANUAL_RECOVERY/);
  assert.ok(existsSync(f.file));rmSync(f.file);renameSync(old,f.file);
  linkSync(f.file,old);
  assert.throws(()=>f.run(),/STAGING_NEEDS_MANUAL_RECOVERY/);
  assert.ok(existsSync(old));assert.ok(existsSync(f.file));
});
test('root replacement with matching names and content is not original creation inventory',t=>{
  const f=fixture(t),old=path.join(path.dirname(f.root),'old-root');
  renameSync(f.root,old);mkdirSync(f.root);writeFileSync(f.file,'inert synthetic fixture');mkdirSync(f.state);
  assert.throws(()=>f.run(),/STAGING_NEEDS_MANUAL_RECOVERY/);
  assert.ok(existsSync(f.file));assert.ok(existsSync(path.join(old,'launch.ps1')));
});
test('late Scheduler uncertainty stops remaining deletions; it cannot become a cleanup success',t=>{
  const f=fixture(t);let observed=0;
  assert.throws(()=>f.run(()=>{if(++observed===4)throw Error('LATE_VISIBILITY_UNKNOWN')}),/LATE_VISIBILITY_UNKNOWN/);
  assert.ok(existsSync(f.root));assert.ok(existsSync(f.state));
});
