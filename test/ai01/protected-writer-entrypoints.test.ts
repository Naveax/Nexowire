import assert from 'node:assert/strict';
import {test} from 'node:test';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {runNativeAgent} from '../../src/agent/native-agent.js';
import {stageSystemAgentPrelogin,installStagedSystemAgentPrelogin} from '../../src/agent/windows-prelogin-lifecycle.js';
import {assertScheduledAgentJobMigrationAdmission} from '../../src/agent/windows-job-owner.js';
import {buildHubBootLauncher} from '../../src/hub/hub-boot-lifecycle.js';
import {createRuntime} from '../../src/runtime.js';
import {applyLatestLiveUpdate} from '../../src/update/live-update.js';
import {assertOnlineMachineCutoverAdmission,assertNewSystemHubCutoverAdmission} from '../../src/security/windows-machine-startup-admission.js';
import {requireWindowsProtectedWriterAdmission,WINDOWS_PROTECTED_WRITER_ROLES} from '../../src/security/windows-protected-writer-admission.js';
import type {NexowireConfig} from '../../src/config.js';

assert.equal(process.platform,'win32','Windows hosted acceptance required');
test('native and prelogin direct runtime deny before any identity or journal I/O',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx-entry-'));
  try{
    const identity=path.join(dir,'identity.json');
    const env={NEXOWIRE_AGENT_IDENTITY_FILE:identity,NEXOWIRE_AGENT_REQUIRE_ATOMIC_EFFECT_ADMISSION:'0',
      NEXOWIRE_PROTECTED_WRITER_AUTHORITY:'1',NEXOWIRE_AGENT_TOKEN:'forged'};
    await assert.rejects(runNativeAgent(env),/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: NATIVE_AGENT/);
    await assert.rejects(runNativeAgent({...env,NEXOWIRE_WINDOWS_PRELOGIN_AGENT:'1'}),/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: PRELOGIN_AGENT/);
    assert.deepEqual(await fs.readdir(dir),[]);
    console.log('NX_SUPERVISOR_ENTRY native_and_prelogin_direct_before_write PASS');
  }finally{await fs.rm(dir,{recursive:true,force:true})}
});
test('prelogin stage and install cannot bypass migration or shared admission',async()=>{
  await assert.rejects(stageSystemAgentPrelogin(),/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: PRELOGIN_AGENT/);
  await assert.rejects(installStagedSystemAgentPrelogin(),/NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED/);
  console.log('NX_SUPERVISOR_ENTRY prelogin_stage_and_install_denied PASS');
});
test('SYSTEM Hub boot launcher and direct mutable runtime have mandatory guard',async()=>{
  const root=String.raw`C:\ProgramData\Nexowire\hub-boot`;
  const state=String.raw`C:\ProgramData\Nexowire\hub-state`;
  const launcher=buildHubBootLauncher({
    env:{NEXOWIRE_STATE_DIR:state,NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_DPAPI_FILE:root+'\\control-plane-service-token.machine.dpapi.json'},
    executable:'C:\\Windows\\System32\\cmd.exe',args:['/c','exit','0'],pidFile:root+'\\hub.pid',
  });
  const guard=launcher.indexOf("throw 'WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: SYSTEM_HUB'");
  assert.ok(guard>=0&&guard<launcher.indexOf('Remove-Item -LiteralPath $pidFile')&&guard<launcher.indexOf('Start-Process -FilePath'));
  await assert.rejects(createRuntime({stateDir:state} as NexowireConfig),/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: SYSTEM_HUB/);
  assert.throws(assertNewSystemHubCutoverAdmission,/AI04_SIGNED_SQLITE_RECOVERY_AUTHORITY_REQUIRED/);
  console.log('NX_SUPERVISOR_ENTRY system_hub_direct_and_launcher_order PASS');
});
test('manual Windows runtime and update entry deny before mutable state',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx-manual-'));
  try{
    await assert.rejects(createRuntime({stateDir:dir} as NexowireConfig),/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: MANUAL/);
    await assert.rejects(applyLatestLiveUpdate(),/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: MANUAL/);
    assert.throws(assertOnlineMachineCutoverAdmission,/MACHINE_UPDATE_CANONICAL_STARTUP_AUTHORITY_REQUIRED/);
    assert.deepEqual(await fs.readdir(dir),[]);
    console.log('NX_SUPERVISOR_ENTRY manual_runtime_update_denied PASS');
  }finally{await fs.rm(dir,{recursive:true,force:true})}
});
test('old scheduler forward and release marker cannot launch actual native helper',async()=>{
  assert.throws(()=>assertScheduledAgentJobMigrationAdmission(),/NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED/);
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx-sched-denial-'));
  try{
    const status=path.join(dir,'assigned'),release=path.join(dir,'verified'),effect=path.join(dir,'effect');
    // A marker cannot make a legacy scheduler operation effect-authorized.
    for(const supplied of [false,true]){
      if(supplied)await fs.writeFile(release,'verified');
      const result=spawnSync(process.env.NX_AI01_JOB_EXE!,['--status',status,'--cwd','-','--parent',
        String(process.pid),'--release',release,'--','C:\\Windows\\System32\\cmd.exe','/d','/c','echo denied>"'+effect+'"'],
        {encoding:'utf8',timeout:5000,windowsHide:true});
      assert.equal(result.status,64,JSON.stringify(result));
      assert.match(result.stderr,/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: SCHEDULER_FORWARD\/SCHEDULER_RELEASE/);
      await assert.rejects(fs.stat(status),{code:'ENOENT'});
      await assert.rejects(fs.stat(effect),{code:'ENOENT'});
    }
    console.log('NX_SUPERVISOR_ENTRY scheduler_forward_and_release_actual_native_denied PASS');
  }finally{await fs.rm(dir,{recursive:true,force:true})}
});
test('shared admission has no grant path for six roles or forged flags',()=>{
  const prior=process.env.NEXOWIRE_PROTECTED_WRITER_AUTHORITY;
  try{
    process.env.NEXOWIRE_PROTECTED_WRITER_AUTHORITY='1';
    for(const role of WINDOWS_PROTECTED_WRITER_ROLES)assert.throws(
      ()=>requireWindowsProtectedWriterAdmission(role),new RegExp('WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: '+role));
    console.log('NX_SUPERVISOR_ENTRY six_roles_no_env_grant PASS');
  }finally{if(prior===undefined)delete process.env.NEXOWIRE_PROTECTED_WRITER_AUTHORITY;else process.env.NEXOWIRE_PROTECTED_WRITER_AUTHORITY=prior}
});
