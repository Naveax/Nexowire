import assert from 'node:assert/strict';
import {test} from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {buildHubLauncher,installHubLifecycle,startHubLifecycle,restartHubLifecycle,uninstallHubLifecycle} from '../../src/hub/hub-lifecycle.js';
import {buildNativeAgentLauncher} from '../../src/agent/native-agent-lifecycle.js';

assert.equal(process.platform,'win32');
test('actual manual Hub lifecycle mutations deny before task or launcher modification',async()=>{
  // Do not invoke STOP or installed task commands in hosted acceptance.
  // The mutation guards run before scheduler access and mutable file I/O.
  for(const fn of [installHubLifecycle,startHubLifecycle,restartHubLifecycle,uninstallHubLifecycle])
    await assert.rejects(fn(),/WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: MANUAL/);
  console.log('NX_SUPERVISOR_EXTRA actual_manual_hub_install_start_restart_uninstall_denied PASS');
});
test('generated manual Hub and native Agent launchers deny before process creation',async()=>{
  const work=await fs.mkdtemp(path.join(os.tmpdir(),'nx-launcher-admission-'));
  try{
    const marker=path.join(work,'effect.txt');
    // If any gate regresses, the only possible child is a disposable
    // script that creates a marker in this private hosted test directory.
    const child=path.join(work,'marker.cjs');
    await fs.writeFile(child,'require("node:fs").writeFileSync('+JSON.stringify(marker)+',"unexpected");\n');
    const options={env:{},execPath:process.execPath,execArgv:[],cliEntrypoint:child};
    const native=buildNativeAgentLauncher({...options,platform:'win32'});
    const hub=buildHubLauncher(options);
    for(const [role,launcher] of [['NATIVE_AGENT',native],['MANUAL',hub]] as const){
      const guard=launcher.indexOf("throw 'WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: "+role+"'");
      assert.ok(guard>=0&&guard<launcher.lastIndexOf('& '));
      const script=path.join(work,role+'.ps1');await fs.writeFile(script,launcher);
      const result=spawnSync('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
        ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script],
        {encoding:'utf8',timeout:15000,windowsHide:true});
      assert.notEqual(result.status,0);assert.match(result.stderr,new RegExp('WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: '+role));
      await assert.rejects(fs.stat(marker),{code:'ENOENT'});
    }
    console.log('NX_SUPERVISOR_EXTRA actual_both_launchers_deny_before_sentinel_child PASS');
  }finally{await fs.rm(work,{recursive:true,force:true})}
});
