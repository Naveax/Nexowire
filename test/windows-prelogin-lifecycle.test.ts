import test from 'node:test';
import ts from 'typescript';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {
  planSystemAgentPrelogin,
  renderSystemAgentPreloginLauncher,
  systemAgentPreloginEnvironment,
  PRELOGIN_AGENT_TASK_VISIBILITY_PS,
  reviewPreloginContainmentTask,
  reviewPreloginInstallRollbackReadback,
  assertPreloginIndependentRecoveryProvider,
} from '../src/agent/windows-prelogin-lifecycle.js';
import {assertWindowsPreloginStartupConfiguration} from '../src/agent/windows-prelogin-bootstrap.js';
import {persistedNativeAgentEnvironment} from '../src/agent/native-agent-lifecycle.js';

const exe='C:\\Program Files\\nodejs\\node.exe';
const cli='C:\\Program Files\\Nexowire\\app\\dist\\src\\cli.js';

test('SYSTEM agent plan uses separate ProgramData root and bundled guardian',()=>{
  const p=planSystemAgentPrelogin(exe,cli);
  assert.equal(p.taskName,'Nexowire Prelogin Agent');
  assert.equal(p.root,'C:\\ProgramData\\Nexowire\\system-agent');
  assert.equal(p.stateRoot,p.root+'\\state');
  assert.equal(p.identityFile,p.root+'\\agent.json');
  assert.equal(p.tokenFile,p.root+'\\agent-token.machine.dpapi.json');
  assert.equal(p.jobHelper,'C:\\Program Files\\Nexowire\\app\\dist\\native\\windows-job-owner.exe');
  assert.throws(()=>planSystemAgentPrelogin('node','src/cli.js'),/ABSOLUTE/);
});

test('staged environment uses independent machine credentials and state',()=>{
  const env=systemAgentPreloginEnvironment();
  assert.equal(env.NEXOWIRE_WINDOWS_PRELOGIN_AGENT,'1');
  assert.equal(env.NEXOWIRE_HUB_WS_URL,'ws://127.0.0.1:43110/agent');
  assert.match(env.NEXOWIRE_AGENT_TOKEN_DPAPI_FILE??'',/system-agent\\agent-token\.machine\.dpapi\.json$/);
  assert.match(env.NEXOWIRE_AGENT_IDENTITY_FILE??'',/system-agent\\agent\.json$/);
  assert.equal(env.NEXOWIRE_PRIVILEGED_BROKER_TOKEN,undefined);
  assert.equal(env.NEXOWIRE_CORE_AUTHORITY_URL,undefined);
  assert.equal(assertWindowsPreloginStartupConfiguration(env,'win32').root,
    'C:\\ProgramData\\Nexowire\\system-agent');
});

test('machine environment stays separate and new staged launcher is inert without authority',()=>{
  const env=persistedNativeAgentEnvironment(systemAgentPreloginEnvironment());
  assert.equal(env.NEXOWIRE_WINDOWS_PRELOGIN_AGENT,'1');
  assert.match(env.NEXOWIRE_AGENT_IDENTITY_FILE??'',/system-agent\\agent\.json$/);
  assert.equal(env.NEXOWIRE_AGENT_TOKEN,undefined);
  const l=renderSystemAgentPreloginLauncher(planSystemAgentPrelogin(exe,cli));
  assert.equal(l.charCodeAt(0),0xFEFF);
  assert.match(l,/# NEXOWIRE_AGENT_TASK_JOB_GUARD_V6\r\n/);
  assert.match(l,/# NEXOWIRE_AGENT_TASK_JOB_STAGE_ONLY\r\n/);
  assert.match(l,/throw 'NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED'/);
  assert.doesNotMatch(l,/NEXOWIRE_AGENT_TASK_JOB_GUARD_V1|windows-job-owner\.exe|node\.exe|--release|--parent|Start-Process|&\s/);
  assert.doesNotMatch(l,/NEXOWIRE_AGENT_TOKEN_DPAPI_FILE|NEXOWIRE_AGENT_IDENTITY_FILE/);
  for(const forbidden of ['NEXOWIRE_CORE_AUTHORITY_URL','NEXOWIRE_PRIVILEGED_BROKER_TOKEN',
    'NEXOWIRE_AGENT_TOKEN_PLATFORM_NAME','NEXOWIRE_ALLOWED_ROOTS'])
    assert.doesNotMatch(l,new RegExp(forbidden));
});

test('stage validates trust and task identity before reading and copying a token',()=>{
  const code=readFileSync(new URL('../src/agent/windows-prelogin-lifecycle.ts',import.meta.url),'utf8');
  const start=code.indexOf('export async function stageSystemAgentPrelogin(');
  const stop=code.indexOf('async function assertSafeStageCleanup(',start);
  const stage=code.slice(start,stop);
  assert.ok(stage.indexOf('ensureRuntime(plan)')>=0);
  assert.ok(stage.indexOf('verifyHelper(plan)')>stage.indexOf('ensureRuntime(plan)'));
  assert.ok(stage.indexOf('if(task.installed)')>stage.indexOf('verifyHelper(plan)'));
  assert.ok(stage.indexOf('readProtectedSecretFile(')>stage.indexOf('if(task.installed)'));
  assert.ok(stage.indexOf('await fs.mkdir(plan.root')>stage.indexOf('readProtectedSecretFile('));
  assert.match(stage,/scope:'local-machine'/);
  assert.match(stage,/hardenWindowsProgramDataAcl\(plan.root\)/);
  assert.match(stage,/hardenWindowsProgramDataAcl\(plan.stateRoot\)/);
});

test('install task requires SYSTEM Hub and installs only its own AtStartup task',()=>{
  const code=readFileSync(new URL('../src/agent/windows-prelogin-lifecycle.ts',import.meta.url),'utf8');
  const s=code.slice(code.indexOf('export async function installStagedSystemAgentPrelogin('),
    code.indexOf('export async function uninstallSystemAgentPrelogin('));
  assert.match(s,/await hubBootLifecycleStatus\(\)/);
  assert.match(s,/PRELOGIN_AGENT_TRUSTED_SYSTEM_HUB_BOOT_REQUIRED/);
  assert.match(s,/PRELOGIN_AGENT_EXISTING_TASK_INSTALL_DENIED/);
  assert.match(s,/New-ScheduledTaskTrigger -AtStartup/);
  assert.match(s,/New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount/);
  assert.match(s,/WINDOWS_NATIVE_AGENT_TASK_SETTINGS/);
  assert.match(s,/Description "\+ps\(attemptMarker\)/);
  assert.match(s,/\$settings\.Enabled=\$false/);
  assert.match(s,/await rollbackOwnDisabledRegistration\(plan,manifest,attemptMarker,original\)/);
  assert.doesNotMatch(s,/await uninstallSystemAgentPrelogin\(\)/);
  assert.doesNotMatch(s,/Register-ScheduledTask[^\n]*-Force/);
});

test('rollback is marker-bound and preserves state for reconciliation',()=>{
  const code=readFileSync(new URL('../src/agent/windows-prelogin-lifecycle.ts',import.meta.url),'utf8');
  const rollback=code.slice(code.indexOf('async function rollbackOwnDisabledRegistration('),
    code.indexOf('export async function installStagedSystemAgentPrelogin('));
  const stop=code.slice(code.indexOf('export async function stopSystemAgentPrelogin('),
    code.indexOf('export async function uninstallSystemAgentPrelogin('));
  const uninstall=code.slice(code.indexOf('export async function uninstallSystemAgentPrelogin('),
    code.indexOf('export async function runSystemAgentPreloginLifecycleCommand('));
  assert.match(rollback,/await assertInertInstallStage/);
  assert.match(rollback,/reviewPreloginInstallRollbackReadback/);
  assert.match(rollback,/Unregister-ScheduledTask/);
  assert.match(rollback,/PRELOGIN_AGENT_UNREGISTER_READBACK_UNVERIFIED/);
  assert.match(stop,/if\(!task\.identityVerified\)/);
  assert.match(stop,/reviewPreloginContainmentTask\(task,manifest\.marker\)/);
  assert.match(stop,/Disable-ScheduledTask/);
  assert.match(stop,/Stop-ScheduledTask/);
  assert.match(stop,/nativeDrainVerified:false/);
  assert.match(stop,/\$wasActive=/);
  assert.ok(stop.indexOf('$wasActive=')<stop.indexOf('Disable-ScheduledTask'));
  assert.match(stop,/PRELOGIN_AGENT_TASK_INSTANCES_UNVERIFIED/);
  assert.match(code,/PRELOGIN_AGENT_TASK_COM_PRINCIPAL_UNVERIFIED/);
  assert.match(code,/PRELOGIN_AGENT_TASK_COM_TRIGGER_UNVERIFIED/);
  assert.match(code,/PRELOGIN_AGENT_TASK_COM_ACTION_UNVERIFIED/);
  assert.match(uninstall,/assertPreloginIndependentRecoveryProvider\(\)/);
  assert.doesNotMatch(stop+uninstall,/Unregister-ScheduledTask|fs\.rm\(|Start-ScheduledTask|Nexowire Native Agent/);
  assert.doesNotMatch(rollback,/fs\.rm\(|Start-ScheduledTask|Enable-ScheduledTask|consumeRelease|releaseLease/);
});

const stageMarker='Nexowire controlled prelogin agent v1 11111111-1111-4111-8111-111111111111';
const attemptMarker=stageMarker+' install-attempt:22222222-2222-4222-8222-222222222222';
const ownDisabled={installed:true,state:'Disabled',identityVerified:true,description:attemptMarker};
const receipt={registered:true,marker:attemptMarker,definitionSha256:'a'.repeat(64),lastRunTimeTicks:'630000000000000000'};

test('local containment denies foreign identity, marker, hidden task and UNKNOWN state',()=>{
  assert.equal(reviewPreloginContainmentTask(ownDisabled,stageMarker),attemptMarker);
  assert.equal(reviewPreloginContainmentTask({...ownDisabled,description:stageMarker},stageMarker),stageMarker);
  assert.equal(reviewPreloginContainmentTask({...ownDisabled,installed:false,state:'not-installed'},stageMarker),null);
  assert.throws(()=>reviewPreloginContainmentTask({...ownDisabled,identityVerified:false},stageMarker),/FOREIGN_TASK/);
  assert.throws(()=>reviewPreloginContainmentTask({...ownDisabled,description:stageMarker+' foreign'},stageMarker),/MARKER_MISMATCH/);
  assert.throws(()=>reviewPreloginContainmentTask({...ownDisabled,installed:false,state:'access-denied'},stageMarker),/VISIBILITY_UNVERIFIED/);
  assert.throws(()=>reviewPreloginContainmentTask({...ownDisabled,state:'Unknown'},stageMarker),/STATE_UNKNOWN/);
  assert.throws(()=>reviewPreloginContainmentTask({...ownDisabled,state:'PENDING'},stageMarker),/STATE_UNKNOWN/);
});

test('same-attempt rollback requires disabled exact acknowledged registration and unchanged readback',()=>{
  assert.doesNotThrow(()=>reviewPreloginInstallRollbackReadback(ownDisabled,stageMarker,attemptMarker,receipt,{...receipt}));
  assert.throws(()=>reviewPreloginInstallRollbackReadback({...ownDisabled,state:'Running'},stageMarker,attemptMarker,receipt,receipt),/ROLLBACK_IDENTITY/);
  assert.throws(()=>reviewPreloginInstallRollbackReadback({...ownDisabled,state:'Queued'},stageMarker,attemptMarker,receipt,receipt),/ROLLBACK_IDENTITY/);
  assert.throws(()=>reviewPreloginInstallRollbackReadback({...ownDisabled,description:stageMarker+' install-attempt:33333333-3333-4333-8333-333333333333'},stageMarker,attemptMarker,receipt,receipt),/ROLLBACK_IDENTITY/);
  assert.throws(()=>reviewPreloginInstallRollbackReadback({...ownDisabled,description:stageMarker},stageMarker,attemptMarker,receipt,receipt),/ROLLBACK_IDENTITY/);
  assert.throws(()=>reviewPreloginInstallRollbackReadback(ownDisabled,stageMarker,attemptMarker,undefined,receipt),/READBACK_UNKNOWN/);
  assert.throws(()=>reviewPreloginInstallRollbackReadback(ownDisabled,stageMarker,attemptMarker,receipt,undefined),/READBACK_UNKNOWN/);
  assert.throws(()=>reviewPreloginInstallRollbackReadback(ownDisabled,stageMarker,attemptMarker,receipt,{...receipt,definitionSha256:'b'.repeat(64)}),/READBACK_CHANGED/);
  assert.throws(()=>reviewPreloginInstallRollbackReadback(ownDisabled,stageMarker,attemptMarker,receipt,{...receipt,lastRunTimeTicks:'630000000000000001'}),/READBACK_CHANGED/);
});

test('missing independent provider never grants existing-task uninstall or lease release',()=>{
  assert.throws(()=>assertPreloginIndependentRecoveryProvider(),/INDEPENDENT_RECOVERY_PROVIDER_REQUIRED/);
  const code=readFileSync(new URL('../src/agent/windows-prelogin-lifecycle.ts',import.meta.url),'utf8');
  const install=code.slice(code.indexOf('export async function installStagedSystemAgentPrelogin('),
    code.indexOf('export async function stopSystemAgentPrelogin('));
  assert.match(install,/assertScheduledAgentJobMigrationAdmission\(\)/);
  assert.ok(install.indexOf('assertScheduledAgentJobMigrationAdmission()')<install.indexOf('taskShell('));
  assert.match(install,/if\(!original\)[\s\S]*?PRELOGIN_AGENT_TASK_INSTALL_STATE_UNKNOWN/);
  assert.doesNotMatch(install,/Enable-ScheduledTask|Start-ScheduledTask/);
  const uninstall=code.slice(code.indexOf('export async function uninstallSystemAgentPrelogin('),
    code.indexOf('export async function runSystemAgentPreloginLifecycleCommand('));
  assert.doesNotMatch(uninstall,/taskShell\(|rollbackOwnDisabledRegistration|consumeRelease|releaseLease/);
});

test('CLI routes prelogin lifecycle separately from interactive Agent',()=>{
  const cliSource=readFileSync(new URL('../src/cli.ts',import.meta.url),'utf8');
  for(const name of ['prelogin-status','prelogin-stage','prelogin-install','prelogin-stop','prelogin-uninstall'])
    assert.ok(cliSource.includes("action === '"+name+"'"));
  assert.match(cliSource,/runSystemAgentPreloginLifecycleCommand\(process\.argv\.slice\(3\)\)/);
  assert.match(cliSource,/runNativeAgentLifecycleCommand\(\s*process\.argv\.slice\(3\),?\s*\)/);
});

test('task shell is fixed Windows PowerShell with bounded noninteractive execution',()=>{
  const source=readFileSync(new URL('../src/agent/windows-prelogin-lifecycle.ts',import.meta.url),'utf8');
  const ast=ts.createSourceFile('windows-prelogin-lifecycle.ts',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
  const functions=ast.statements.filter((node):node is ts.FunctionDeclaration=>ts.isFunctionDeclaration(node)&&node.name?.text==='taskShell');
  assert.equal(functions.length,1);
  const body=functions[0]?.body;
  assert.ok(body,'taskShell must have a function body');
  const shell=body.getText(ast);
  assert.match(source,/const SYSTEM32='C:\\\\Windows\\\\System32';/);
  assert.match(source,/const POWERSHELL=SYSTEM32\+'\\\\WindowsPowerShell\\\\v1\.0\\\\powershell\.exe';/);
  assert.match(shell,/spawnSync\(POWERSHELL/);
  assert.match(shell,/NonInteractive/);
  assert.match(shell,/EncodedCommand/);
  assert.match(shell,/shell:false/);
  assert.match(shell,/timeout:30_000/);
  assert.match(shell,/maxBuffer:256\*1024/);
  assert.match(shell,/stdio:\['ignore','pipe','pipe'\]/);
  assert.match(shell,/PSModulePath:/);
  assert.doesNotMatch(shell,/\bexecSync\(|Start-Process|UseShellExecute/);
});

test('SYSTEM prelogin status and mutations require independent COM task absence',()=>{
  const source=readFileSync(new URL('../src/agent/windows-prelogin-lifecycle.ts',import.meta.url),'utf8');
  assert.match(source,/export const PRELOGIN_AGENT_TASK_VISIBILITY_PS/);
  assert.match(source,/Resolve-PreloginTaskVisibility/);
  assert.match(source,/PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED/);
  assert.match(source,/PRELOGIN_AGENT_UNREGISTER_READBACK_UNVERIFIED/);
  assert.match(source,/if\(task.state!=='not-installed'\)/);
  assert.match(source,/if\(before.state!=='not-installed'\)/);
  const register=source.indexOf('"Register-ScheduledTask -TaskPath');
  const comRecheck=source.lastIndexOf('Read-PreloginTaskVisibility',register);
  assert.ok(comRecheck>0&&comRecheck<register,'independent COM recheck before registration');
  assert.doesNotMatch(source,/if\(created&&!queryTaskState\(\)\.installed\)/);
});

test('SYSTEM prelogin COM lookup distinguishes true absence from hidden and inaccessible tasks',{
  skip:process.platform!=='win32',
},()=>{
  const ps=[
    "$ErrorActionPreference='Stop'",
    "$ProgressPreference='SilentlyContinue'",
    PRELOGIN_AGENT_TASK_VISIBILITY_PS,
    "$name='Nexowire Prelogin Agent'",
    "foreach($mode in @('absent','denied','present','null','fault','invalid-name')){",
    " $script:mode=$mode",
    " $lookup={param($n)",
    "  if($script:mode -eq 'absent' -or $script:mode -eq 'invalid-name'){throw ([Runtime.InteropServices.COMException]::new('not found',-2147024894))}",
    "  if($script:mode -eq 'denied'){throw ([Runtime.InteropServices.COMException]::new('denied',-2147024891))}",
    "  if($script:mode -eq 'present'){return [pscustomobject]@{Name=$n}}",
    "  if($script:mode -eq 'null'){return $null}",
    "  throw 'SYNTHETIC_COM_FAILURE'",
    " }",
    " $checked=if($mode -eq 'invalid-name'){'Nexowire Hub Boot'}else{$name}",
    " $result='PASS'",
    " try{$result=Resolve-PreloginTaskVisibility $lookup $checked}catch{$result=$_.Exception.Message}",
    " [pscustomobject]@{mode=$mode;result=$result}|ConvertTo-Json -Compress",
    "}",
  ].join('\r\n');
  const r=spawnSync('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',[
    '-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',
    Buffer.from(ps,'utf16le').toString('base64'),
  ],{encoding:'utf8',windowsHide:true,timeout:15000,maxBuffer:128*1024});
  assert.equal(r.status,0,r.stderr);
  const values=r.stdout.trim().split(/\r?\n/).filter(Boolean).map(v=>JSON.parse(v) as {
    mode:string;result:string;
  });
  const expected:Record<string,string>={
    absent:'not-installed',
    denied:'access-denied',
    present:'identity-unverified',
    null:'visibility-unverified',
    fault:'visibility-unverified',
    'invalid-name':'PRELOGIN_AGENT_TASK_NAME_UNTRUSTED',
  };
  assert.equal(values.length,Object.keys(expected).length);
  for(const v of values)assert.equal(v.result,expected[v.mode],v.mode);
});

test('CI executes prelogin lifecycle tests on actual Windows Node 22 and 24',()=>{
  const workflow=readFileSync(new URL('../.github/workflows/ci.yml',import.meta.url),'utf8');
  const win=workflow.slice(workflow.indexOf('  connection-v2-negative-windows:'),
    workflow.indexOf('  connection-v2-native-git-dag:'));
  assert.match(win,/node-version: \[22, 24\]/);
  assert.match(win,/test\/windows-prelogin-lifecycle\.test\.ts/);
});
