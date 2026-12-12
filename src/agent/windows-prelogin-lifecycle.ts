import {randomUUID,createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {promises as fs} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {WINDOWS_NATIVE_AGENT_TASK_SETTINGS} from './native-agent-lifecycle.js';
import {reviewScheduledAgentV6Evidence,reviewScheduledAgentV6ForwardEvidence,type ScheduledAgentV6ReviewInput,type ScheduledAgentV6ForwardReviewInput,type ScheduledAgentV6Binding} from './windows-scheduled-v6-evidence.js';
import {assertScheduledAgentJobMigrationAdmission,verifyWindowsJobHelperBinary,assertSameWindowsJobHelperIdentity} from './windows-job-owner.js';
import {isWindowsProcessElevated} from './privileged-broker.js';
import {hubBootLifecycleStatus} from '../hub/hub-boot-lifecycle.js';
import {assertNoPrivilegedNodeStartupFlags,assertWindowsPrivilegedRuntimeTrusted,validatePrivilegedRuntimePaths} from '../security/windows-privileged-runtime-trust.js';
import {hardenWindowsProgramDataAcl,verifyWindowsPrivateAcl} from '../security/windows-programdata-acl.js';
import {capturePreloginStageObject} from './windows-prelogin-stage-cleanup.js';
import {inspectProtectedSecretFile,readProtectedSecretFile,writeProtectedSecretFile} from '../security/protected-secret-files.js';
import {
  WINDOWS_PRELOGIN_AGENT_ROOT,WINDOWS_PRELOGIN_AGENT_STATE_ROOT,
  WINDOWS_PRELOGIN_AGENT_PATHS,assertWindowsPreloginStartupConfiguration,
  createWindowsPreloginAgentIdentity,parseWindowsPreloginAgentIdentity,
  preloginHandoffTaskObservation,
} from './windows-prelogin-bootstrap.js';

const TASK='Nexowire Prelogin Agent';
const HUB_TASK='Nexowire Hub Boot';
const SYSTEM32='C:\\Windows\\System32';
const POWERSHELL=SYSTEM32+'\\WindowsPowerShell\\v1.0\\powershell.exe';
const MARKER_PREFIX='Nexowire controlled prelogin agent v1 ';
const LAUNCHER=WINDOWS_PRELOGIN_AGENT_ROOT+'\\launch.ps1';
const LAUNCH_ARGS='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+LAUNCHER+'"';
const FILES=new Set(['launch.ps1','agent.json','agent-token.machine.dpapi.json','installation.json','state']);
const TOKEN_SOURCE=path.win32.join(os.homedir(),'.nexowire','secrets','agent-bearer-token.dpapi.json');

export interface SystemAgentPreloginPlan {
  taskName:string;root:string;stateRoot:string;launcher:string;
  manifest:string;tokenFile:string;identityFile:string;
  executable:string;cliEntrypoint:string;jobHelper:string;
}
export interface SystemAgentPreloginStatus {
  staged:boolean;installed:boolean;taskState:string;
  taskIdentityVerified:boolean;hubBootInstalled:boolean;
  markerPresent:boolean;machineIdentityFormatValid:boolean;
  ownerAgentTaskState:string;
  /** Task observation only; does NOT assert that either socket reached the Hub. */
  handoffTaskObservation:ReturnType<typeof preloginHandoffTaskObservation>;
  readyForPhysicalReboot:false;
  schedulerContainment?:'DISABLED_NO_SCHEDULER_INSTANCES';
  nativeDrainVerified?:false;
}

export function planSystemAgentPrelogin(
  executable:string,cliEntrypoint:string,
):SystemAgentPreloginPlan{
  if(!path.win32.isAbsolute(executable)||!path.win32.isAbsolute(cliEntrypoint))
    throw new Error('PRELOGIN_AGENT_ABSOLUTE_RUNTIME_PATH_REQUIRED');
  const helper=path.win32.resolve(path.win32.dirname(cliEntrypoint),'..','native','windows-job-owner.exe');
  return {
    taskName:TASK,root:WINDOWS_PRELOGIN_AGENT_ROOT,
    stateRoot:WINDOWS_PRELOGIN_AGENT_STATE_ROOT,
    launcher:path.win32.join(WINDOWS_PRELOGIN_AGENT_ROOT,'launch.ps1'),
    manifest:path.win32.join(WINDOWS_PRELOGIN_AGENT_ROOT,'installation.json'),
    identityFile:WINDOWS_PRELOGIN_AGENT_PATHS.NEXOWIRE_AGENT_IDENTITY_FILE,
    tokenFile:WINDOWS_PRELOGIN_AGENT_PATHS.NEXOWIRE_AGENT_TOKEN_DPAPI_FILE,
    executable,cliEntrypoint,jobHelper:helper,
  };
}

export function systemAgentPreloginEnvironment():NodeJS.ProcessEnv{
  const env:NodeJS.ProcessEnv={
    ...WINDOWS_PRELOGIN_AGENT_PATHS,
    NEXOWIRE_WINDOWS_PRELOGIN_AGENT:'1',
    NEXOWIRE_HUB_WS_URL:'ws://127.0.0.1:43110/agent',
    NEXOWIRE_DEVICE_NAME:os.hostname()+' (prelogin)',
  };
  assertWindowsPreloginStartupConfiguration(env,'win32');
  return env;
}

export function renderSystemAgentPreloginLauncher(plan:SystemAgentPreloginPlan):string{
  if(plan.taskName!==TASK||plan.launcher!==LAUNCHER)
    throw Error('PRELOGIN_AGENT_V6_PLAN_IDENTITY_MISMATCH');
  // A new stage is not an installed protected supervisor. Never emit an
  // executable NWJOB3 fallback, even if an older helper is still on disk.
  // Do not read credentials or invoke a child from this staging artifact.
  return '\uFEFF'+[
    "$ErrorActionPreference='Stop'",
    '# NEXOWIRE_AGENT_TASK_JOB_GUARD_V6',
    '# NEXOWIRE_AGENT_TASK_JOB_STAGE_ONLY',
    "throw 'NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED'",
    '',
  ].join('\r\n');
}

/** Read-only candidate identity check for an independently reviewed prelogin
 * launcher and helper. Expected hashes must come from outside the installed
 * stage, not installation.json or the adjacent helper .sha256 alone.
 * This does not authenticate that external source, establish a protected
 * loader/ACL, provide a release handshake, or grant scheduler activation. */
export async function reviewSystemAgentV6InstalledIdentity(
  plan:SystemAgentPreloginPlan,
  expected:Readonly<{launcherSha256:string;helperSha256:string}>,
):Promise<{launcherSha256:string;helperSha256:string;launcherIdentity:string;
  helperIdentity:string;activationAuthorized:false;releaseAuthorized:false}>{
  if(process.platform!=='win32')throw Error('PRELOGIN_AGENT_WINDOWS_ONLY');
  if(!/^[a-f0-9]{64}$/.test(expected.launcherSha256)||!/^[a-f0-9]{64}$/.test(expected.helperSha256))
    throw Error('PRELOGIN_AGENT_V6_EXPECTED_IDENTITY_REQUIRED');
  const canonical=planSystemAgentPrelogin(plan.executable,plan.cliEntrypoint);
  if(plan.launcher!==canonical.launcher||plan.jobHelper!==canonical.jobHelper||
     plan.root!==canonical.root||plan.stateRoot!==canonical.stateRoot||
     plan.taskName!==canonical.taskName)
    throw Error('PRELOGIN_AGENT_V6_PLAN_IDENTITY_MISMATCH');
  // Reuse the existing static protected runtime path policy; it does not
  // execute a probe or imply an ACL / publisher acceptance.
  validatePrivilegedRuntimePaths({executable:plan.executable,cliEntrypoint:plan.cliEntrypoint});
  const stamp=(s:import('node:fs').BigIntStats)=>[s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join(':');
  const inspectLauncher=async()=>{
    const before=await fs.lstat(plan.launcher,{bigint:true});
    if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n||
       before.size<1n||before.size>1048576n||
       path.win32.normalize(await fs.realpath(plan.launcher)).toLowerCase()!==plan.launcher.toLowerCase())
      throw Error('PRELOGIN_AGENT_V6_LAUNCHER_UNTRUSTED');
    const handle=await fs.open(plan.launcher,'r');
    try{
      const held=await handle.stat({bigint:true});
      if(!held.isFile()||held.nlink!==1n||stamp(held)!==stamp(before))
        throw Error('PRELOGIN_AGENT_V6_LAUNCHER_CHANGED');
      const bytes=await handle.readFile();
      const digest=createHash('sha256').update(bytes).digest('hex');
      const after=await fs.lstat(plan.launcher,{bigint:true});
      if(stamp(await handle.stat({bigint:true}))!==stamp(held)||
         !after.isFile()||after.isSymbolicLink()||after.nlink!==1n||stamp(after)!==stamp(held))
        throw Error('PRELOGIN_AGENT_V6_LAUNCHER_CHANGED');
      if(digest!==expected.launcherSha256)
        throw Error('PRELOGIN_AGENT_V6_LAUNCHER_HASH_MISMATCH');
      const script=bytes.toString('utf8');
      if(script.includes('# NEXOWIRE_AGENT_TASK_JOB_GUARD_V1')||
         script.includes('# NEXOWIRE_AGENT_TASK_JOB_STAGE_ONLY')||
         !/^# NEXOWIRE_AGENT_TASK_JOB_GUARD_V6\r?$/m.test(script))
        throw Error('PRELOGIN_AGENT_V6_LAUNCHER_PROTOCOL_REQUIRED');
      return {digest,signature:stamp(held)};
    }finally{await handle.close();}
  };
  const launcher=await inspectLauncher();
  const helper=await verifyWindowsJobHelperBinary(plan.jobHelper);
  if(helper.digest!==expected.helperSha256)
    throw Error('PRELOGIN_AGENT_V6_HELPER_HASH_MISMATCH');
  assertSameWindowsJobHelperIdentity(helper,await verifyWindowsJobHelperBinary(plan.jobHelper));
  const latest=await inspectLauncher();
  if(latest.digest!==launcher.digest||latest.signature!==launcher.signature)
    throw Error('PRELOGIN_AGENT_V6_LAUNCHER_CHANGED');
  return {launcherSha256:launcher.digest,helperSha256:helper.digest,
    launcherIdentity:launcher.signature,helperIdentity:helper.signature,
    activationAuthorized:false,releaseAuthorized:false};
}

/** Read-only installed binding shared by the two supervisor phases.
 * Use the immutable, parsed signed binding, never a mutable input after await. */
async function reviewPreloginSignedInstalledBinding(
  plan:SystemAgentPreloginPlan,binding:Readonly<ScheduledAgentV6Binding>,
){
  if(binding.taskName!==plan.taskName||binding.sessionId!==0||
     binding.principalSid!=='S-1-5-18')
    throw Error('PRELOGIN_AGENT_V6_TASK_BINDING_MISMATCH');
  // The existing stage ACL/manifest read is local evidence only. Check
  // every plan field before reading any supplied path. Reuse the existing
  // signed launcher/helper and exact COM XML readback at both boundaries.
  const canonical=planSystemAgentPrelogin(plan.executable,plan.cliEntrypoint);
  if((Object.keys(canonical) as (keyof SystemAgentPreloginPlan)[]).some(k=>plan[k]!==canonical[k]))
    throw Error('PRELOGIN_AGENT_V6_PLAN_IDENTITY_MISMATCH');
  const stage=await assertOwnedStage(plan);
  if(stage.runtimeSha256!==binding.launcherSha256)
    throw Error('PRELOGIN_AGENT_V6_INSTALLED_IDENTITY_MISMATCH');
  const before=reviewSystemAgentV6TaskDefinition(stage.marker,binding.taskDefinitionSha256);
  const installed=await reviewSystemAgentV6InstalledIdentity(plan,{
    launcherSha256:binding.launcherSha256,helperSha256:binding.helperSha256,
  });
  const current=await assertOwnedStage(plan);
  const after=reviewSystemAgentV6TaskDefinition(current.marker,binding.taskDefinitionSha256);
  if(installed.launcherIdentity!==binding.launcherIdentity||
     installed.helperIdentity!==binding.helperIdentity||
     current.marker!==stage.marker||current.runtimeSha256!==stage.runtimeSha256||
     before.marker!==after.marker||before.lastRunTimeTicks!==after.lastRunTimeTicks||
     before.taskState!==after.taskState)
    throw Error('PRELOGIN_AGENT_V6_INSTALLED_IDENTITY_MISMATCH');
  return Object.freeze({...installed,taskDefinition:after});
}

/** Forward review before any native process creation. Not activation. */
export async function reviewSystemAgentV6ForwardEvidence(
  plan:SystemAgentPreloginPlan,input:ScheduledAgentV6ForwardReviewInput,
){
  const evidence=reviewScheduledAgentV6ForwardEvidence(input);
  const installed=await reviewPreloginSignedInstalledBinding({...plan},evidence.verifiedBinding);
  return {...evidence,installed,activationAuthorized:false as const,releaseAuthorized:false as const};
}

/** Release review of exact suspended assignment; no native effect or grant. */
export async function reviewSystemAgentV6ReleaseEvidence(
  plan:SystemAgentPreloginPlan,input:ScheduledAgentV6ReviewInput,
){
  const evidence=reviewScheduledAgentV6Evidence(input);
  const installed=await reviewPreloginSignedInstalledBinding({...plan},evidence.verifiedBinding);
  return {...evidence,installed,activationAuthorized:false as const,releaseAuthorized:false as const};
}

function assertWindowsElevation():void{
  if(process.platform!=='win32')throw new Error('PRELOGIN_AGENT_WINDOWS_ONLY');
  if(!isWindowsProcessElevated())throw new Error('PRELOGIN_AGENT_ELEVATION_REQUIRED');
}

function ps(value:string):string {
  return "'"+value.replaceAll("'","''")+"'";
}

// Only closed diagnostic tokens escape the child. No raw stderr, command,
// XML, task description, path, token or inherited environment is logged.
const TASK_READBACK_STAGES=new Set([
  'SHELL_ENTER','CIM_PRELOGIN_BEGIN','CIM_PRELOGIN_END','CIM_HUB_BEGIN','CIM_HUB_END',
  'CIM_OWNER_BEGIN','CIM_OWNER_END','CIM_OWNED_BEGIN','CIM_OWNED_END',
  'COM_CREATE_BEGIN','COM_CREATE_END','COM_CONNECT_BEGIN','COM_CONNECT_END',
  'COM_PROGID_BEGIN','COM_PROGID_END','COM_ACTIVATOR_BEGIN','COM_ACTIVATOR_END','UTILITY_IMPORT_BEGIN','UTILITY_IMPORT_END','JSON_BEGIN','JSON_END',
  'COM_FOLDER_BEGIN','COM_FOLDER_END','COM_LOOKUP_BEGIN','COM_LOOKUP_END',
  'COM_DEFINITION_BEGIN','COM_DEFINITION_END','COM_XML_BEGIN','COM_XML_END',
  'COM_HISTORY_BEGIN','COM_HISTORY_END','SHELL_DONE',
]);
type TaskStageTiming=Readonly<{stage:string;elapsedMs:number}>;
type TaskShellDiagnostics=Readonly<{spawn:string;exit:string;signal:string;stderrBytes:number;
  elapsedMs:number;stages:readonly TaskStageTiming[];stderrOther:'redacted'}>;
const TASK_READBACK_DENIALS=new Set([
  'PRELOGIN_AGENT_TASK_MARKER_MISMATCH','PRELOGIN_AGENT_V6_TASK_DEFINITION_ABSENT',
  'PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED','PRELOGIN_AGENT_FOREIGN_PRINCIPAL',
  'PRELOGIN_AGENT_FOREIGN_LOGON_TYPE','PRELOGIN_AGENT_FOREIGN_TRIGGER','PRELOGIN_AGENT_FOREIGN_ACTION',
  'PRELOGIN_AGENT_TASK_STATE_UNKNOWN','PRELOGIN_AGENT_TASK_COM_IDENTITY_UNVERIFIED',
  'PRELOGIN_AGENT_TASK_COM_PRINCIPAL_UNVERIFIED','PRELOGIN_AGENT_TASK_COM_TRIGGER_UNVERIFIED',
  'PRELOGIN_AGENT_TASK_COM_ACTION_UNVERIFIED','PRELOGIN_AGENT_TASK_DEFINITION_UNVERIFIED',
  'PRELOGIN_AGENT_TASK_HISTORY_UNVERIFIED',
]);
function taskStage(stage:string):string{
  if(!TASK_READBACK_STAGES.has(stage))throw Error('PRELOGIN_AGENT_DIAGNOSTIC_STAGE_INVALID');
  return "[Console]::Error.WriteLine(('NX_TASK_STAGE:"+stage+":{0}' -f $nxTaskClock.ElapsedMilliseconds))";
}
function taskShell(script:string,diagnostics?:TaskShellDiagnostics[]):unknown{
  const started=process.hrtime.bigint();
  const encoded=Buffer.from(["$nxTaskClock=[Diagnostics.Stopwatch]::StartNew()",taskStage('SHELL_ENTER'),script,taskStage('SHELL_DONE')].join('\n'),'utf16le').toString('base64');
  const result=spawnSync(POWERSHELL,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',encoded],{
    cwd:SYSTEM32,windowsHide:true,shell:false,timeout:30_000,
    encoding:'utf8',maxBuffer:256*1024,stdio:['ignore','pipe','pipe'],
    env:{
      SystemRoot:'C:\\Windows',windir:'C:\\Windows',
      ComSpec:SYSTEM32+'\\cmd.exe',
      PATH:SYSTEM32+';C:\\Windows',
      PSModulePath:'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules',
    },
  });
  const stderr=result.stderr??'';
  const stages=Object.freeze(stderr.split(/\r?\n/).flatMap(line=>{
    const m=/^NX_TASK_STAGE:([A-Z_]+)(?::([0-9]{1,5}))?$/.exec(line);
    return m&&TASK_READBACK_STAGES.has(m[1]!)&&m[2]!==undefined?
      [Object.freeze({stage:m[1]!,elapsedMs:Number(m[2])})]:[];
  }).slice(-64));
  const rawCode=(result.error as NodeJS.ErrnoException|undefined)?.code;
  const code=rawCode===undefined?'none':/^(ETIMEDOUT|ENOBUFS|ENOENT|EACCES|EPERM|EINVAL|EIO|UNKNOWN)$/.test(rawCode)?rawCode:'other';
  const sig=result.signal===null?'none':/^(SIGTERM|SIGKILL|SIGINT|SIGBREAK)$/.test(result.signal)?result.signal:'other';
  const status=Number.isSafeInteger(result.status)?String(result.status):'none';
  const trace=Object.freeze({spawn:code,exit:status,signal:sig,stderrBytes:Buffer.byteLength(stderr),
    elapsedMs:Number((process.hrtime.bigint()-started)/1000000n),stages,stderrOther:'redacted' as const});
  if(result.error||result.status!==0){
    const denial=stderr.split(/\r?\n/).flatMap(line=>{
      const m=/^NX_TASK_DENIAL:([A-Z_]+)$/.exec(line);
      return m&&TASK_READBACK_DENIALS.has(m[1]!)?[m[1]!]:[];
    }).slice(-1)[0];
    throw new Error('PRELOGIN_AGENT_TASK_OPERATION_FAILED: spawn='+code+
      '; exit='+status+'; signal='+sig+'; stderr_bytes='+trace.stderrBytes+
      '; elapsed_ms='+trace.elapsedMs+'; stages='+stages.map(v=>v.stage+'@'+v.elapsedMs).join('>')+
      '; stderr_other=redacted'+(denial?'; denial='+denial:''));
  }
  diagnostics?.push(trace);
  try{return JSON.parse(result.stdout.trim()) as unknown}
  catch{throw new Error('PRELOGIN_AGENT_TASK_RESULT_INVALID')}
}

/**
 * A missing PowerShell task readback is not proof that a protected task is
 * absent. Only Scheduler COM GetTask with exact HRESULT 0x80070002 is.
 * Returned states other than not-installed MUST block task mutations.
 */
export const PRELOGIN_AGENT_TASK_VISIBILITY_PS=String.raw`
function Resolve-PreloginTaskVisibility([scriptblock]$lookup,[string]$taskName){
  if($taskName -cne 'Nexowire Prelogin Agent'){throw 'PRELOGIN_AGENT_TASK_NAME_UNTRUSTED'}
  $registered=$null
  try{$registered=& $lookup $taskName}catch{
    $err=$_.Exception
    while($null -ne $err.InnerException){$err=$err.InnerException}
    if([int]$err.HResult -eq -2147024894){return 'not-installed'}
    if([int]$err.HResult -eq -2147024891){return 'access-denied'}
    return 'visibility-unverified'
  }
  if($null -ne $registered){return 'identity-unverified'}
  return 'visibility-unverified'
}
function Read-PreloginTaskVisibility {
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_CREATE_BEGIN')
  $service=New-Object -ComObject 'Schedule.Service' -ErrorAction Stop
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_CREATE_END')
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_CONNECT_BEGIN')
  $service.Connect()
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_CONNECT_END')
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_FOLDER_BEGIN')
  $folder=$service.GetFolder('\')
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_FOLDER_END')
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_LOOKUP_BEGIN')
  $visibility=Resolve-PreloginTaskVisibility {param($name) $folder.GetTask($name)} 'Nexowire Prelogin Agent'
  [Console]::Error.WriteLine('NX_TASK_STAGE:COM_LOOKUP_END')
  return $visibility
}
`;

interface TaskProbe {installed:boolean;state:string;identityVerified:boolean;hubBoot:boolean;description:string;ownerAgentTaskState:string}
function queryTaskState():TaskProbe{
  const data=taskShell([
    "$ErrorActionPreference='Stop'",
    taskStage('CIM_PRELOGIN_BEGIN'),
    "$t=Get-ScheduledTask -TaskPath '\\' -TaskName "+ps(TASK)+" -ErrorAction SilentlyContinue",
    taskStage('CIM_PRELOGIN_END'),
    PRELOGIN_AGENT_TASK_VISIBILITY_PS,
    "$visibility=if($t){'found'}else{Read-PreloginTaskVisibility}",
    taskStage('CIM_HUB_BEGIN'),
    "$h=Get-ScheduledTask -TaskPath '\\' -TaskName "+ps(HUB_TASK)+" -ErrorAction SilentlyContinue",
    taskStage('CIM_HUB_END'),
    taskStage('CIM_OWNER_BEGIN'),
    "$owner=Get-ScheduledTask -TaskPath '\\' -TaskName 'Nexowire Native Agent' -ErrorAction SilentlyContinue",
    taskStage('CIM_OWNER_END'),
    "$verified=$false",
    "if($t){",
    "  $principal=[string]$t.Principal.UserId",
    "  try{$principal=(New-Object System.Security.Principal.NTAccount($principal)).Translate([System.Security.Principal.SecurityIdentifier]).Value}catch{}",
    "  $system=($principal -eq 'S-1-5-18')",
    "  $boot=(@($t.Triggers).Count -eq 1 -and @($t.Triggers|Where-Object {$_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger'}).Count -eq 1)",
    "  $action=(@($t.Actions).Count -eq 1 -and ([string]$t.Actions[0].Execute -ieq "+ps(POWERSHELL)+") -and ([string]$t.Actions[0].Arguments -ceq "+ps(LAUNCH_ARGS)+"))",
    "  $desc=([string]$t.Description).StartsWith("+ps(MARKER_PREFIX)+")",
    "  $verified=($system -and $boot -and $action -and $desc -and ([string]$t.Principal.LogonType -eq 'ServiceAccount') -and ([string]$t.Principal.RunLevel -eq 'Highest'))",
    "}",
    "[pscustomobject]@{installed=($null-ne$t);state=$(if($t){[string]$t.State}else{$visibility});identityVerified=$verified;hubBoot=($null-ne$h);description=$(if($t){[string]$t.Description}else{''});ownerAgentTaskState=$(if($owner){[string]$owner.State}else{'not-installed'})} | ConvertTo-Json -Compress",
  ].join('\n')) as Partial<TaskProbe>;
  if(typeof data.installed!=='boolean'||typeof data.state!=='string'||
      typeof data.identityVerified!=='boolean'||typeof data.hubBoot!=='boolean'||
      typeof data.description!=='string'||typeof data.ownerAgentTaskState!=='string')
    throw new Error('PRELOGIN_AGENT_TASK_READBACK_INVALID');
  return {installed:data.installed,state:data.state,
    identityVerified:data.identityVerified,hubBoot:data.hubBoot,
    description:data.description,ownerAgentTaskState:data.ownerAgentTaskState};
}

interface StagedManifest {
  version:1;
  marker:string;
  runtimeSha256:string;
  createdAt:string;
}
async function readManifest(plan:SystemAgentPreloginPlan):Promise<StagedManifest|null>{
  let raw:string;
  try{raw=await fs.readFile(plan.manifest,'utf8')}
  catch(error){
    if((error as NodeJS.ErrnoException).code==='ENOENT')return null;
    throw error;
  }
  const value=JSON.parse(raw) as Partial<StagedManifest>;
  if(value.version!==1||typeof value.marker!=='string'||
     !value.marker.startsWith(MARKER_PREFIX)||typeof value.runtimeSha256!=='string'||
     !/^[a-f0-9]{64}$/.test(value.runtimeSha256))
    throw new Error('PRELOGIN_AGENT_STAGE_MANIFEST_INVALID');
  return value as StagedManifest;
}

export async function systemAgentPreloginStatus():Promise<SystemAgentPreloginStatus>{
  if(process.platform!=='win32')throw new Error('PRELOGIN_AGENT_WINDOWS_ONLY');
  const task=queryTaskState();
  const plan=planSystemAgentPrelogin(process.execPath,process.argv[1]??'');
  let staged=false;
  try{staged=(await fs.lstat(plan.root)).isDirectory()}
  catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error}
  const markerPresent=staged?(await readManifest(plan))!==null:false;
  let machineIdentityFormatValid=false;
  if(staged){
    try{
      parseWindowsPreloginAgentIdentity(JSON.parse(await fs.readFile(plan.identityFile,'utf8')));
      machineIdentityFormatValid=true;
    }catch{ /* Never mistake an unreadable or damaged identity for a staged transport. */ }
  }
  let trustedHub=false;
  try{
    const hub=await hubBootLifecycleStatus();
    trustedHub=hub.installed&&['ready','running'].includes(hub.state);
  }catch{ /* Foreign or unreadable SYSTEM Hub is never a trusted boot task. */ }
  return {staged,installed:task.installed,taskState:task.state,
    taskIdentityVerified:task.identityVerified,hubBootInstalled:trustedHub,
    markerPresent,machineIdentityFormatValid,
    ownerAgentTaskState:task.ownerAgentTaskState,
    handoffTaskObservation:preloginHandoffTaskObservation(task.state,task.ownerAgentTaskState,machineIdentityFormatValid),
    readyForPhysicalReboot:false};
}

function ensureRuntime(plan:SystemAgentPreloginPlan):void {
  assertWindowsElevation();
  assertNoPrivilegedNodeStartupFlags(process.execArgv);
  const {codeRoot}=validatePrivilegedRuntimePaths({
    executable:plan.executable,cliEntrypoint:plan.cliEntrypoint,
  });
  if(!plan.jobHelper.toLowerCase().startsWith(path.win32.resolve(codeRoot).toLowerCase()+'\\'))
    throw new Error('PRELOGIN_AGENT_JOB_HELPER_OUTSIDE_TRUSTED_RUNTIME');
  assertWindowsPrivilegedRuntimeTrusted({
    executable:plan.executable,cliEntrypoint:plan.cliEntrypoint,env:process.env,
  });
  verifyWindowsPrivateAcl(path.win32.dirname(plan.root));
}

async function verifyHelper(plan:SystemAgentPreloginPlan):Promise<void>{
  const helper=await fs.lstat(plan.jobHelper);
  if(!helper.isFile()||helper.isSymbolicLink())
    throw new Error('PRELOGIN_AGENT_JOB_HELPER_UNTRUSTED');
  const expected=(await fs.readFile(plan.jobHelper.replace(/\.exe$/i,'.sha256'),'utf8')).trim().toLowerCase();
  const actual=createHash('sha256').update(await fs.readFile(plan.jobHelper)).digest('hex');
  if(expected!==actual)throw new Error('PRELOGIN_AGENT_JOB_HELPER_HASH_MISMATCH');
}

async function assertOwnedStage(plan:SystemAgentPreloginPlan):Promise<StagedManifest> {
  verifyWindowsPrivateAcl(plan.root);
  verifyWindowsPrivateAcl(plan.stateRoot);
  for(const p of [plan.launcher,plan.manifest,plan.identityFile,plan.tokenFile])
    verifyWindowsPrivateAcl(p);
  const manifest=await readManifest(plan);
  if(!manifest)throw new Error('PRELOGIN_AGENT_STAGE_NOT_PRESENT');
  try{
    parseWindowsPreloginAgentIdentity(JSON.parse(await fs.readFile(plan.identityFile,'utf8')));
  }catch{throw new Error('PRELOGIN_AGENT_MACHINE_IDENTITY_INVALID')}
  const entries=await fs.readdir(plan.root,{withFileTypes:true});
  if(entries.some(x=>!FILES.has(x.name)||x.isSymbolicLink()||
    (x.name==='state'?!x.isDirectory():!x.isFile())))
    throw new Error('PRELOGIN_AGENT_STAGE_CONTENT_UNEXPECTED');
  const token=inspectProtectedSecretFile(plan.tokenFile);
  if(token.protection!=='windows-dpapi-local-machine'||token.purpose!=='agent-bearer-token')
    throw new Error('PRELOGIN_AGENT_MACHINE_DPAPI_REQUIRED');
  const expected=createHash('sha256').update(await fs.readFile(plan.launcher)).digest('hex');
  if(expected!==manifest.runtimeSha256)
    throw new Error('PRELOGIN_AGENT_STAGE_LAUNCHER_CHANGED');
  return manifest;
}

export async function stageSystemAgentPrelogin():Promise<SystemAgentPreloginStatus>{
  const plan=planSystemAgentPrelogin(process.execPath,process.argv[1]??'');
  ensureRuntime(plan);
  await verifyHelper(plan);
  const task=queryTaskState();
  if(task.installed)throw new Error('PRELOGIN_AGENT_TASK_ALREADY_EXISTS');
  if(task.state!=='not-installed')throw new Error('PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED');
  if(await fs.lstat(plan.root).then(()=>true).catch(e=>{
    if((e as NodeJS.ErrnoException).code==='ENOENT')return false;
    throw e;
  })) throw new Error('PRELOGIN_AGENT_STAGE_ALREADY_EXISTS');

  const source=inspectProtectedSecretFile(TOKEN_SOURCE);
  if(source.protection!=='windows-dpapi-current-user'||source.purpose!=='agent-bearer-token')
    throw new Error('PRELOGIN_AGENT_SOURCE_USER_DPAPI_REQUIRED');
  const secret=readProtectedSecretFile(TOKEN_SOURCE,'agent-bearer-token','agent bearer token');
  let created=false;
  let original:ReturnType<typeof capturePreloginStageObject>|undefined;
  const recorded=new Map<string,ReturnType<typeof capturePreloginStageObject>>();
  const record=(file:string,directory=false)=>recorded.set(path.win32.basename(file),capturePreloginStageObject(file,directory));
  try{
    await fs.mkdir(plan.root,{mode:0o700});created=true;
    original=capturePreloginStageObject(plan.root,true);
    hardenWindowsProgramDataAcl(plan.root);
    await fs.writeFile(plan.identityFile,JSON.stringify(createWindowsPreloginAgentIdentity())+'\n',{flag:'wx',mode:0o600});
    record(plan.identityFile);
    await writeProtectedSecretFile(plan.tokenFile,'agent-bearer-token',secret,{scope:'local-machine'});
    record(plan.tokenFile);
    const launcher=renderSystemAgentPreloginLauncher(plan);
    await fs.writeFile(plan.launcher,launcher,{flag:'wx',encoding:'utf8',mode:0o600});
    record(plan.launcher);
    const manifest:StagedManifest={
      version:1,marker:MARKER_PREFIX+randomUUID(),
      runtimeSha256:createHash('sha256').update(launcher,'utf8').digest('hex'),
      createdAt:new Date().toISOString(),
    };
    await fs.writeFile(plan.manifest,JSON.stringify(manifest)+'\n',{flag:'wx',mode:0o600});
    record(plan.manifest);
    // Harden the flat root before introducing the nested state directory.
    hardenWindowsProgramDataAcl(plan.root);
    await fs.mkdir(plan.stateRoot,{mode:0o700});
    record(plan.stateRoot,true);
    hardenWindowsProgramDataAcl(plan.stateRoot);
    await assertOwnedStage(plan);
    return await systemAgentPreloginStatus();
  }catch(error){
    if(created){
      // A pathname snapshot cannot confer deletion custody on Windows.
      // The protected native owner must have retained the actual creation
      // HANDLEs and a continuous independent Scheduler/terminal fence.
      // The original JS creation path has neither; quarantine rather than
      // invoking pathname unlink/rmdir (even after a successful readback).
      const reason=original
        ? 'PRELOGIN_AGENT_ORIGINAL_NATIVE_STAGE_HANDLE_CUSTODY_REQUIRED'
        : 'PRELOGIN_AGENT_STAGE_CREATION_IDENTITY_UNKNOWN';
      throw new AggregateError([error,Error(reason)],
        'PRELOGIN_AGENT_STAGING_NEEDS_MANUAL_RECOVERY');
    }
    throw error;
  }
}

type CleanupTaskObservation=Readonly<Pick<TaskProbe,'installed'|'state'|'identityVerified'|'description'>>;
type DisabledRegistrationReceipt=Readonly<{registered:true;marker:string;definitionSha256:string;lastRunTimeTicks:string}>;
const ATTEMPT_SEPARATOR=' install-attempt:';
const ATTEMPT_UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

/** Read-only observations, never native drain or provider authorization. */
export function reviewPreloginContainmentTask(task:CleanupTaskObservation,stageMarker:string):string|null{
  if(!task.installed){
    if(task.state!=='not-installed')throw Error('PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED');
    return null;
  }
  if(!task.identityVerified)throw Error('PRELOGIN_AGENT_FOREIGN_TASK_UNINSTALL_DENIED');
  const prefix=stageMarker+ATTEMPT_SEPARATOR;
  if(task.description!==stageMarker&&!(task.description.startsWith(prefix)&&ATTEMPT_UUID.test(task.description.slice(prefix.length))))
    throw Error('PRELOGIN_AGENT_TASK_MARKER_MISMATCH');
  if(!['Ready','Running','Queued','Disabled'].includes(task.state))
    throw Error('PRELOGIN_AGENT_TASK_STATE_UNKNOWN');
  return task.description;
}

function parseDisabledRegistrationReceipt(value:unknown,marker:string):DisabledRegistrationReceipt{
  const v=value as Partial<DisabledRegistrationReceipt>|null|undefined;
  if(!v||v.registered!==true||v.marker!==marker||typeof v.definitionSha256!=='string'||
     !/^[a-f0-9]{64}$/.test(v.definitionSha256)||typeof v.lastRunTimeTicks!=='string'||
     !/^[0-9]{1,19}$/.test(v.lastRunTimeTicks))
    throw Error('PRELOGIN_AGENT_REGISTRATION_READBACK_UNKNOWN');
  return Object.freeze({registered:true,marker:v.marker,definitionSha256:v.definitionSha256,lastRunTimeTicks:v.lastRunTimeTicks});
}

export function reviewPreloginInstallRollbackReadback(
  task:CleanupTaskObservation,stageMarker:string,attemptMarker:string,original:unknown,current:unknown,
):void{
  const prefix=stageMarker+ATTEMPT_SEPARATOR;
  if(!attemptMarker.startsWith(prefix)||!ATTEMPT_UUID.test(attemptMarker.slice(prefix.length))||
     reviewPreloginContainmentTask(task,stageMarker)!==attemptMarker||task.state!=='Disabled')
    throw Error('PRELOGIN_AGENT_INSTALL_ROLLBACK_IDENTITY_UNVERIFIED');
  const a=parseDisabledRegistrationReceipt(original,attemptMarker);
  const b=parseDisabledRegistrationReceipt(current,attemptMarker);
  if(a.definitionSha256!==b.definitionSha256||a.lastRunTimeTicks!==b.lastRunTimeTicks)
    throw Error('PRELOGIN_AGENT_INSTALL_ROLLBACK_READBACK_CHANGED');
}

/** No real independent terminal/native fence provider exists yet. */
export function assertPreloginIndependentRecoveryProvider():never{
  throw Error('PRELOGIN_AGENT_INDEPENDENT_RECOVERY_PROVIDER_REQUIRED');
}

async function assertInertInstallStage(plan:SystemAgentPreloginPlan,original:StagedManifest):Promise<void>{
  const manifest=await assertOwnedStage(plan);
  if(manifest.marker!==original.marker||manifest.runtimeSha256!==original.runtimeSha256||
     manifest.createdAt!==original.createdAt||
     await fs.readFile(plan.launcher,'utf8')!==renderSystemAgentPreloginLauncher(plan)||
     (await fs.readdir(plan.stateRoot)).length!==0)
    throw Error('PRELOGIN_AGENT_INSTALL_ROLLBACK_STAGE_UNVERIFIED');
}

/** Recheck task identity inside the scheduler shell; this is not an
 * independent native writer fence or an atomic compare-and-delete API. */
function ownedTaskScript(expected:string):string[]{
  return [
    "$name="+ps(TASK),"$expected="+ps(expected),
    "function Assert-OwnedPreloginTask($t) {",
    "  if(@($t).Count -ne 1 -or ([string]$t.TaskPath) -cne '\\' -or ([string]$t.TaskName) -cne $name -or ([string]$t.Description) -cne $expected){throw 'PRELOGIN_AGENT_TASK_MARKER_MISMATCH'}",
    "  $principal=[string]$t.Principal.UserId",
    "  try{$principal=(New-Object System.Security.Principal.NTAccount($principal)).Translate([System.Security.Principal.SecurityIdentifier]).Value}catch{}",
    "  if($principal -ne 'S-1-5-18'){throw 'PRELOGIN_AGENT_FOREIGN_PRINCIPAL'}",
    "  if(([string]$t.Principal.LogonType) -ne 'ServiceAccount' -or ([string]$t.Principal.RunLevel) -ne 'Highest'){throw 'PRELOGIN_AGENT_FOREIGN_LOGON_TYPE'}",
    "  if(@($t.Triggers).Count -ne 1 -or @($t.Triggers|Where-Object {$_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger'}).Count -ne 1){throw 'PRELOGIN_AGENT_FOREIGN_TRIGGER'}",
    "  if(@($t.Actions).Count -ne 1 -or ([string]$t.Actions[0].Execute -ine "+ps(POWERSHELL)+") -or ([string]$t.Actions[0].Arguments -cne "+ps(LAUNCH_ARGS)+")){throw 'PRELOGIN_AGENT_FOREIGN_ACTION'}",
    "  if(@('Ready','Running','Queued','Disabled') -cnotcontains ([string]$t.State)){throw 'PRELOGIN_AGENT_TASK_STATE_UNKNOWN'}",
    "  return $t",
    "}",
    "function Read-OwnedPreloginTask {",
    taskStage('CIM_OWNED_BEGIN'),
    "  $t=Get-ScheduledTask -TaskPath '\\' -TaskName $name -ErrorAction Stop",
    taskStage('CIM_OWNED_END'),
    "  return (Assert-OwnedPreloginTask $t)",
    "}",
    "function Read-PreloginRegistration {",
    "  $t=Read-OwnedPreloginTask",
    "  return (Read-PreloginComRegistration)",
    "}",
    "function Read-PreloginComRegistration {",
    "  return (Assert-OwnedPreloginComRegistration (Read-PreloginComTask))",
    "}",
    "function Read-PreloginComTask {",
    taskStage('COM_CREATE_BEGIN'),
    // Fixed local Scheduler ProgID, same COM object and identity checks.
    // Avoid New-Object's cmdlet discovery/module initialization in the
    // restricted child environment. Never accept a caller-supplied CLSID,
    // remote host, fallback or previously cached task observation.
    taskStage('COM_PROGID_BEGIN'),
    "  $schedulerType=[Type]::GetTypeFromProgID('Schedule.Service',$true)",
    taskStage('COM_PROGID_END'),taskStage('COM_ACTIVATOR_BEGIN'),
    "  $service=[Activator]::CreateInstance($schedulerType)",
    "  if($null -eq $service -or -not [Runtime.InteropServices.Marshal]::IsComObject($service)){throw 'PRELOGIN_AGENT_TASK_COM_IDENTITY_UNVERIFIED'}",
    taskStage('COM_ACTIVATOR_END'),
    taskStage('COM_CREATE_END'),taskStage('COM_CONNECT_BEGIN'),
    "  $service.Connect()",
    taskStage('COM_CONNECT_END'),taskStage('COM_FOLDER_BEGIN'),
    "  $folder=$service.GetFolder('\\')",
    taskStage('COM_FOLDER_END'),taskStage('COM_LOOKUP_BEGIN'),
    "  try{$r=$folder.GetTask($name)}catch{$e=$_.Exception;while($null -ne $e.InnerException){$e=$e.InnerException};if([int]$e.HResult -eq -2147024894){throw 'PRELOGIN_AGENT_V6_TASK_DEFINITION_ABSENT'};throw}",
    taskStage('COM_LOOKUP_END'),
    "  if($null -eq $r -or ([string]$r.Path) -cne ('\\'+$name) -or ([string]$r.Name) -cne $name){throw 'PRELOGIN_AGENT_TASK_COM_IDENTITY_UNVERIFIED'}",
    "  return $r",
    "}",
    "function Assert-OwnedPreloginComRegistration($r) {",
    taskStage('COM_DEFINITION_BEGIN'),
    "  if($null -eq $r -or ([string]$r.Path) -cne ('\\'+$name) -or ([string]$r.Definition.RegistrationInfo.Description) -cne $expected){throw 'PRELOGIN_AGENT_TASK_COM_IDENTITY_UNVERIFIED'}",
    "  $d=$r.Definition",
    "  $principal=[string]$d.Principal.UserId",
    "  if($principal -cne 'S-1-5-18'){try{$principal=([System.Security.Principal.NTAccount]::new($principal)).Translate([System.Security.Principal.SecurityIdentifier]).Value}catch{}}",
    "  if($principal -ne 'S-1-5-18' -or [int]($d.Principal.LogonType) -ne 5 -or [int]($d.Principal.RunLevel) -ne 1){throw 'PRELOGIN_AGENT_TASK_COM_PRINCIPAL_UNVERIFIED'}",
    "  if([int]($d.Triggers.Count) -ne 1 -or [int]($d.Triggers.Item(1).Type) -ne 8){throw 'PRELOGIN_AGENT_TASK_COM_TRIGGER_UNVERIFIED'}",
    "  if([int]($d.Actions.Count) -ne 1 -or [int]($d.Actions.Item(1).Type) -ne 0 -or ([string]$d.Actions.Item(1).Path) -ine "+ps(POWERSHELL)+" -or ([string]$d.Actions.Item(1).Arguments) -cne "+ps(LAUNCH_ARGS)+"){throw 'PRELOGIN_AGENT_TASK_COM_ACTION_UNVERIFIED'}",
    taskStage('COM_DEFINITION_END'),
    "  return $r",
    "}",
    "function Read-PreloginComObservation($r) {",
    "  $state=switch([int]$r.State){1{'Disabled'};2{'Queued'};3{'Ready'};4{'Running'};default{throw 'PRELOGIN_AGENT_TASK_STATE_UNKNOWN'}}",
    "  if($r.Enabled -isnot [bool] -or ($state -ceq 'Disabled') -ne (-not $r.Enabled)){throw 'PRELOGIN_AGENT_TASK_STATE_UNKNOWN'}",
    "  [pscustomobject]@{installed=$true;identityVerified=$true;state=$state;description=[string]$r.Definition.RegistrationInfo.Description}",
    "}",
    "function Read-PreloginRegistrationReceipt($r) {",
    taskStage('COM_XML_BEGIN'),
    "  $xml=[string]$r.Xml",
    "  if([string]::IsNullOrWhiteSpace($xml)){throw 'PRELOGIN_AGENT_TASK_DEFINITION_UNVERIFIED'}",
    "  $sha=[Security.Cryptography.SHA256]::Create()",
    "  try{$digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($xml)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}",
    taskStage('COM_XML_END'),taskStage('COM_HISTORY_BEGIN'),
    "  if($null -eq $r.LastRunTime){throw 'PRELOGIN_AGENT_TASK_HISTORY_UNVERIFIED'}",
    "  $receipt=[pscustomobject]@{registered=$true;marker=$expected;definitionSha256=$digest;lastRunTimeTicks=([DateTime]$r.LastRunTime).Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)}",
    taskStage('COM_HISTORY_END'),
    "  return $receipt",
    "}",
    "function Read-DisabledPreloginRegistration {",
    "  $t=Read-OwnedPreloginTask",
    "  $r=Read-PreloginRegistration",
    "  $instances=$r.GetInstances(0)",
    "  if(([string]$t.State) -cne 'Disabled' -or $t.Settings.Enabled -ne $false -or $r.Enabled -ne $false -or [int]($r.State) -ne 1 -or $null -eq $instances -or $null -eq $instances.Count -or [int]($instances.Count) -ne 0){throw 'PRELOGIN_AGENT_TASK_CONTAINMENT_UNCONFIRMED'}",
    "  Read-PreloginRegistrationReceipt $r",
    "}",
  ];
}

/** Existing COM task readback, bound to the independently reviewed signed
 * definition digest. No registration, start, release, kernel isolation or
 * native authority is established. A trusted owner must supply the expected
 * digest from its enrolled signed NWJOB6 binding, not from this task itself. */
export function reviewSystemAgentV6TaskDefinition(stageMarker:string,expectedSha256:string){
  assertWindowsElevation();
  if(typeof stageMarker!=='string'||!stageMarker.startsWith(MARKER_PREFIX)||
     !ATTEMPT_UUID.test(stageMarker.slice(MARKER_PREFIX.length))||
     typeof expectedSha256!=='string'||!/^[a-f0-9]{64}$/.test(expectedSha256)||expectedSha256==='0'.repeat(64))
    throw Error('PRELOGIN_AGENT_V6_TASK_DEFINITION_PIN_REQUIRED');
  // Signed readback has no need for CIM enumeration or other tasks.
  // Get-ScheduledTask blocked at CIM_PRELOGIN_BEGIN on hosted Windows.
  // Use the existing direct Scheduler COM identity checks twice instead:
  // exact root path/name, marker, principal, trigger, action, XML and history.
  // This is not a timeout fallback or a mutation grant; the general legacy
  // status and containment paths retain their existing CIM + COM checks.
  const diagnostics:TaskShellDiagnostics[]=[];
  const raw=taskShell([
    "$ErrorActionPreference='Stop'",...ownedTaskScript(stageMarker),
    "try {",
    "  $r=Read-PreloginComTask",
    "  $actual=[string]$r.Definition.RegistrationInfo.Description;$prefix=$expected+"+ps(ATTEMPT_SEPARATOR),
    "  if($actual -cne $expected -and (-not $actual.StartsWith($prefix,[StringComparison]::Ordinal) -or $actual.Substring($prefix.Length) -cnotmatch '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$')){throw 'PRELOGIN_AGENT_TASK_MARKER_MISMATCH'}",
    "  $expected=$actual",
    "  $first=Assert-OwnedPreloginComRegistration $r",
    "  $before=Read-PreloginComObservation $first",
    "  $initial=Read-PreloginRegistrationReceipt $first",
    "  $last=Read-PreloginComRegistration",
    "  $after=Read-PreloginComObservation $last",
    "  $final=Read-PreloginRegistrationReceipt $last",
    // The measured cold delay moved from New-Object to ConvertTo-Json:
    // both belong to Microsoft.PowerShell.Utility. Import that existing
    // trusted OS module by its fixed system path, not module discovery.
    // Keep the same standard serializer and exact readback fields.
    taskStage('UTILITY_IMPORT_BEGIN'),
    "  Import-Module -Name "+ps(SYSTEM32+'\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\\Microsoft.PowerShell.Utility.psd1')+" -ErrorAction Stop",
    taskStage('UTILITY_IMPORT_END'),
    taskStage('JSON_BEGIN'),
    "  [pscustomobject]@{before=$before;after=$after;initial=$initial;final=$final}|Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress",
    taskStage('JSON_END'),
    "}catch{",
    "  $why=[string]$_.Exception.Message",
    "  if(@("+[...TASK_READBACK_DENIALS].map(ps).join(',')+") -ccontains $why){[Console]::Error.WriteLine('NX_TASK_DENIAL:'+$why)}",
    "  throw",
    "}",
  ].join('\n'),diagnostics) as {before:CleanupTaskObservation;after:CleanupTaskObservation;initial:unknown;final:unknown}|null;
  if(!raw||!raw.before||!raw.after||
     raw.before.installed!==true||raw.after.installed!==true||
     raw.before.identityVerified!==true||raw.after.identityVerified!==true||
     typeof raw.before.description!=='string'||typeof raw.after.description!=='string'||
     typeof raw.before.state!=='string'||typeof raw.after.state!=='string')
    throw Error('PRELOGIN_AGENT_TASK_READBACK_INVALID');
  const marker=reviewPreloginContainmentTask(raw.before,stageMarker);
  if(marker===null)throw Error('PRELOGIN_AGENT_V6_TASK_DEFINITION_ABSENT');
  const initial=parseDisabledRegistrationReceipt(raw.initial,marker),receipt=parseDisabledRegistrationReceipt(raw.final,marker);
  if(reviewPreloginContainmentTask(raw.after,stageMarker)!==marker||raw.before.state!==raw.after.state||
     initial.definitionSha256!==receipt.definitionSha256||initial.lastRunTimeTicks!==receipt.lastRunTimeTicks||
     receipt.definitionSha256!==expectedSha256)
    throw Error('PRELOGIN_AGENT_V6_TASK_DEFINITION_MISMATCH');
  return Object.freeze({status:'PRELOGIN_AGENT_V6_TASK_DEFINITION_MATCHED_STATUS_ONLY' as const,
    ...receipt,taskState:raw.after.state,readbackDiagnostics:Object.freeze(diagnostics),taskDefinitionMatched:true as const,
    nativeCustodyVerified:false as const,activationAuthorized:false as const,releaseAuthorized:false as const});
}

/** Private undo of this invocation's acknowledged, disabled inert task only.
 * No terminal transition, lease release, stage removal or ambiguous retry. */
async function rollbackOwnDisabledRegistration(
  plan:SystemAgentPreloginPlan,manifest:StagedManifest,attemptMarker:string,original:DisabledRegistrationReceipt,
):Promise<void>{
  await assertInertInstallStage(plan,manifest);
  const task=queryTaskState();
  const current=taskShell([
    "$ErrorActionPreference='Stop'",...ownedTaskScript(attemptMarker),
    "Read-DisabledPreloginRegistration|ConvertTo-Json -Compress",
  ].join('\n'));
  reviewPreloginInstallRollbackReadback(task,manifest.marker,attemptMarker,original,current);
  const result=taskShell([
    "$ErrorActionPreference='Stop'",...ownedTaskScript(attemptMarker),
    "$before=Read-DisabledPreloginRegistration",
    "if($before.definitionSha256 -cne "+ps(original.definitionSha256)+" -or $before.lastRunTimeTicks -cne "+ps(original.lastRunTimeTicks)+"){throw 'PRELOGIN_AGENT_INSTALL_ROLLBACK_READBACK_CHANGED'}",
    "Unregister-ScheduledTask -TaskPath '\\' -TaskName $name -Confirm:$false -ErrorAction Stop",
    PRELOGIN_AGENT_TASK_VISIBILITY_PS,
    "$visibility=Read-PreloginTaskVisibility",
    "if($visibility -cne 'not-installed'){throw 'PRELOGIN_AGENT_UNREGISTER_READBACK_UNVERIFIED'}",
    "[pscustomobject]@{unregistered=$true}|ConvertTo-Json -Compress",
  ].join('\n')) as {unregistered?:unknown};
  if(result.unregistered!==true||queryTaskState().state!=='not-installed')
    throw Error('PRELOGIN_AGENT_TASK_INSTALL_ROLLBACK_UNKNOWN');
}

/** Register only the own exact SYSTEM AtStartup task. No user-Agent handoff or
 * reboot occurs here. A verified SYSTEM Hub boot task is a prerequisite. */
export async function installStagedSystemAgentPrelogin():Promise<SystemAgentPreloginStatus>{
  // Do not register a SYSTEM task whose existing launcher lacks the v6 gate.
  assertScheduledAgentJobMigrationAdmission();
  const plan=planSystemAgentPrelogin(process.execPath,process.argv[1]??'');
  ensureRuntime(plan);
  await verifyHelper(plan);
  const before=queryTaskState();
  if(before.installed)throw new Error('PRELOGIN_AGENT_EXISTING_TASK_INSTALL_DENIED');
  if(before.state!=='not-installed')throw new Error('PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED');
  const hub=await hubBootLifecycleStatus();
  if(!hub.installed||!['ready','running'].includes(hub.state))
    throw new Error('PRELOGIN_AGENT_TRUSTED_SYSTEM_HUB_BOOT_REQUIRED');
  const manifest=await assertOwnedStage(plan);
  await assertInertInstallStage(plan,manifest);
  const attemptMarker=manifest.marker+ATTEMPT_SEPARATOR+randomUUID();
  let original:DisabledRegistrationReceipt|undefined;
  const args=LAUNCH_ARGS;
  try{
    const result=taskShell([
      "$ErrorActionPreference='Stop'",
      ...ownedTaskScript(attemptMarker),
      "$task=Get-ScheduledTask -TaskPath '\\' -TaskName $name -ErrorAction SilentlyContinue",
      "if($task){throw 'PRELOGIN_AGENT_TASK_ALREADY_EXISTS'}",
      PRELOGIN_AGENT_TASK_VISIBILITY_PS,
      "$visibility=Read-PreloginTaskVisibility",
      "if($visibility -cne 'not-installed'){throw 'PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED'}",
      "$action=New-ScheduledTaskAction -Execute "+ps(POWERSHELL)+" -Argument "+ps(args),
      "$trigger=New-ScheduledTaskTrigger -AtStartup",
      "$principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest",
      WINDOWS_NATIVE_AGENT_TASK_SETTINGS,
      "$settings.Enabled=$false",
      "if($settings.Enabled -ne $false){throw 'PRELOGIN_AGENT_DISABLED_REGISTRATION_REQUIRED'}",
      "Register-ScheduledTask -TaskPath '\\' -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description "+ps(attemptMarker)+" | Out-Null",
      "Read-DisabledPreloginRegistration|ConvertTo-Json -Compress",
    ].join('\n'));
    original=parseDisabledRegistrationReceipt(result,attemptMarker);
    const after=queryTaskState();
    if(reviewPreloginContainmentTask(after,manifest.marker)!==attemptMarker||after.state!=='Disabled')
      throw new Error('PRELOGIN_AGENT_TASK_POST_INSTALL_IDENTITY_UNVERIFIED');
    const status=await systemAgentPreloginStatus();
    if(!status.installed||!status.taskIdentityVerified||status.taskState!=='Disabled')
      throw Error('PRELOGIN_AGENT_TASK_POST_INSTALL_IDENTITY_UNVERIFIED');
    return status;
  }catch(error){
    // A lost registration acknowledgement is UNKNOWN, not a cleanup grant.
    // Only this invocation's acknowledged, disabled inert task can be undone.
    let observed:TaskProbe;
    try{observed=queryTaskState()}catch(probeError){
      throw new AggregateError([error,probeError],'PRELOGIN_AGENT_TASK_INSTALL_STATE_UNKNOWN');
    }
    if(!observed.installed&&observed.state!=='not-installed')
      throw new AggregateError([error],'PRELOGIN_AGENT_TASK_INSTALL_STATE_UNKNOWN');
    if(observed.installed){
      if(!observed.identityVerified||observed.description!==attemptMarker)
        throw new AggregateError([error],'PRELOGIN_AGENT_FOREIGN_TASK_PRESERVED');
      if(!original)
        throw new AggregateError([error],'PRELOGIN_AGENT_TASK_INSTALL_STATE_UNKNOWN');
      try{await rollbackOwnDisabledRegistration(plan,manifest,attemptMarker,original)}
      catch(rollbackError){
        throw new AggregateError([error,rollbackError],'PRELOGIN_AGENT_TASK_INSTALL_ROLLBACK_FAILED');
      }
    }
    throw error;
  }
}


/** Local-owner scheduler containment only, not native Job drain/terminal ACK.
 * Existing task identity, trusted runtime and elevation checks remain. */
export async function stopSystemAgentPrelogin():Promise<SystemAgentPreloginStatus>{
  const plan=planSystemAgentPrelogin(process.execPath,process.argv[1]??'');
  ensureRuntime(plan);
  const task=queryTaskState();
  if(!task.installed){
    if(task.state!=='not-installed')throw Error('PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED');
    return await systemAgentPreloginStatus();
  }
  if(!task.identityVerified)throw Error('PRELOGIN_AGENT_FOREIGN_TASK_UNINSTALL_DENIED');
  const manifest=await assertOwnedStage(plan);
  const marker=reviewPreloginContainmentTask(task,manifest.marker);
  if(marker===null)throw Error('PRELOGIN_AGENT_TASK_STATE_UNKNOWN');
  const result=taskShell([
    "$ErrorActionPreference='Stop'",...ownedTaskScript(marker),
    "$t=Read-OwnedPreloginTask;$r=Read-PreloginRegistration;$instances=$r.GetInstances(0)",
    "if($null -eq $instances -or $null -eq $instances.Count){throw 'PRELOGIN_AGENT_TASK_INSTANCES_UNVERIFIED'}",
    "$wasActive=(([string]$t.State) -in @('Running','Queued') -or [int]($instances.Count) -ne 0)",
    "if($t.Settings.Enabled -ne $false -or $r.Enabled -ne $false){Disable-ScheduledTask -TaskPath '\\' -TaskName $name -ErrorAction Stop|Out-Null}",
    "$t=Read-OwnedPreloginTask;$r=Read-PreloginRegistration;$instances=$r.GetInstances(0)",
    "if($t.Settings.Enabled -ne $false -or $r.Enabled -ne $false -or $null -eq $instances -or $null -eq $instances.Count){throw 'PRELOGIN_AGENT_TASK_CONTAINMENT_UNCONFIRMED'}",
    "if($wasActive -or ([string]$t.State) -in @('Running','Queued') -or [int]($instances.Count) -ne 0){Stop-ScheduledTask -TaskPath '\\' -TaskName $name -ErrorAction Stop}",
    "$clock=[Diagnostics.Stopwatch]::StartNew()",
    "do{$t=Read-OwnedPreloginTask;$r=Read-PreloginRegistration;$instances=$r.GetInstances(0);if($null -eq $instances -or $null -eq $instances.Count){throw 'PRELOGIN_AGENT_TASK_INSTANCES_UNVERIFIED'};if(([string]$t.State) -ceq 'Disabled' -and $t.Settings.Enabled -eq $false -and $r.Enabled -eq $false -and [int]($r.State) -eq 1 -and [int]($instances.Count) -eq 0){break};Start-Sleep -Milliseconds 150}while($clock.ElapsedMilliseconds -lt 10000)",
    "if(([string]$t.State) -cne 'Disabled' -or $t.Settings.Enabled -ne $false -or $r.Enabled -ne $false -or [int]($r.State) -ne 1 -or $null -eq $instances -or $null -eq $instances.Count -or [int]($instances.Count) -ne 0){throw 'PRELOGIN_AGENT_TASK_CONTAINMENT_UNCONFIRMED'}",
    "[pscustomobject]@{contained=$true}|ConvertTo-Json -Compress",
  ].join('\n')) as {contained?:unknown};
  const after=queryTaskState();
  if(result.contained!==true||reviewPreloginContainmentTask(after,manifest.marker)!==marker||after.state!=='Disabled')
    throw Error('PRELOGIN_AGENT_TASK_CONTAINMENT_READBACK_UNKNOWN');
  const status=await systemAgentPreloginStatus();
  if(!status.installed||!status.taskIdentityVerified||status.taskState!=='Disabled')
    throw Error('PRELOGIN_AGENT_TASK_CONTAINMENT_READBACK_UNKNOWN');
  return {...status,schedulerContainment:'DISABLED_NO_SCHEDULER_INSTANCES',nativeDrainVerified:false};
}

/** Existing potentially effective task: coordinated uninstall requires the
 * independent terminal/native fence boundary. Explicit STOP remains separate. */
export async function uninstallSystemAgentPrelogin():Promise<SystemAgentPreloginStatus>{
  const plan=planSystemAgentPrelogin(process.execPath,process.argv[1]??'');
  ensureRuntime(plan);
  const task=queryTaskState();
  if(!task.installed){
    if(task.state!=='not-installed')throw Error('PRELOGIN_AGENT_TASK_VISIBILITY_UNVERIFIED');
    return await systemAgentPreloginStatus();
  }
  if(!task.identityVerified)throw Error('PRELOGIN_AGENT_FOREIGN_TASK_UNINSTALL_DENIED');
  const manifest=await assertOwnedStage(plan);
  if(reviewPreloginContainmentTask(task,manifest.marker)===null)
    throw Error('PRELOGIN_AGENT_TASK_STATE_UNKNOWN');
  return assertPreloginIndependentRecoveryProvider();
}

export async function runSystemAgentPreloginLifecycleCommand(args:readonly string[]):Promise<void>{
  if(args.length!==1)throw new Error('Usage: agent prelogin-status|prelogin-stage|prelogin-install|prelogin-stop|prelogin-uninstall');
  const action=args[0];
  const result=action==='prelogin-status'
    ? await systemAgentPreloginStatus()
    : action==='prelogin-stage'
      ? await stageSystemAgentPrelogin()
      : action==='prelogin-install'
        ? await installStagedSystemAgentPrelogin()
        : action==='prelogin-stop'
          ? await stopSystemAgentPrelogin()
          : action==='prelogin-uninstall'
            ? await uninstallSystemAgentPrelogin()
            : (()=>{throw new Error('Unknown prelogin lifecycle action')})();
  process.stdout.write(JSON.stringify(await result,null,2)+'\n');
}
