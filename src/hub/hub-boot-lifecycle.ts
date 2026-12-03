import {requireWindowsProtectedWriterAdmission,windowsProtectedWriterAdmissionPowerShell} from '../security/windows-protected-writer-admission.js';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as z from 'zod';
import { isWindowsProcessElevated } from '../agent/privileged-broker.js';
import { hardenWindowsProgramDataAcl, verifyWindowsPrivateAcl } from '../security/windows-programdata-acl.js';
import { verifyWindowsStackOuterAncestorAcl } from '../security/windows-programdata-acl.js';
import {assertWindowsLocalTcpListenerOwnedByPid} from '../security/windows-local-listener-owner.js';
import {verifyProtectedSystemHubCutoverReadOnly} from './system-hub-state-cutover.js';
import {MACHINE_STARTUP_ADMISSION_PS,assertMachineStartupStateReadOnly,assertNewSystemHubCutoverAdmission} from '../security/windows-machine-startup-admission.js';
import {
  assertNoPrivilegedNodeStartupFlags,
  assertWindowsPrivilegedRuntimeTrusted,
  PRIVILEGED_NODE_INJECTION_ENV,
} from '../security/windows-privileged-runtime-trust.js';
import {
  inspectProtectedSecretFile,
  readProtectedSecretFile,
  writeProtectedSecretFile,
} from '../security/protected-secret-files.js';
import {
  persistedHubEnvironment,
  assertNoLegacyStackSupervisor,
  type HubLifecycleOptions,
} from './hub-lifecycle.js';

const TRUSTED_SYSTEM32='C:\\Windows\\System32';
const TRUSTED_POWERSHELL=TRUSTED_SYSTEM32+'\\WindowsPowerShell\\v1.0\\powershell.exe';
const TRUSTED_POWERSHELL_DIR=TRUSTED_SYSTEM32+'\\WindowsPowerShell\\v1.0';

/**
 * Task lifecycle scripts need only task names and protected launcher path.
 * Never propagate a caller-controlled PATH/PSModulePath or process hooks to
 * the elevated PowerShell task registration process.
 */
export function protectedHubTaskShellEnvironment(input:NodeJS.ProcessEnv):NodeJS.ProcessEnv {
  const taskVariables=[
    'NEXOWIRE_HUB_BOOT_TASK_NAME',
    'NEXOWIRE_HUB_TASK_NAME',
    'NEXOWIRE_HUB_BOOT_LAUNCHER',
    'NEXOWIRE_HUB_USER_LAUNCHER',
  ] as const;
  const result:NodeJS.ProcessEnv={
    SystemRoot:'C:\\Windows',
    windir:'C:\\Windows',
    ComSpec:TRUSTED_SYSTEM32+'\\cmd.exe',
    PATH:[TRUSTED_SYSTEM32,'C:\\Windows',TRUSTED_POWERSHELL_DIR].join(';'),
    PSModulePath:TRUSTED_POWERSHELL_DIR+'\\Modules',
  };
  for(const name of taskVariables){
    const value=input[name];
    if(!value||typeof value!=='string'||value.length>4096){
      throw new Error('HUB_BOOT_TASK_ENV_INVALID: '+name);
    }
    result[name]=value;
  }
  return result;
}

const PROTECTED_HUB_BOOT_ROOT='C:\\ProgramData\\Nexowire\\hub-boot';
const PROTECTED_SYSTEM_HUB_STATE_ROOT='C:\\ProgramData\\Nexowire\\hub-state';

/**
 * SYSTEM Hub may never inherit the interactive user's writable SQLite state
 * tree. A separate, protected offline migration must precede activation.
 * This is a hard release gate, not a fallback to the user's existing data.
 */
export function assertProtectedSystemHubStateRoot(value:string|undefined):string {
  if(value!==PROTECTED_SYSTEM_HUB_STATE_ROOT){
    throw new Error('HUB_BOOT_SYSTEM_STATE_MIGRATION_REQUIRED');
  }
  return PROTECTED_SYSTEM_HUB_STATE_ROOT;
}

/**
 * A SYSTEM task lifecycle may only create or recursively delete its exact
 * protected own directory. Caller supplied ProgramData overrides must never
 * redirect those privileged filesystem operations.
 */
export function assertProtectedHubBootRoot(value:string):void {
  if(!value||!path.win32.isAbsolute(value)||
     value.startsWith('\\\\')||value.startsWith('\\\\?\\')||
     path.win32.resolve(value).toLowerCase()!==PROTECTED_HUB_BOOT_ROOT.toLowerCase()){
    throw new Error('HUB_BOOT_UNTRUSTED_PROTECTED_ROOT');
  }
}

/** Read-only trust boundary for privileged ProgramData lifecycle mutations. */
export function verifyHubBootSharedAncestorTrust():void {
  if(process.platform!=='win32')throw new Error('HUB_BOOT_WINDOWS_ONLY');
  // Shared Windows ancestors can permit unrelated sibling creation but may
  // not grant untrusted replacement, delete, ownership or DACL rights.
  verifyWindowsStackOuterAncestorAcl('C:\\');
  verifyWindowsStackOuterAncestorAcl('C:\\ProgramData');
}

/** Preflight: never recursively delete unknown or linked objects. */
async function assertHubBootRootSafeToRemove(root:string):Promise<void>{
  assertProtectedHubBootRoot(root);
  let stat;
  try{stat=await fs.lstat(root)}catch(error){
    if((error as NodeJS.ErrnoException).code==='ENOENT')return;
    throw error;
  }
  if(!stat.isDirectory()||stat.isSymbolicLink()){
    throw new Error('HUB_BOOT_UNSAFE_REMOVAL_ROOT');
  }
  const allowed=new Set([
    'launch.ps1','control-plane-service-token.machine.dpapi.json',
    'lifecycle.json','hub.pid',
  ]);
  for(const item of await fs.readdir(root,{withFileTypes:true})){
    if(!item.isFile()||item.isSymbolicLink()||!allowed.has(item.name)){
      throw new Error('HUB_BOOT_UNEXPECTED_REMOVAL_ENTRY');
    }
  }
}

const BOOT_TASK_DEFAULT = 'Nexowire Hub Boot';
const USER_TASK_DEFAULT = 'Nexowire Hub';

const BootStatusSchema = z.object({
  installed: z.boolean(),
  // Presence is not equivalent to trusted ownership or installation.
  // An ACL-hidden task may report installed=false but is NOT absent.
  taskPresence: z.enum(['present','absent','unverified']),
  startupEnabled: z.boolean(),
  state: z.string(),
  taskName: z.string(),
  userTaskState: z.string(),
  launcher: z.string(),
  secretFile: z.string(),
  pidFile: z.string(),
  pid: z.number().int().positive().nullable(),
});

export type HubBootLifecycleStatus = z.infer<
  typeof BootStatusSchema
>;

export interface HubBootLifecycleOptions
  extends HubLifecycleOptions {
  bootTaskName?: string;
  programDataDir?: string;
  /** Protected cutover journal binds rollback to this exact task instance. */
  cutoverInstallMarker?: string;
}

function assertWindows(): void {
  if (process.platform !== 'win32') {
    throw new Error(
      'Nexowire Hub boot lifecycle requires Windows.',
    );
  }
}

function assertElevated(): void {
  assertWindows();
  if (!isWindowsProcessElevated()) {
    throw new Error(
      'Nexowire Hub boot lifecycle installation requires an elevated Windows process.',
    );
  }
}

function bootTaskName(
  options: HubBootLifecycleOptions,
): string {
  const value =
    options.bootTaskName ??
    options.env?.NEXOWIRE_HUB_BOOT_TASK_NAME ??
    BOOT_TASK_DEFAULT;
  const name = value.trim();
  if (!name || name.length > 128) {
    throw new Error(
      'Hub boot Scheduled Task name must be 1-128 characters.',
    );
  }
  return name;
}

function userTaskName(
  options: HubBootLifecycleOptions,
): string {
  const value =
    options.windowsTaskName ??
    options.env?.NEXOWIRE_HUB_TASK_NAME ??
    USER_TASK_DEFAULT;
  const name = value.trim();
  if (!name || name.length > 128) {
    throw new Error(
      'Hub Scheduled Task name must be 1-128 characters.',
    );
  }
  return name;
}

/** Elevated mutation must never select foreign Scheduled Task names. */
export function assertCanonicalHubBootTaskNames(options:HubBootLifecycleOptions):void {
  if(bootTaskName(options)!==BOOT_TASK_DEFAULT ||
      userTaskName(options)!==USER_TASK_DEFAULT){
    throw new Error('HUB_BOOT_NONCANONICAL_TASK_DENIED');
  }
}

function programDataRoot(
  options: HubBootLifecycleOptions,
): string {
  const base =
    options.programDataDir ??
    options.env?.ProgramData ??
    process.env.ProgramData ??
    'C:\\ProgramData';
  return path.join(base, 'Nexowire', 'hub-boot');
}

function pathsFor(
  options: HubBootLifecycleOptions,
) {
  const root = programDataRoot(options);
  return {
    root,
    launcher: path.join(root, 'launch.ps1'),
    secret: path.join(
      root,
      'control-plane-service-token.machine.dpapi.json',
    ),
    manifest: path.join(root, 'lifecycle.json'),
    pid: path.join(root, 'hub.pid'),
  };
}

function currentUserHubLauncher(
  options: HubBootLifecycleOptions,
): string {
  return path.join(
    options.homeDir ?? os.homedir(),
    '.nexowire',
    'hub-service',
    'launch.ps1',
  );
}

function psLiteral(value: string): string {
  return "'" + value.replaceAll("'", "''") + "'";
}

export function parsePersistedHubLauncherEnvironment(
  launcher: string,
): Record<string, string> {
  const decoded: Record<string, string> = {};
  for (const line of launcher.split(/\r?\n/)) {
    const match =
      /^\$env:([A-Z0-9_]+)='((?:[^']|'')*)'$/.exec(
        line.trim(),
      );
    if (!match) continue;
    decoded[match[1]!] = match[2]!.replaceAll("''", "'");
  }
  return persistedHubEnvironment(decoded);
}

function runtime(
  options: HubBootLifecycleOptions,
): {
  executable: string;
  args: string[];
} {
  const cliEntrypoint =
    options.cliEntrypoint ?? process.argv[1];
  if (!cliEntrypoint) {
    throw new Error(
      'Cannot determine Nexowire CLI entrypoint for Hub boot lifecycle.',
    );
  }
  return {
    executable: options.execPath ?? process.execPath,
    args: [
      ...(options.execArgv ?? process.execArgv),
      cliEntrypoint,
      'http',
    ],
  };
}

function psArgument(value: string): string {
  if (value.includes('"')) {
    throw new Error(
      'Hub boot process arguments must not contain a double quote.',
    );
  }
  return '"' + value + '"';
}

/**
 * Keep the standalone launcher builder inside the same protected state,
 * machine DPAPI and PID boundaries as the elevated install path. Otherwise a
 * caller can accidentally persist the legacy user's writable state to SYSTEM.
 */
export function assertProtectedHubBootLauncherContext(
  env: NodeJS.ProcessEnv,
  pidFile: string,
): void {
  assertProtectedSystemHubStateRoot(env.NEXOWIRE_STATE_DIR);
  const expectedSecret = path.win32.join(
    PROTECTED_HUB_BOOT_ROOT,
    'control-plane-service-token.machine.dpapi.json',
  );
  const expectedPid = path.win32.join(PROTECTED_HUB_BOOT_ROOT,'hub.pid');
  if (
    env.NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_DPAPI_FILE !== expectedSecret ||
    env.NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_FILE !== undefined ||
    env.NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_PLATFORM_NAME !== undefined ||
    // User-Hub skills are outside the audited SYSTEM executable tree.
    // The protected Hub resolves packaged skills from its trusted runtime.
    env.NEXOWIRE_SKILLS_DIR !== undefined ||
    pidFile !== expectedPid
  ) {
    throw new Error('HUB_BOOT_UNPROTECTED_LAUNCHER_CONTEXT');
  }
}

export function buildHubBootLauncher(input: {
  env: NodeJS.ProcessEnv;
  executable: string;
  args: readonly string[];
  pidFile: string;
}): string {
  const env = persistedHubEnvironment(input.env);
  assertProtectedHubBootLauncherContext(env,input.pidFile);
  const lines = [
    "$ErrorActionPreference='Stop'",
    "$ProgressPreference='SilentlyContinue'",
    // A Scheduled Task starts in a fresh process. The caller's isolated
    // task-registration shell is not inherited at AtStartup, so bootstrap
    // PowerShell's module and command lookup with fixed OS paths again.
    "$env:SystemRoot='C:\\Windows'",
    "$env:windir='C:\\Windows'",
    "$env:ComSpec='C:\\Windows\\System32\\cmd.exe'",
    "$env:PATH='C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\WindowsPowerShell\\v1.0'",
    "$env:PSModulePath='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules'",
    MACHINE_STARTUP_ADMISSION_PS,
    windowsProtectedWriterAdmissionPowerShell('SYSTEM_HUB'),
  ];
  // The AtStartup task inherits MACHINE environment, not the elevated
  // install shell's isolated environment. Remove all ambient Nexowire
  // settings before persisting the reviewed, per-launcher allowlist.
  // Otherwise machine-scoped bearer tokens / endpoints / feature toggles
  // could silently grant SYSTEM an unintended service identity.
  lines.push(
    "Get-ChildItem Env: | Where-Object { $_.Name -like 'NEXOWIRE_*' } | " +
    "ForEach-Object { Remove-Item -LiteralPath ('Env:' + $_.Name) -ErrorAction Stop }",
  );
  for (const [name, value] of Object.entries(env).sort(
    ([a], [b]) => a.localeCompare(b),
  )) {
    lines.push(
      '$env:' + name + '=' + psLiteral(value),
    );
  }

  // SYSTEM tasks must not inherit caller/user/machine Node preload hooks.
  lines.push('Remove-Item -Path ' +
    PRIVILEGED_NODE_INJECTION_ENV.map(name=>`Env:${name}`).join(',') +
    ' -ErrorAction SilentlyContinue');
  // Do not inherit a machine or task environment skills override under
  // SYSTEM even if the interactive launcher had no explicit override.
  lines.push('Remove-Item -Path Env:NEXOWIRE_SKILLS_DIR -ErrorAction SilentlyContinue');

  const argumentList =
    '@(' +
    input.args.map((entry) =>
      psLiteral(psArgument(entry)),
    ).join(',') +
    ')';

  lines.push(
    '$pidFile=' + psLiteral(input.pidFile),
    'Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue',
    '$process=Start-Process -FilePath ' +
      psLiteral(input.executable) +
      ' -ArgumentList ' +
      argumentList +
      ' -WindowStyle Hidden -PassThru',
    '$process.Id.ToString() | Set-Content -LiteralPath $pidFile -Encoding ASCII',
    'try {',
    '  $process.WaitForExit()',
    '  exit $process.ExitCode',
    '} finally {',
    '  Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue',
    '}',
    '',
  );
  return lines.join('\r\n');
}

export const hubBootRegisteredTaskIdentityGuard = String.raw`
# Read-only identity gate for an existing SYSTEM Boot and its user Hub task.
# No caller-selected name/path is authoritative for elevated task mutation.
$expectedExe='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
if($null -ne $bootTask){
  if(@($bootTask).Count -ne 1 -or
     [string]$bootTask.TaskPath -cne '\' -or
     [string]$bootTask.TaskName -cne $boot){
    throw 'HUB_BOOT_TASK_IDENTITY_MISMATCH'
  }
  $expectedBootArgs='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $env:NEXOWIRE_HUB_BOOT_LAUNCHER.Replace('"','""') + '"'
  $bootActions=@($bootTask.Actions)
  # A matching principal and action are insufficient: a logon-only or
  # disabled startup trigger cannot provide unattended pre-login recovery.
  $bootTriggers=@($bootTask.Triggers)
  $validStartupTrigger=($bootTriggers.Count -eq 1) -and
    ($null -ne $bootTriggers[0]) -and
    ([string]$bootTriggers[0].CimClass.CimClassName -ceq 'MSFT_TaskBootTrigger') -and
    ([bool]$bootTriggers[0].Enabled)
  $bootSid=[string]$bootTask.Principal.UserId
  try {
    $bootSid=(New-Object System.Security.Principal.NTAccount($bootSid)).Translate([System.Security.Principal.SecurityIdentifier]).Value
  } catch { }
  if($bootActions.Count -ne 1 -or
     -not $validStartupTrigger -or
     [string]$bootActions[0].WorkingDirectory -ne '' -or
     ([string]$bootActions[0].Execute).Trim('"') -ine $expectedExe -or
     [string]$bootActions[0].Arguments -cne $expectedBootArgs -or
     $bootSid -ne 'S-1-5-18' -or
     [string]$bootTask.Principal.LogonType -cne 'ServiceAccount' -or
     [string]$bootTask.Principal.RunLevel -cne 'Highest'){
    throw 'HUB_BOOT_TASK_IDENTITY_MISMATCH'
  }
}
if($null -ne $userTask){
  if(@($userTask).Count -ne 1 -or
     [string]$userTask.TaskPath -cne '\' -or
     [string]$userTask.TaskName -cne $user){
    throw 'HUB_USER_TASK_IDENTITY_MISMATCH'
  }
  $expectedUserArgs='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $env:NEXOWIRE_HUB_USER_LAUNCHER.Replace('"','""') + '"'
  $userActions=@($userTask.Actions)
  $registeredSid=[string]$userTask.Principal.UserId
  try {
    $registeredSid=(New-Object System.Security.Principal.NTAccount($registeredSid)).Translate([System.Security.Principal.SecurityIdentifier]).Value
  } catch { }
  $currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  # Older Nexowire Hub installers registered the *limited user task* with
  # Execute='powershell.exe'. Accept that exact historical spelling ONLY
  # with the first-party description and exact current-owner launcher/SID.
  # The protected SYSTEM Boot task above still requires its absolute shell.
  $userExe=([string]$userActions[0].Execute).Trim('"')
  $canonicalUserExe=$userExe -ieq $expectedExe
  $legacyUserExe=($userExe -ceq 'powershell.exe') -and
    ([string]$userTask.Description -ceq 'Nexowire first-party Hub')
  if($userActions.Count -ne 1 -or
     (-not $canonicalUserExe -and -not $legacyUserExe) -or
     [string]$userActions[0].Arguments -cne $expectedUserArgs -or
     $registeredSid -ne $currentSid -or
     [string]$userTask.Principal.LogonType -cne 'Interactive' -or
     [string]$userTask.Principal.RunLevel -cne 'Limited'){
    throw 'HUB_USER_TASK_IDENTITY_MISMATCH'
  }
}
`;

/**
 * Status-only inspection. Recognized first-party limited-user Hub tasks use
 * the same identity guard as install/uninstall, including historical
 * powershell.exe launchers. Foreign user/Boot task identities remain errors;
 * only a foreign user task without a Boot installation is reportable.
 */
export const hubBootStatusIdentityInspection=[
  '$userTaskIdentityError=$null',
  'try {',
  hubBootRegisteredTaskIdentityGuard,
  '} catch {',
  "  if($null -ne $bootTask -or [string]$_.Exception.Message -cne 'HUB_USER_TASK_IDENTITY_MISMATCH'){throw}",
  "  $userTaskIdentityError='HUB_USER_TASK_IDENTITY_MISMATCH'",
  '}',
].join('\n');

/** Roll back only an exact task registered by this installer invocation. */
export const hubBootRollbackTaskOwnershipGuard=String.raw`
if($bootTask -and [string]$bootTask.Description -cne $marker){
  throw 'HUB_BOOT_ROLLBACK_TASK_NOT_OURS'
}
`;

async function runPowerShellJson<T>(
  script: string,
  env: NodeJS.ProcessEnv,
): Promise<T> {
  assertWindows();
  return await new Promise<T>((resolve, reject) => {
    const child = spawn(
      TRUSTED_POWERSHELL,
      [
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-Command',
        script,
      ],
      {
        windowsHide: true,
        shell:false,cwd:TRUSTED_SYSTEM32,
        env: protectedHubTaskShellEnvironment(env),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) =>
      stdout.push(chunk),
    );
    child.stderr.on('data', (chunk: Buffer) =>
      stderr.push(chunk),
    );
    child.once('error', reject);
    child.once('close', (code) => {
      const out = Buffer.concat(stdout)
        .toString('utf8')
        .trim();
      const err = Buffer.concat(stderr)
        .toString('utf8')
        .trim();
      if ((code ?? -1) !== 0) {
        reject(
          new Error(
            err ||
              out ||
              'PowerShell Hub boot lifecycle command failed.',
          ),
        );
        return;
      }
      try {
        resolve(JSON.parse(out) as T);
      } catch {
        reject(
          new Error(
            'Hub boot Scheduled Task command returned invalid JSON.',
          ),
        );
      }
    });
  });
}

function taskEnv(
  options: HubBootLifecycleOptions,
): NodeJS.ProcessEnv {
  const p = pathsFor(options);
  return {
    ...(options.env ?? process.env),
    NEXOWIRE_HUB_BOOT_TASK_NAME:
      bootTaskName(options),
    NEXOWIRE_HUB_TASK_NAME:
      userTaskName(options),
    NEXOWIRE_HUB_BOOT_LAUNCHER:
      p.launcher,
    NEXOWIRE_HUB_USER_LAUNCHER:
      currentUserHubLauncher(options),
  };
}

async function readPid(
  file: string,
): Promise<number | null> {
  try {
    const raw = (await fs.readFile(file, 'utf8')).trim();
    const pid = Number(raw);
    return Number.isInteger(pid) && pid > 0
      ? pid
      : null;
  } catch {
    return null;
  }
}

function processAlive(pid: number | null): boolean {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitForBootHub(
  port: number,
  pidFile: string,
  timeoutMs = 20_000,
): Promise<number> {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'Hub process did not become ready.';
  while (Date.now() < deadline) {
    const pid = await readPid(pidFile);
    if (pid && processAlive(pid)) {
      try {
        const response = await fetch(
          'http://127.0.0.1:' + port + '/health',
          { signal: AbortSignal.timeout(1_500) },
        );
        if(response.ok){
          // A healthy legacy/unrelated listener is not proof that the
          // protected SYSTEM task owns the TCP socket on this port.
          assertWindowsLocalTcpListenerOwnedByPid(port,pid);
          return pid;
        }
        lastError =
          'Hub health returned HTTP ' +
          response.status +
          '.';
      } catch (error) {
        lastError =
          error instanceof Error
            ? error.message
            : String(error);
      }
    }
    await new Promise((resolve) =>
      setTimeout(resolve, 250),
    );
  }
  throw new Error(
    'Boot Hub did not become healthy: ' +
      lastError,
  );
}

function hardenProgramDataAcl(root: string): void {
  hardenWindowsProgramDataAcl(root);
}

async function writeManifest(
  options: HubBootLifecycleOptions,
  sourceSecretFile: string,
  port: number,
  userTaskPreviousState: string,
): Promise<void> {
  const p = pathsFor(options);
  await fs.writeFile(
    p.manifest,
    JSON.stringify(
      {
        version: 1,
        installedAt: new Date().toISOString(),
        taskName: bootTaskName(options),
        userTaskName: userTaskName(options),
        userTaskPreviousState,
        launcher: p.launcher,
        secretFile: p.secret,
        sourceSecretFile,
        port,
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
}

/**
 * A task hidden by Task Scheduler ACL may appear absent via Get-ScheduledTask.
 * COM distinguishes E_ACCESSDENIED 0x80070005 from true absence 0x80070002
 * without interpreting localized diagnostic text or changing task state.
 */
export const hubBootTaskVisibilityProbe=String.raw`
$bootVisibility='not-installed'
if($null -eq $bootTask){
  try {
    $scheduleService=New-Object -ComObject 'Schedule.Service' -ErrorAction Stop
    $scheduleService.Connect()
    $rootTaskFolder=$scheduleService.GetFolder('\')
    $lookedUpTask=$rootTaskFolder.GetTask($boot)
    $bootVisibility=if($null -ne $lookedUpTask){'identity-unverified'}else{'visibility-unverified'}
  }catch {
    $hresult=[int]$_.Exception.HResult
    if($hresult -eq -2147024894){
      $bootVisibility='not-installed'
    }elseif($hresult -eq -2147024891){
      $bootVisibility='access-denied'
    }else{
      $bootVisibility='visibility-unverified'
    }
  }
}
`;

/**
 * An installer must prove absence, not merely fail to see a protected task.
 * Status calls may display 'access-denied'; all mutation paths fail closed.
 */
/**
 * A legacy task hidden by ACL is not proof that no legacy writer exists.
 * Reuse the same HRESULT-aware COM lookup for the independently named task.
 */
export const hubBootUserTaskVisibilityProbe=hubBootTaskVisibilityProbe
  .replaceAll('$bootTask','$userTask')
  .replaceAll('$bootVisibility','$userVisibility')
  .replaceAll('GetTask($boot)','GetTask($user)');

export const hubBootUserTaskAbsenceGuard=String.raw`
if($null -eq $userTask -and $userVisibility -cne 'not-installed'){
  throw 'HUB_USER_TASK_VISIBILITY_UNVERIFIED'
}
`;

/**
 * Read-only settings proof. Explicit booleans are required: missing fields
 * are not equivalent to false restrictions or to an enabled task.
 */
export const hubBootStartupSettingsProbe=String.raw`
$bootStartupSettingsSafe=$false
$bootStartupEnabled=$false
if($null -ne $bootTask){
  $settingsProof=$bootTask.Settings
  $bootStartupSettingsSafe=($null -ne $settingsProof) -and
    ($settingsProof.Enabled -is [bool]) -and
    ($settingsProof.DisallowStartIfOnBatteries -is [bool]) -and
    (-not $settingsProof.DisallowStartIfOnBatteries) -and
    ($settingsProof.StopIfGoingOnBatteries -is [bool]) -and
    (-not $settingsProof.StopIfGoingOnBatteries) -and
    ($settingsProof.RunOnlyIfIdle -is [bool]) -and
    (-not $settingsProof.RunOnlyIfIdle)
  $bootStartupEnabled=$bootStartupSettingsSafe -and
    $settingsProof.Enabled -and ([string]$bootTask.State -cin @('Ready','Running'))
}
`;

/** No executable SYSTEM task may exist before the old writer is quiesced. */
export const hubBootStagedActivationGuard=String.raw`
if(-not $bootStartupSettingsSafe -or $bootTask.Settings.Enabled -ne $false -or
    [string]$bootTask.State -cne 'Disabled'){
  throw 'HUB_BOOT_STAGED_ACTIVATION_UNVERIFIED'
}
`;

export const hubBootInstallTaskAbsenceGuard=String.raw`
if($null -eq $bootTask -and $bootVisibility -cne 'not-installed'){
  throw 'HUB_BOOT_EXISTING_TASK_VISIBILITY_UNVERIFIED'
}
`;

/**
 * A boolean "installed=false" is NOT proof of task absence when the scheduler
 * returns AccessDenied or cannot verify visibility. Keep the legacy boolean
 * for existing callers but expose the independently verified presence state.
 * "present" means a scheduler task was observed, not that it is owned by us.
 */
export function classifyHubBootTaskPresence(
  installed:boolean,
  state:string,
):'present'|'absent'|'unverified'{
  if(installed||state==='identity-unverified')return 'present';
  if(state==='not-installed')return 'absent';
  return 'unverified';
}

export async function hubBootLifecycleStatus(
  options: HubBootLifecycleOptions = {},
): Promise<HubBootLifecycleStatus> {
  assertWindows();
  const p = pathsFor(options);
  assertProtectedHubBootRoot(p.root);
  // Status is not permission to inspect arbitrary foreign Scheduled Tasks.
  // A same-name root task owned by another principal must never be reported
  // as a successfully installed privileged Hub.
  assertCanonicalHubBootTaskNames(options);
  const result = await runPowerShellJson<{
    installed: boolean;
    startupEnabled: boolean;
    state: string;
    userTaskState: string;
  }>(
    [
      "$ErrorActionPreference='Stop'",
      '$boot=$env:NEXOWIRE_HUB_BOOT_TASK_NAME',
      '$user=$env:NEXOWIRE_HUB_TASK_NAME',
      '$bootTask=Get-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction SilentlyContinue',
      hubBootTaskVisibilityProbe,
      '$userTask=Get-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue',
      // Status is read-only. A legacy user Hub task can still run with a
      // noncanonical executable path when no SYSTEM Boot task exists.
      // Report the mismatch instead of making boot-status unusable; keep the
      // strict identity gate unchanged for boot-install and boot-uninstall.
      hubBootStatusIdentityInspection,
      // Installation's final readback must still be bound to its own marker.
      ...(options.cutoverInstallMarker===undefined?[]:[
        '$marker='+psLiteral(options.cutoverInstallMarker),
        hubBootRollbackTaskOwnershipGuard,
      ]),
      hubBootUserTaskVisibilityProbe,
      hubBootStartupSettingsProbe,
      '$bootState=if($bootTask){([string]$bootTask.State).ToLowerInvariant()}else{$bootVisibility}',
      "$userState=if($userTaskIdentityError){'identity-mismatch'}elseif($userTask){([string]$userTask.State).ToLowerInvariant()}else{$userVisibility}",
      '[pscustomobject]@{installed=($null-ne$bootTask);startupEnabled=$bootStartupEnabled;state=$bootState;userTaskState=$userState}|ConvertTo-Json -Compress',
    ].join('\n'),
    taskEnv(options),
  );
  const pid = await readPid(p.pid);
  return BootStatusSchema.parse({
    installed: result.installed,
    startupEnabled: result.startupEnabled,
    taskPresence: classifyHubBootTaskPresence(result.installed,result.state),
    state: result.state,
    taskName: bootTaskName(options),
    userTaskState: result.userTaskState,
    launcher: p.launcher,
    secretFile: p.secret,
    pid: result.installed && pid && processAlive(pid) ? pid : null,
    pidFile: p.pid,
  });
}

const HubBootHandoffReceiptSchema=z.discriminatedUnion('ok',[
  z.object({
    ok:z.literal(true),legacyMutationAttempted:z.boolean(),systemStartAttempted:z.literal(true),
  }).strict(),
  z.object({
    ok:z.literal(false),legacyMutationAttempted:z.boolean(),systemStartAttempted:z.boolean(),
    error:z.string().min(1),
  }).strict(),
]);

/**
 * A pre-handoff failure is not permission to undo another actor's task state.
 * Missing receipts or an attempted SYSTEM start require independently verified
 * recovery; the new Hub might already have written to the protected state.
 */
export function classifyHubBootHandoffFailure(receipt:unknown):
'rollback-boot-only'|'rollback-boot-and-legacy'|'preserve-for-recovery'{
  const parsed=HubBootHandoffReceiptSchema.safeParse(receipt);
  if(!parsed.success||parsed.data.systemStartAttempted)return 'preserve-for-recovery';
  return parsed.data.legacyMutationAttempted?'rollback-boot-and-legacy':'rollback-boot-only';
}

/**
 * A healthy socket before final task readback is not proof of a completed
 * handoff. The recorded Boot must still be runnable and its old writer
 * must remain disabled/absent. Never convert an uncertain activation into
 * successful installation; the caller retains recovery evidence.
 */
export function assertHubBootActivationReadback(
  status:Pick<HubBootLifecycleStatus,'installed'|'taskPresence'|'state'|'startupEnabled'|'userTaskState'|'pid'>,
  healthyPid:number,
):void {
  if(!status.installed||status.taskPresence!=='present'||status.state!=='running'||
     status.startupEnabled!==true||status.pid!==healthyPid||
     !['disabled','not-installed'].includes(status.userTaskState)){
    throw new Error('HUB_BOOT_FINAL_ACTIVATION_UNVERIFIED');
  }
}

export async function installHubBootLifecycle(
  options: HubBootLifecycleOptions = {},
): Promise<HubBootLifecycleStatus> {
  // A direct boot-install must not bypass AI-02's denied controlled cutover.
  assertNewSystemHubCutoverAdmission();
  assertElevated();
  assertCanonicalHubBootTaskNames(options);
  const installMarker=options.cutoverInstallMarker??
    'Nexowire pre-logon Hub install '+randomUUID();
  if(!/^Nexowire pre-logon Hub install [0-9a-f-]{36}$/.test(installMarker)){
    throw new Error('HUB_BOOT_INSTALL_MARKER_UNTRUSTED');
  }
  const protectedBootRoot=pathsFor(options).root;
  assertProtectedHubBootRoot(protectedBootRoot);
  verifyHubBootSharedAncestorTrust();
  // A protected Hub Boot child is not safe if an untrusted account can
  // rename or replace its parent. Check owner, write/delete/DACL rights and
  // reparse status before reading any user or machine DPAPI credentials.
  verifyWindowsPrivateAcl(path.win32.dirname(protectedBootRoot));
  // Do not create/overwrite protected startup state during unresolved recovery.
  assertMachineStartupStateReadOnly();
  // Fail before reading/writing protected DPAPI secrets or touching tasks:
  // a running legacy Stack would respawn its old Hub on the same port.
  await assertNoLegacyStackSupervisor(options.env ?? process.env);
  // A protected task must NEVER persist a Node/CLI command pointing into
  // user-writable AppData, a staging directory, or an untrusted ProgramData
  // package. Validate the executable and complete local code tree before
  // unsealing or writing any control-plane/DPAPI secrets.
  const rt = runtime(options);
  assertNoPrivilegedNodeStartupFlags(options.execArgv ?? process.execArgv);
  assertWindowsPrivilegedRuntimeTrusted({
    executable: rt.executable,
    cliEntrypoint: options.cliEntrypoint ?? process.argv[1]!,
    env: options.env ?? process.env,
  });

  // Fail BEFORE any DPAPI credential read or launcher overwrite if a root
  // task matching our canonical name actually belongs to different code.
  const taskPreflight = await runPowerShellJson<{ok:true;legacyState:string}>([
    "$ErrorActionPreference='Stop'",
    '$boot=$env:NEXOWIRE_HUB_BOOT_TASK_NAME',
    '$user=$env:NEXOWIRE_HUB_TASK_NAME',
    "$bootTask=Get-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction SilentlyContinue",
    hubBootTaskVisibilityProbe,
    "$userTask=Get-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue",
    hubBootUserTaskVisibilityProbe,
    hubBootUserTaskAbsenceGuard,
    hubBootRegisteredTaskIdentityGuard,
    hubBootInstallTaskAbsenceGuard,
    // Upgrading a preexisting SYSTEM Boot task requires a separately
    // backed-up owner-approved migration; do not overwrite it in place.
    "if($null -ne $bootTask){throw 'HUB_BOOT_EXISTING_TASK_INSTALL_DENIED'}",
    "$legacyState=if($userTask){[string]$userTask.State}else{'NotInstalled'}",
    "if($legacyState -notin @('Running','Ready','Disabled','NotInstalled')){throw 'HUB_USER_TASK_UNEXPECTED_STATE'}",
    '[pscustomobject]@{ok=$true;legacyState=$legacyState}|ConvertTo-Json -Compress',
  ].join('\n'),taskEnv(options));

  const currentLauncher =
    currentUserHubLauncher(options);
  const launcherText = await fs.readFile(
    currentLauncher,
    'utf8',
  );
  const sourceEnv =
    parsePersistedHubLauncherEnvironment(
      launcherText,
    );
  // Reject malformed configuration before protected directory creation,
  // machine DPAPI sealing or launcher replacement.
  // Keep the original interactive Hub launcher untouched for rollback.
  // The SYSTEM task can use only a separately migrated ProgramData copy whose
  // private receipt binds both old and new state trees, checked read-only.
  // Missing/invalid receipts fail before any current-user DPAPI secret unseal.
  const protectedStateRoot=assertProtectedSystemHubStateRoot(
    await verifyProtectedSystemHubCutoverReadOnly(sourceEnv.NEXOWIRE_STATE_DIR??''),
  );
  verifyWindowsPrivateAcl(path.win32.dirname(protectedStateRoot));
  verifyWindowsPrivateAcl(protectedStateRoot);
  verifyWindowsPrivateAcl(path.win32.join(protectedStateRoot,'idempotency-records.sqlite'));
  const rawPort=sourceEnv.NEXOWIRE_HTTP_PORT??'43110';
  const port=Number(rawPort);
  if(!Number.isInteger(port)||port<1||port>65_535){
    throw new Error('Existing Hub has an invalid HTTP port.');
  }
  const sourceSecretFile =
    sourceEnv
      .NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_DPAPI_FILE;
  if (!sourceSecretFile) {
    throw new Error(
      'Hub boot install requires an existing current-user DPAPI control-plane service-token source.',
    );
  }

  const sourceSecretMetadata =
    inspectProtectedSecretFile(sourceSecretFile);
  if (
    sourceSecretMetadata.protection !==
    'windows-dpapi-current-user'
  ) {
    throw new Error(
      'Hub boot install expected the existing service token to use current-user DPAPI.',
    );
  }
  const serviceToken = readProtectedSecretFile(
    sourceSecretFile,
    'control-plane-service-token',
    'control-plane service token',
  );

  const p = pathsFor(options);
  // In-place reinstall would overwrite an existing SYSTEM launcher and
  // DPAPI secret BEFORE the Task Scheduler transaction/rollback begins.
  // Exclusively create a new root; never touch an existing installation.
  try {
    await fs.mkdir(p.root,{mode:0o700});
  } catch(error){
    if((error as NodeJS.ErrnoException).code==='EEXIST'){
      throw new Error('HUB_BOOT_EXISTING_ROOT_INSTALL_DENIED');
    }
    throw error;
  }
  // Stage files in one recoverable phase: a DPAPI or launcher write failure
  // must not leave an undeployable, permanently blocking protected root.
  try {
    hardenProgramDataAcl(p.root);
    await writeProtectedSecretFile(
      p.secret,
      'control-plane-service-token',
      serviceToken,
      {
        overwrite: true,
        scope: 'local-machine',
      },
    );

    const env: NodeJS.ProcessEnv = {
      ...sourceEnv,
      // Never carry the original user's writable state path into SYSTEM.
      NEXOWIRE_STATE_DIR:protectedStateRoot,
      NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_DPAPI_FILE:
        p.secret,
    };
    delete env.NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_FILE;
    delete env.NEXOWIRE_CONTROL_PLANE_SERVICE_TOKEN_PLATFORM_NAME;
    // A former user's writable skills catalog cannot become a SYSTEM input.
    delete env.NEXOWIRE_SKILLS_DIR;

    await fs.writeFile(
      p.launcher,
      buildHubBootLauncher({
        env,
        executable: rt.executable,
        args: rt.args,
        pidFile: p.pid,
      }),
      'utf8',
    );

    hardenProgramDataAcl(p.root);
    verifyHubBootSharedAncestorTrust();
  } catch (stageError) {
    try {
      verifyHubBootSharedAncestorTrust();
      verifyWindowsPrivateAcl(path.win32.dirname(p.root));
      await assertHubBootRootSafeToRemove(p.root);
      verifyWindowsPrivateAcl(p.root);
      await fs.rm(p.root,{recursive:true,force:true});
    } catch (cleanupError) {
      // Preserve files when their ownership is uncertain; never delete
      // another install's directory just to hide the original error.
      throw new AggregateError([stageError,cleanupError],'HUB_BOOT_STAGE_CLEANUP_FAILED');
    }
    throw stageError;
  }

  const envForTask = taskEnv(options);
  // An exclusive ephemeral task marker prevents a failed install from
  // unregistering another process's same-name task during rollback.
  let switched = false;
  let handoffReceipt:z.infer<typeof HubBootHandoffReceiptSchema>|null=null;
  try {
    // The PowerShell transaction can modify the user task before a later
    // command fails, so rollback must be armed before the first mutation.
    switched = true;
    handoffReceipt=HubBootHandoffReceiptSchema.parse(await runPowerShellJson<unknown>(
      [
        "$ErrorActionPreference='Stop'",
        "$legacyMutationAttempted=$false",
        "$systemStartAttempted=$false",
        "try {",
        '$boot=$env:NEXOWIRE_HUB_BOOT_TASK_NAME',
        '$user=$env:NEXOWIRE_HUB_TASK_NAME',
        '$marker='+psLiteral(installMarker),
        '$expectedLegacyState='+psLiteral(taskPreflight.legacyState),
        '$port='+String(port),
        '$launcher=$env:NEXOWIRE_HUB_BOOT_LAUNCHER',
        '$argument=\'-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "\' + $launcher.Replace(\'"\',\'""\') + \'"\'',
        "$action=New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' -Argument $argument",
        '$trigger=New-ScheduledTaskTrigger -AtStartup',
        "$principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest",
        '$settings=New-ScheduledTaskSettingsSet -Disable -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -MultipleInstances IgnoreNew',
        "$bootTask=Get-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction SilentlyContinue",
        hubBootTaskVisibilityProbe,
        "$userTask=Get-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue",
        hubBootUserTaskVisibilityProbe,
        hubBootUserTaskAbsenceGuard,
        hubBootRegisteredTaskIdentityGuard,
        hubBootInstallTaskAbsenceGuard,
        "if($null -ne $bootTask){throw 'HUB_BOOT_EXISTING_TASK_INSTALL_DENIED'}",
        "$actualLegacyState=if($userTask){[string]$userTask.State}else{'NotInstalled'}",
        "if($actualLegacyState -cne $expectedLegacyState){throw 'HUB_USER_TASK_STATE_RACE'}",
        // No -Force: a concurrent registration must fail rather than replace.
        'Register-ScheduledTask -TaskName $boot -TaskPath \\ -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $marker|Out-Null',
        // Read back the *registered* task, not the plan or our preflight
        // object. A replaced action, logon trigger or principal must be
        // rejected before stopping the old Hub or launching privileged code.
        '$bootTask=Get-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction Stop',
        '$userTask=Get-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue',
        hubBootUserTaskVisibilityProbe,
        hubBootUserTaskAbsenceGuard,
        hubBootRegisteredTaskIdentityGuard,
        hubBootRollbackTaskOwnershipGuard,
        hubBootStartupSettingsProbe,
        // An unexpectedly enabled task might already have run. Treat that
        // as an uncertain SYSTEM activation rather than a pre-start failure.
        "try {",hubBootStagedActivationGuard,
        "} catch { $systemStartAttempted = $true; throw }",
        // The user's task can be replaced or change state between the
        // pre-registration preflight and this post-registration readback.
        // Never stop a different or newly Running task on stale evidence.
        "$actualLegacyState=if($userTask){[string]$userTask.State}else{'NotInstalled'}",
        "if($actualLegacyState -cne $expectedLegacyState){throw 'HUB_USER_TASK_STATE_RACE'}",
        'if($userTask){',
        "$legacyMutationAttempted=$true",
        '  Stop-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue',
        '  Disable-ScheduledTask -TaskName $user -TaskPath \\ | Out-Null',
        '}',
        // An orphan Node listener must never race the SYSTEM Hub handoff.
        '$deadline=(Get-Date).AddSeconds(15)',
        'do {',
        '  $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -eq $port })',
        '  if($listeners.Count -eq 0){break}',
        '  Start-Sleep -Milliseconds 250',
        '} while((Get-Date) -lt $deadline)',
        "if($listeners.Count -gt 0){throw 'HUB_LEGACY_PORT_STILL_OWNED'}",
        // Recheck ownership and disabled staging after the legacy port drain.
        // Activation begins at Enable, not at the subsequent explicit Start:
        // StartWhenAvailable may dispatch the task as soon as it is enabled.
        '$bootTask=Get-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction Stop',
        '$userTask=Get-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue',
        hubBootUserTaskVisibilityProbe,
        hubBootUserTaskAbsenceGuard,
        hubBootRegisteredTaskIdentityGuard,
        hubBootRollbackTaskOwnershipGuard,
        hubBootStartupSettingsProbe,
        "try {",hubBootStagedActivationGuard,
        "} catch { $systemStartAttempted = $true; throw }",
        "$quiescedLegacyState=if($userTask){[string]$userTask.State}else{'NotInstalled'}",
        "if(($expectedLegacyState -eq 'NotInstalled' -and $quiescedLegacyState -cne 'NotInstalled') -or ($expectedLegacyState -ne 'NotInstalled' -and $quiescedLegacyState -cne 'Disabled')){throw 'HUB_USER_TASK_STATE_RACE'}",
        "$systemStartAttempted=$true",
        'Enable-ScheduledTask -TaskName $boot -TaskPath \\ | Out-Null',
        '$bootTask=Get-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction Stop',
        '$userTask=Get-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue',
        hubBootUserTaskVisibilityProbe,
        hubBootUserTaskAbsenceGuard,
        hubBootRegisteredTaskIdentityGuard,
        hubBootRollbackTaskOwnershipGuard,
        hubBootStartupSettingsProbe,
        "if(-not $bootStartupEnabled){throw 'HUB_BOOT_ACTIVATION_UNVERIFIED'}",
        "$quiescedLegacyState=if($userTask){[string]$userTask.State}else{'NotInstalled'}",
        "if(($expectedLegacyState -eq 'NotInstalled' -and $quiescedLegacyState -cne 'NotInstalled') -or ($expectedLegacyState -ne 'NotInstalled' -and $quiescedLegacyState -cne 'Disabled')){throw 'HUB_USER_TASK_STATE_RACE'}",
        'Start-ScheduledTask -TaskName $boot -TaskPath \\',
        "[pscustomobject]@{ok=$true;legacyMutationAttempted=$legacyMutationAttempted;systemStartAttempted=$systemStartAttempted}|ConvertTo-Json -Compress",
        "} catch {",
        "[pscustomobject]@{ok=$false;legacyMutationAttempted=$legacyMutationAttempted;systemStartAttempted=$systemStartAttempted;error=[string]$_.Exception.Message}|ConvertTo-Json -Compress",
        "}",
      ].join('\n'),
      envForTask,
    ));
    if(!handoffReceipt.ok)throw new Error(handoffReceipt.error);
    const healthyPid=await waitForBootHub(port, p.pid);
    await writeManifest(
      options,
      sourceSecretFile,
      port,
      taskPreflight.legacyState,
    );
    hardenProgramDataAcl(p.root);
    const finalStatus=await hubBootLifecycleStatus({...options,cutoverInstallMarker:installMarker});
    assertHubBootActivationReadback(finalStatus,healthyPid);
    assertWindowsLocalTcpListenerOwnedByPid(port,healthyPid);
    return finalStatus;
  } catch (error) {
    const disposition=classifyHubBootHandoffFailure(handoffReceipt);
    if(switched&&disposition==='preserve-for-recovery'){
      // A lost receipt or attempted SYSTEM start cannot establish that no
      // writes occurred. Keep the protected launcher, task and both trees
      // for the independently verified cutover recovery path.
      throw new Error('HUB_BOOT_HANDOFF_RECOVERY_REQUIRED',{cause:error});
    }
    let taskRollbackFailure:unknown=null;
    if (switched) {
      try {
        await runPowerShellJson<{ ok: true }>(
          [
            "$ErrorActionPreference='Stop'",
            '$boot=$env:NEXOWIRE_HUB_BOOT_TASK_NAME',
            '$user=$env:NEXOWIRE_HUB_TASK_NAME',
            '$marker='+psLiteral(installMarker),
            '$expectedLegacyState='+psLiteral(taskPreflight.legacyState),
            '$restoreLegacyState='+(disposition==='rollback-boot-and-legacy'?'$true':'$false'),
            "$bootTask=Get-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction SilentlyContinue",
            hubBootTaskVisibilityProbe,
            "$userTask=Get-ScheduledTask -TaskName $user -TaskPath \\ -ErrorAction SilentlyContinue",
            hubBootUserTaskVisibilityProbe,
            hubBootUserTaskAbsenceGuard,
            hubBootRegisteredTaskIdentityGuard,
            hubBootInstallTaskAbsenceGuard,
            hubBootRollbackTaskOwnershipGuard,
            // A legacy state changed after our mutation attempt is not a
            // fresh authorization to restore the old preflight state.
            "if($restoreLegacyState -and ($null -eq $userTask -or [string]$userTask.State -cne 'Disabled')){throw 'HUB_USER_TASK_ROLLBACK_STATE_UNVERIFIED'}",
            'if($bootTask){',
            hubBootStartupSettingsProbe,
            // Even a pre-Enable receipt is insufficient if an external actor
            // has activated/replaced the staged task. Preserve for recovery.
            hubBootStagedActivationGuard,
            '  Stop-ScheduledTask -TaskName $boot -TaskPath \\ -ErrorAction SilentlyContinue',
            '  Unregister-ScheduledTask -TaskName $boot -TaskPath \\ -Confirm:$false',
            '  if($userTask -and $restoreLegacyState){',
            "    if($expectedLegacyState -ne 'Disabled' -and $expectedLegacyState -ne 'NotInstalled'){Enable-ScheduledTask -TaskName $user -TaskPath \\ | Out-Null}",
            "    if($expectedLegacyState -eq 'Running'){Start-ScheduledTask -TaskName $user -TaskPath \\}",
            '  }',
            '}',
            '[pscustomobject]@{ok=$true}|ConvertTo-Json -Compress',
          ].join('\n'),
          envForTask,
        );
      } catch(rollbackError) {
        taskRollbackFailure=rollbackError;
      }
    }
    // If task rollback failed, the new launcher may still be in use;
    // preserve evidence instead of destroying a potentially live source.
    if(taskRollbackFailure===null){
      try {
        verifyHubBootSharedAncestorTrust();
        verifyWindowsPrivateAcl(path.win32.dirname(p.root));
        await assertHubBootRootSafeToRemove(p.root);
        verifyWindowsPrivateAcl(p.root);
        await fs.rm(p.root,{recursive:true,force:true});
      } catch(cleanupError){
        throw new AggregateError([error,cleanupError],'HUB_BOOT_ROLLBACK_CLEANUP_FAILED');
      }
    }
    if(taskRollbackFailure!==null){
      throw new AggregateError([error,taskRollbackFailure],'HUB_BOOT_TASK_ROLLBACK_FAILED');
    }
    throw error;
  }
}

/**
 * Direct uninstall previously stopped the protected writer, unregistered its
 * task, restored the legacy writer and deleted the launcher without proving
 * the two durable state trees were still equivalent. That bypassed controlled
 * recovery and could re-expose stale idempotency records after SYSTEM writes.
 * Keep the public entrypoint, but require the independently verified cutover
 * recovery workflow. Do not implement a second rollback or cleanup authority.
 */
export async function uninstallHubBootLifecycle(
  options: HubBootLifecycleOptions = {},
): Promise<{
  removed: boolean;
  taskName: string;
  userHubRestored: boolean;
}> {
  assertCanonicalHubBootTaskNames(options);
  return requireWindowsProtectedWriterAdmission('SYSTEM_HUB',new Error('HUB_BOOT_UNINSTALL_COORDINATED_RECOVERY_REQUIRED'));
}

export interface WindowsRebootAgentTaskEvidence {
  installed: boolean;
  systemIdentity: boolean;
  bootTrigger: boolean;
  interactiveOnly: boolean;
  /** Explicit scheduler enabled-state readback; absent is unverified. */
  taskEnabled?: boolean;
}

export interface WindowsUnattendedRebootEvidence {
  systemHubInstalled: boolean;
  systemHubTaskState?: string;
  systemHubStartupEnabled?: boolean;
  legacyHubTaskState?: string;
  agent: WindowsRebootAgentTaskEvidence;
  autoAdminLogon: boolean;
}

export type WindowsRebootBlocker =
  | 'SYSTEM_HUB_BOOT_NOT_INSTALLED'
  | 'SYSTEM_HUB_BOOT_VISIBILITY_UNVERIFIED'
  | 'SYSTEM_HUB_BOOT_STARTUP_UNVERIFIED'
  | 'LEGACY_HUB_QUIESCENCE_UNVERIFIED'
  | 'NATIVE_AGENT_NOT_INSTALLED'
  | 'NATIVE_AGENT_LOGON_ONLY'
  | 'NATIVE_AGENT_PRELOGIN_IDENTITY_UNVERIFIED'
  | 'NATIVE_AGENT_STARTUP_DISABLED_OR_UNVERIFIED'
  | 'PRELOGIN_REMOTE_RECOVERY_NOT_VERIFIED';

/**
 * Task Scheduler configuration is NOT remote recovery evidence. In particular
 * an interactive logon task cannot bring the Agent online at the sign-in
 * screen. Never certify an unattended reboot solely from task metadata.
 */
export function assessWindowsUnattendedRebootReadiness(
  evidence: WindowsUnattendedRebootEvidence,
): WindowsUnattendedRebootEvidence & {
  startupTopologyReady: boolean;
  remoteRebootAccepted: false;
  blockers: WindowsRebootBlocker[];
} {
  const blockers:WindowsRebootBlocker[]=[];
  if(!evidence.systemHubInstalled){
    blockers.push(evidence.systemHubTaskState && evidence.systemHubTaskState!=='not-installed'
      ? 'SYSTEM_HUB_BOOT_VISIBILITY_UNVERIFIED'
      : 'SYSTEM_HUB_BOOT_NOT_INSTALLED');
  } else if(evidence.systemHubStartupEnabled!==true ||
      !['ready','running'].includes(evidence.systemHubTaskState??'')){
    blockers.push('SYSTEM_HUB_BOOT_STARTUP_UNVERIFIED');
  }
  if(evidence.systemHubInstalled&&!['disabled','not-installed'].includes(evidence.legacyHubTaskState??'')){
    blockers.push('LEGACY_HUB_QUIESCENCE_UNVERIFIED');
  }
  if(!evidence.agent.installed) {
    blockers.push('NATIVE_AGENT_NOT_INSTALLED');
  } else if(evidence.agent.interactiveOnly || !evidence.agent.bootTrigger) {
    blockers.push('NATIVE_AGENT_LOGON_ONLY');
  } else if(!evidence.agent.systemIdentity) {
    blockers.push('NATIVE_AGENT_PRELOGIN_IDENTITY_UNVERIFIED');
  } else if(evidence.agent.taskEnabled!==true){
    blockers.push('NATIVE_AGENT_STARTUP_DISABLED_OR_UNVERIFIED');
  }
  const startupTopologyReady=blockers.length===0;
  // Physical pre-login/off-network reconnect, credential availability and
  // rollback must be observed after the first controlled boot. A scheduler
  // declaration and AutoAdminLogon alone cannot establish that fact.
  blockers.push('PRELOGIN_REMOTE_RECOVERY_NOT_VERIFIED');
  return {...evidence,startupTopologyReady,remoteRebootAccepted:false,blockers};
}

/**
 * Strictly read-only Windows reboot preflight. No services, tasks, credentials,
 * Winlogon settings, UAC or desktop state are modified.
 */
export async function inspectWindowsUnattendedRebootReadiness(
  options:HubBootLifecycleOptions={},
):Promise<ReturnType<typeof assessWindowsUnattendedRebootReadiness>> {
  const boot=await hubBootLifecycleStatus(options);
  const probe=await runPowerShellJson<{
    agent:WindowsRebootAgentTaskEvidence;
    autoAdminLogon:boolean;
  }>([
    "$ErrorActionPreference='Stop'",
    "$task=Get-ScheduledTask -TaskName 'Nexowire Native Agent' -TaskPath '\\' -ErrorAction SilentlyContinue",
    "$agentPresent=($null -ne $task)",
    "$systemIdentity=$false",
    "$bootTrigger=$false",
    "$interactiveOnly=$false",
    "$taskEnabled=$false",
    "if($agentPresent){",
    "  $account=([string]$task.Principal.UserId).ToUpperInvariant()",
    "  $logon=[string]$task.Principal.LogonType",
    "  $systemIdentity=(($account -eq 'S-1-5-18' -or $account -eq 'SYSTEM' -or $account -eq 'NT AUTHORITY\\SYSTEM') -and $logon -eq 'ServiceAccount')",
    "  $bootTrigger=@($task.Triggers | Where-Object { $_.CimClass.CimClassName -ceq 'MSFT_TaskBootTrigger' -and ($_.Enabled -is [bool]) -and $_.Enabled }).Count -gt 0",
    "  $taskEnabled=(@($task).Count -eq 1 -and [string]$task.TaskPath -ceq '\\' -and [string]$task.TaskName -ceq 'Nexowire Native Agent' -and ($task.Settings.Enabled -is [bool]) -and $task.Settings.Enabled -and [string]$task.State -cin @('Ready','Running'))",
    "  $interactiveOnly=($logon -eq 'Interactive')",
    "}",
    "$winlogon=Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -ErrorAction Stop",
    "$auto=([string]$winlogon.AutoAdminLogon -eq '1')",
    "[pscustomobject]@{agent=[pscustomobject]@{installed=$agentPresent;systemIdentity=$systemIdentity;bootTrigger=$bootTrigger;interactiveOnly=$interactiveOnly;taskEnabled=$taskEnabled};autoAdminLogon=$auto}|ConvertTo-Json -Depth 4 -Compress",
  ].join('\n'),taskEnv(options));
  return assessWindowsUnattendedRebootReadiness({
    systemHubInstalled:boot.installed,
    systemHubTaskState:boot.state,
    systemHubStartupEnabled:boot.startupEnabled,
    legacyHubTaskState:boot.userTaskState,
    agent:probe.agent,
    autoAdminLogon:probe.autoAdminLogon,
  });
}

export async function runHubBootLifecycleCommand(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<void> {
  const action = args[0] ?? 'boot-status';
  const options: HubBootLifecycleOptions = {
    env,
  };
  let result: unknown;
  switch (action) {
    case 'boot-install':
      result =
        await installHubBootLifecycle(options);
      break;
    case 'boot-status':
      result =
        await hubBootLifecycleStatus(options);
      break;
    case 'reboot-readiness':
      result =
        await inspectWindowsUnattendedRebootReadiness(options);
      break;
    case 'boot-uninstall':
      result =
        await uninstallHubBootLifecycle(options);
      break;
    default:
      throw new Error(
        'Usage: nexowire hub [boot-install|boot-status|reboot-readiness|boot-uninstall]',
      );
  }
  process.stdout.write(
    JSON.stringify(result, null, 2) + '\n',
  );
}
