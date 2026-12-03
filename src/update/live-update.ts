import {requireWindowsProtectedWriterAdmission} from '../security/windows-protected-writer-admission.js';
import { createHash, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as z from 'zod';
import { NEXOWIRE_VERSION } from '../version.js';
import type { PrivilegedBrokerClient } from '../agent/privileged-broker-client.js';
import {
  PrivateLifecycleLockError,
  withPrivateDesktopProcessLock,
} from '../agent/windows-private-desktop-lock.js';
import {renderWindowsAgentStartupGuard} from './windows-agent-startup.js';
import {renderWindowsHubSqliteReaderGuard} from './windows-hub-sqlite-guard.js';

const REPOSITORY = 'Naveax/Nexowire';
const LATEST_RELEASE_URL =
  'https://api.github.com/repos/' + REPOSITORY + '/releases/latest';
const LIVE_UPDATE_SYSTEM32='C:\\Windows\\System32';
const LIVE_UPDATE_POWERSHELL=LIVE_UPDATE_SYSTEM32+'\\WindowsPowerShell\\v1.0\\powershell.exe';

/** Preserve owner-profile references, never executable/module hooks or secrets. */
export function isolatedLiveUpdateEnvironment(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return {
    SystemRoot: 'C:\\Windows', windir: 'C:\\Windows',
    ComSpec: LIVE_UPDATE_SYSTEM32+'\\cmd.exe',
    PATH: LIVE_UPDATE_SYSTEM32+';C:\\Windows',
    PSModulePath: LIVE_UPDATE_SYSTEM32+'\\WindowsPowerShell\\v1.0\\Modules',
    ...(env.USERPROFILE ? {USERPROFILE: env.USERPROFILE} : {}),
    ...(env.LOCALAPPDATA ? {LOCALAPPDATA: env.LOCALAPPDATA} : {}),
  };
}

const UpdateStateSchema = z.object({
  schemaVersion: z.literal(1),
  state: z.enum([
    'idle',
    'checking',
    'staging',
    'cutover_scheduled',
    'succeeded',
    'rolled_back',
    'rollback_failed',
    'failed',
  ]),
  currentVersion: z.string(),
  targetVersion: z.string().nullable(),
  buildId: z.string().nullable(),
  targetRoot: z.string().nullable(),
  machineComponentsPending: z.boolean(),
  agentStartupVerified: z.boolean().default(false),
  activeConnectionVerified: z.literal(false).default(false),
  updatedAt: z.string(),
  error: z.string().nullable(),
});

export type LiveUpdateState = z.infer<typeof UpdateStateSchema>;

export interface ReleaseInfo {
  version: string;
  tag: string;
  htmlUrl: string;
  publishedAt: string | null;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  release: ReleaseInfo;
}

/**
 * Pending before cutover means the machine-side version is NOT yet verified.
 * A missing Broker is unknown, not proof that installed machine components
 * already match the staged user runtime. The Windows helper independently
 * recomputes the final pending flag from installed machine tasks.
 */
export function machineComponentsPendingBeforeCutover(
  targetVersion: string,
  probe: {reachable:boolean; elevated:boolean; version:string|null} | null,
): boolean {
  return !probe || !probe.reachable || !probe.elevated ||
    probe.version !== targetVersion;
}

export interface LiveUpdateOptions {
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  localAppData?: string;
  tempDir?: string;
  privilegedBroker?: PrivilegedBrokerClient;
  /** Existing stable request UUID, forwarded to the Broker's independent effect CAS. */
  operationId?: string;
  /** Automatic mode refuses a partial user-only cutover if the machine Broker is unavailable. */
  requireMachineUpdate?: boolean;
}

function safeVersion(value: string): string {
  const version = value.trim().replace(/^v/, '');
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error('Unsupported Nexowire release version: ' + value);
  }
  return version;
}

export function compareReleaseVersions(a: string, b: string): number {
  const left = safeVersion(a).split('.').map(Number);
  const right = safeVersion(b).split('.').map(Number);
  for (let index = 0; index < 3; index++) {
    const delta = left[index]! - right[index]!;
    if (delta !== 0) return delta < 0 ? -1 : 1;
  }
  return 0;
}

export function parseWindowsChecksumFile(
  text: string,
): Map<string, string> {
  const result = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const match = /^([a-fA-F0-9]{64})\s{2}(.+)$/.exec(line.trim());
    if (!match) {
      throw new Error('Invalid Windows checksum line: ' + line);
    }
    result.set(match[2]!, match[1]!.toLowerCase());
  }
  return result;
}

export function parseWindowsSetupMetadata(text: string): {
  version: string;
  buildId: string;
} {
  const version = /set "NX_VERSION=([^"]+)"/i.exec(text)?.[1];
  const buildId = /set "NX_BUILD_ID=([^"]+)"/i.exec(text)?.[1];
  if (!version || !buildId) {
    throw new Error('Nexowire Windows setup metadata is incomplete.');
  }
  const normalized = safeVersion(version);
  if (!new RegExp(
    '^' + normalized.replaceAll('.', '\\.') + '-[a-f0-9]{12}$',
    'i',
  ).test(buildId)) {
    throw new Error('Nexowire Windows build ID is invalid.');
  }
  return { version: normalized, buildId };
}

function localAppData(options: LiveUpdateOptions): string {
  const value =
    options.localAppData ??
    options.env?.LOCALAPPDATA ??
    process.env.LOCALAPPDATA;
  if (!value?.trim()) {
    throw new Error('LOCALAPPDATA is required for Nexowire live update.');
  }
  return path.resolve(value);
}

function updateRoot(options: LiveUpdateOptions): string {
  return path.join(localAppData(options), 'Nexowire', 'update');
}

function statePath(options: LiveUpdateOptions): string {
  return path.join(updateRoot(options), 'status.json');
}

// Release discovery is observational. Never share a writable file with the
// cutover/rollback state machine, including when that state is idle.
function releaseCheckPath(options: LiveUpdateOptions): string {
  return path.join(updateRoot(options), 'latest-release.json');
}

function machineReconciliationPath(options: LiveUpdateOptions): string {
  return path.join(updateRoot(options), 'machine-reconciled.json');
}

const ReleaseCheckCacheSchema = z.object({
  schemaVersion: z.literal(1),
  latestVersion: z.string().regex(/^\d+\.\d+\.\d+$/),
  checkedAt: z.string(),
});

const MachineReconciliationSchema = z.object({
  schemaVersion: z.literal(1),
  buildId: z.string(),
  targetVersion: z.string(),
  targetRoot: z.string(),
  succeededUpdatedAt: z.string(),
});

function sameSuccessfulCutover(
  state: LiveUpdateState,
  marker: z.infer<typeof MachineReconciliationSchema>,
): boolean {
  return state.state === 'succeeded' && state.machineComponentsPending &&
    state.buildId === marker.buildId &&
    state.targetVersion === marker.targetVersion &&
    state.targetRoot === marker.targetRoot &&
    state.updatedAt === marker.succeededUpdatedAt;
}

async function cachedMachineReconciliation(options: LiveUpdateOptions):
  Promise<z.infer<typeof MachineReconciliationSchema> | null> {
  try {
    const raw = await fs.readFile(machineReconciliationPath(options), 'utf8');
    const result = MachineReconciliationSchema.safeParse(JSON.parse(raw.replace(/^\uFEFF/, '')));
    return result.success ? result.data : null;
  } catch {
    // Supplemental reconciliation is not a source of executable authority.
    return null;
  }
}

async function cachedLatestVersion(options: LiveUpdateOptions): Promise<string | null> {
  try {
    const raw = await fs.readFile(releaseCheckPath(options), 'utf8');
    const cached = ReleaseCheckCacheSchema.safeParse(JSON.parse(raw.replace(/^\uFEFF/, '')));
    return cached.success ? cached.data.latestVersion : null;
  } catch {
    // Optional display metadata must never make durable cutover state unreadable.
    return null;
  }
}

async function writeMachineReconciliation(
  options: LiveUpdateOptions,
  state: LiveUpdateState,
): Promise<void> {
  if (state.state !== 'succeeded' || !state.machineComponentsPending ||
      !state.buildId || !state.targetVersion || !state.targetRoot) return;
  const file = machineReconciliationPath(options);
  const temporary = file + '.tmp-' + randomUUID();
  await fs.mkdir(path.dirname(file), { recursive: true });
  try {
    await fs.writeFile(temporary, JSON.stringify({
      schemaVersion: 1, buildId: state.buildId,
      targetVersion: state.targetVersion, targetRoot: state.targetRoot,
      succeededUpdatedAt: state.updatedAt,
    }, null, 2) + '\n', 'utf8');
    await fs.rename(temporary, file);
  } catch (error) {
    await fs.rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}

async function writeReleaseCheckCache(options: LiveUpdateOptions, version: string): Promise<void> {
  const file = releaseCheckPath(options);
  await fs.mkdir(path.dirname(file), { recursive: true });
  const temporary = file + '.tmp-' + randomUUID();
  try {
    await fs.writeFile(temporary, JSON.stringify({
      schemaVersion: 1, latestVersion: safeVersion(version), checkedAt: isoNow(),
    }, null, 2) + '\n', 'utf8');
    await fs.rename(temporary, file);
  } catch (error) {
    await fs.rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}

function versionsRoot(options: LiveUpdateOptions): string {
  return path.join(localAppData(options), 'Nexowire', 'versions');
}

function isoNow(): string {
  return new Date().toISOString();
}

async function writeState(
  options: LiveUpdateOptions,
  state: z.input<typeof UpdateStateSchema>,
): Promise<void> {
  const file = statePath(options);
  await fs.mkdir(path.dirname(file), { recursive: true });
  const temporary = file + '.tmp-' + randomUUID();
  await fs.writeFile(
    temporary,
    JSON.stringify(UpdateStateSchema.parse(state), null, 2) + '\n',
    'utf8',
  );
  await fs.rename(temporary, file);
}

async function readPersistedLiveUpdateState(
  options: LiveUpdateOptions,
): Promise<LiveUpdateState> {
  try {
    return UpdateStateSchema.parse(
      JSON.parse((await fs.readFile(statePath(options), 'utf8')).replace(/^\uFEFF/, '')),
    );
  } catch (error) {
    if (
      typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      error.code === 'ENOENT'
    ) {
      return {
        schemaVersion: 1,
        state: 'idle',
        currentVersion: NEXOWIRE_VERSION,
        targetVersion: null,
        buildId: null,
        targetRoot: null,
        machineComponentsPending: false,
        agentStartupVerified: false,
        activeConnectionVerified: false,
        updatedAt: isoNow(),
        error: null,
      };
    }
    throw error;
  }
}

export async function readLiveUpdateState(
  options: LiveUpdateOptions = {},
): Promise<LiveUpdateState> {
  const state = await readPersistedLiveUpdateState(options);
  if (state.state === 'idle') {
    const latestVersion = await cachedLatestVersion(options);
    return latestVersion ? { ...state, targetVersion: latestVersion } : state;
  }
  if (state.state === 'succeeded' && state.machineComponentsPending) {
    const marker = await cachedMachineReconciliation(options);
    if (marker && sameSuccessfulCutover(state, marker)) {
      return { ...state, machineComponentsPending: false };
    }
  }
  return state;
}

async function fetchChecked(
  url: string,
  fetchImpl: typeof fetch,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);
  timer.unref?.();
  try {
    const response = await fetchImpl(url, {
      headers: {
        accept: 'application/vnd.github+json',
        'user-agent': 'Nexowire/' + NEXOWIRE_VERSION,
      },
      redirect: 'follow',
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(
        'Nexowire update download failed: HTTP ' + response.status,
      );
    }
    return response;
  } finally {
    clearTimeout(timer);
  }
}

export async function checkLiveUpdate(
  options: LiveUpdateOptions = {},
): Promise<UpdateCheckResult> {
  const fetchImpl = options.fetchImpl ?? fetch;
  // A release metadata query is not a runtime cutover. Do not overwrite the
  // durable update status with "checking" before an awaited HTTP request:
  // a live Windows helper may be recording a cutover or rollback.
  const response = await fetchChecked(LATEST_RELEASE_URL, fetchImpl);
  const body = await response.json() as {
    tag_name?: unknown;
    html_url?: unknown;
    published_at?: unknown;
  };
  if (typeof body.tag_name !== 'string') {
    throw new Error('Latest Nexowire release has no tag.');
  }
  const version = safeVersion(body.tag_name);
  const release: ReleaseInfo = {
    version,
    tag: 'v' + version,
    htmlUrl:
      typeof body.html_url === 'string' ? body.html_url : '',
    publishedAt:
      typeof body.published_at === 'string' ? body.published_at : null,
  };
  const result = {
    currentVersion: NEXOWIRE_VERSION,
    latestVersion: version,
    updateAvailable:
      compareReleaseVersions(NEXOWIRE_VERSION, version) < 0,
    release,
  };
  // Independent cache write: no release check can replace a cutover or
  // rollback status even if another process updates it between awaits.
  await writeReleaseCheckCache(options, version);
  return result;
}

async function sha256(data: Buffer): Promise<string> {
  return createHash('sha256').update(data).digest('hex');
}

function psLiteral(value: string): string {
  return "'" + value.replaceAll("'", "''") + "'";
}

async function runPowerShell(
  script: string,
): Promise<{ stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(
      LIVE_UPDATE_POWERSHELL,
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
        env: isolatedLiveUpdateEnvironment(), cwd: LIVE_UPDATE_SYSTEM32, shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk));
    child.once('error', reject);
    child.once('close', (code) => {
      const out = Buffer.concat(stdout).toString('utf8').trim();
      const err = Buffer.concat(stderr).toString('utf8').trim();
      if (code !== 0) {
        reject(new Error(err || out || 'PowerShell update step failed.'));
        return;
      }
      resolve({ stdout: out, stderr: err });
    });
  });
}

/** Stage on the target release volume. User TEMP may be a different drive. */
export function windowsUpdateStagingParent(versionsRootPath:string, requestedTempDir?:string):string {
  const destination=path.win32.resolve(versionsRootPath);
  if(!requestedTempDir)return destination;
  const requested=path.win32.resolve(requestedTempDir);
  const expectedVolume=path.win32.parse(destination).root.toLowerCase();
  if(path.win32.parse(requested).root.toLowerCase()!==expectedVolume)return destination;
  return requested;
}

async function stageWindowsRelease(
  release: ReleaseInfo,
  options: LiveUpdateOptions,
): Promise<{ buildId: string; targetRoot: string }> {
  if (process.platform !== 'win32') {
    throw new Error('Live Windows bundle update currently requires Windows.');
  }
  const fetchImpl = options.fetchImpl ?? fetch;
  const base =
    'https://github.com/' + REPOSITORY +
    '/releases/download/' + release.tag;
  await writeState(options, {
    schemaVersion: 1,
    state: 'staging',
    currentVersion: NEXOWIRE_VERSION,
    targetVersion: release.version,
    buildId: null,
    targetRoot: null,
    machineComponentsPending: false,
    updatedAt: isoNow(),
    error: null,
  });

  const [sumsResponse, setupResponse, zipResponse] = await Promise.all([
    fetchChecked(base + '/SHA256SUMS-Windows', fetchImpl),
    fetchChecked(base + '/Nexowire-Setup.cmd', fetchImpl),
    fetchChecked(base + '/Nexowire-Windows-x64.zip', fetchImpl),
  ]);
  const sumsText = await sumsResponse.text();
  const setupBuffer = Buffer.from(await setupResponse.arrayBuffer());
  const zipBuffer = Buffer.from(await zipResponse.arrayBuffer());
  const sums = parseWindowsChecksumFile(sumsText);
  const expectedSetup = sums.get('Nexowire-Setup.cmd');
  const expectedZip = sums.get('Nexowire-Windows-x64.zip');
  if (!expectedSetup || !expectedZip) {
    throw new Error('Windows release checksums are incomplete.');
  }
  if (await sha256(setupBuffer) !== expectedSetup) {
    throw new Error('Nexowire setup checksum mismatch.');
  }
  if (await sha256(zipBuffer) !== expectedZip) {
    throw new Error('Nexowire Windows payload checksum mismatch.');
  }
  const setupText = setupBuffer.toString('utf8');
  const metadata = parseWindowsSetupMetadata(setupText);
  if (metadata.version !== release.version) {
    throw new Error('Release tag/setup version mismatch.');
  }

  const targetRoot = path.join(
    versionsRoot(options),
    metadata.buildId,
  );
  const targetCli = path.join(
    targetRoot,
    'app',
    'dist',
    'src',
    'cli.js',
  );
  const targetNode = path.join(targetRoot, 'runtime', 'node.exe');
  try {
    await fs.access(targetCli);
    await fs.access(targetNode);
  } catch {
    const stagingParent = windowsUpdateStagingParent(
      versionsRoot(options), options.tempDir,
    );
    await fs.mkdir(stagingParent, { recursive: true });
    const tempRoot = await fs.mkdtemp(
      path.join(stagingParent, 'nexowire-update-'),
    );
    try {
      const zipFile = path.join(tempRoot, 'Nexowire-Windows-x64.zip');
      const extractRoot = path.join(tempRoot, 'extract');
      await fs.writeFile(zipFile, zipBuffer);
      await fs.mkdir(extractRoot, { recursive: true });
      await runPowerShell(
        '$ErrorActionPreference=\'Stop\'; ' +
        'Add-Type -AssemblyName System.IO.Compression.FileSystem; ' +
        '[System.IO.Compression.ZipFile]::ExtractToDirectory(' +
        psLiteral(zipFile) + ', ' + psLiteral(extractRoot) + ');',
      );
      const source = path.join(extractRoot, 'Nexowire');
      await fs.access(path.join(source, 'runtime', 'node.exe'));
      await fs.access(path.join(source, 'app', 'dist', 'src', 'cli.js'));
      await fs.mkdir(path.dirname(targetRoot), { recursive: true });
      try {
        await fs.rename(source, targetRoot);
      } catch (error) {
        try {
          await fs.access(targetRoot);
        } catch {
          throw error;
        }
      }
    } finally {
      await fs.rm(tempRoot, { recursive: true, force: true });
    }
  }

  const packageJson = JSON.parse(
    await fs.readFile(path.join(targetRoot, 'app', 'package.json'), 'utf8'),
  ) as { version?: unknown };
  if (packageJson.version !== release.version) {
    throw new Error('Staged Nexowire package version mismatch.');
  }
  return { buildId: metadata.buildId, targetRoot };
}

export function renderWindowsCutoverScript(input: {
  targetVersion: string;
  buildId: string;
  targetRoot: string;
  localAppData: string;
  currentVersion?: string;
  homeDir?: string;
  agentStartupTimeoutSeconds?: number;
}): string {
  const startupTimeout = input.agentStartupTimeoutSeconds ?? 120;
  if (!Number.isInteger(startupTimeout) || startupTimeout < 1 || startupTimeout > 300) {
    throw new Error('Invalid Agent startup timeout.');
  }
  const updateDir = path.join(
    input.localAppData,
    'Nexowire',
    'update',
  );
  const statusFile = path.join(updateDir, 'status.json');
  const home = input.homeDir ?? process.env.USERPROFILE ?? os.homedir();
  const agentLauncher = path.join(
    home,
    '.nexowire',
    'native-agent',
    'launch.ps1',
  );
  const hubLauncher = path.join(
    home,
    '.nexowire',
    'hub-service',
    'launch.ps1',
  );
  return [
    "$ErrorActionPreference='Stop'",
    '$TargetVersion=' + psLiteral(input.targetVersion),
    '$OriginalVersion=' + psLiteral(input.currentVersion ?? NEXOWIRE_VERSION),
    '$BuildId=' + psLiteral(input.buildId),
    '$NewRoot=' + psLiteral(input.targetRoot),
    '$StatusFile=' + psLiteral(statusFile),
    '$AgentLauncher=' + psLiteral(agentLauncher),
    '$HubLauncher=' + psLiteral(hubLauncher),
    '$HubDefaultStateDir=' + psLiteral(path.join(home, '.nexowire', 'hub')),
    '$HubPreviousRuntime=$null',
    '$AutoLauncher=' + psLiteral(path.join(home, '.nexowire', 'auto-update', 'launch.ps1')),
    '$AgentTask=\'Nexowire Native Agent\'',
    '$HubTask=\'Nexowire Hub\'',
    '$backups=@{}',
    '$backupHashes=@{}',
    '$StartupNonce=[guid]::NewGuid().ToString()',
    '$AgentStartupTimeout=' + String(startupTimeout),
    '$AgentStartupVerified=$false',
    '$CutoverStarted=$false',
    'function Write-State([string]$state,[string]$errorMessage=$null,[bool]$machinePending=$false){',
    '  $current=if($state -eq "rollback_failed"){\'unknown\'}elseif($state -eq "succeeded"){$TargetVersion}else{$OriginalVersion}',
    '  $obj=[ordered]@{schemaVersion=1;state=$state;currentVersion=$current;targetVersion=$TargetVersion;buildId=$BuildId;targetRoot=$NewRoot;machineComponentsPending=$machinePending;agentStartupVerified=$AgentStartupVerified;activeConnectionVerified=$false;updatedAt=(Get-Date).ToUniversalTime().ToString(\'o\');error=$errorMessage}',
    '  $json=$obj|ConvertTo-Json -Depth 5',
    '  $tmp=$StatusFile+\'.tmp\'',
    '  Set-Content -LiteralPath $tmp -Value $json -Encoding UTF8',
    '  Move-Item -LiteralPath $tmp -Destination $StatusFile -Force',
    '}',
    'function Patch-Launcher([string]$file){',
    '  if(-not (Test-Path -LiteralPath $file)){return}',
    '  $originalHash=(Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash',
    '  $text=Get-Content -LiteralPath $file -Raw -Encoding UTF8',
    String.raw`  $literalNewRoot=$NewRoot.Replace("'","''")`,
    String.raw`  $versionsLiteral=(Join-Path $env:LOCALAPPDATA 'Nexowire\versions').Replace("'","''")`,
    "  $pattern=[regex]::Escape($versionsLiteral)+'\\\\[0-9]+\\.[0-9]+\\.[0-9]+-[a-f0-9]{12}'",
    '  $replacement=$text',
    '  if(-not $text.Contains($literalNewRoot)){',
    '    $match=[regex]::Match($text,$pattern,[Text.RegularExpressions.RegexOptions]::IgnoreCase)',
    '    if(-not $match.Success){throw \'UPDATE_LAUNCHER_RUNTIME_NOT_FOUND\'}',
    '    $replacement=$text.Replace($match.Value,$literalNewRoot)',
    '  }',
    '  if($file -eq $AgentLauncher){',
    String.raw`    $noncePattern='(?m)^\$env:NEXOWIRE_UPDATE_STARTUP_NONCE=''[a-fA-F0-9-]{36}''\r?\n?'`,
    String.raw`    $replacement=[regex]::Replace($replacement,$noncePattern,'')`,
    String.raw`    if($replacement -match '\$env:NEXOWIRE_UPDATE_STARTUP_NONCE\s*='){throw 'UPDATE_AGENT_NONCE_CONFIG_UNSUPPORTED'}`,
    String.raw`    $replacement='$env:NEXOWIRE_UPDATE_STARTUP_NONCE='''+$StartupNonce+"'"+[Environment]::NewLine+$replacement`,
    '  }',
    '  if($file -eq $HubLauncher){',
    '    if($text.Contains($literalNewRoot)){$script:HubPreviousRuntime=$NewRoot}',
    '    else {',
    '      $old=[regex]::Match($text,$pattern,[Text.RegularExpressions.RegexOptions]::IgnoreCase)',
    '      if(-not $old.Success){throw "UPDATE_HUB_PRIOR_RUNTIME_UNKNOWN"}',
    '      $script:HubPreviousRuntime=$old.Value',
    '    }',
    '  }',
    '  if($replacement -ceq $text){return}',
    '  $backup=$file+\'.update-rollback.\'+$StartupNonce',
    '  Copy-Item -LiteralPath $file -Destination $backup -Force',
    '  if((Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash -ne $originalHash -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $originalHash){throw \'UPDATE_LAUNCHER_CHANGED_DURING_BACKUP\'}',
    '  $backups[$file]=$backup',
    '  $backupHashes[$file]=$originalHash',
    '  Set-Content -LiteralPath $file -Value $replacement -Encoding UTF8',
    '}',
    'function Restore-Launchers {',
    '  foreach($entry in $backups.GetEnumerator()){',
    '    if((Get-FileHash -LiteralPath $entry.Value -Algorithm SHA256 -ErrorAction Stop).Hash -ne $backupHashes[$entry.Key]){throw \'UPDATE_ROLLBACK_BACKUP_CHANGED\'}',
    '    Copy-Item -LiteralPath $entry.Value -Destination $entry.Key -Force -ErrorAction Stop',
    '    if((Get-FileHash -LiteralPath $entry.Key -Algorithm SHA256 -ErrorAction Stop).Hash -ne $backupHashes[$entry.Key]){throw \'UPDATE_LAUNCHER_RESTORE_MISMATCH\'}',
    '  }',
    '}',
    'function Task-Exists([string]$name){return $null -ne (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)}',
    'function Task-Enabled([string]$name){$task=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue;return ($null -ne $task) -and ([string]$task.State -ne "Disabled")}',
    'function Wait-Port([int]$port,[int]$seconds){$until=(Get-Date).AddSeconds($seconds);while((Get-Date)-lt $until){if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){return $true};Start-Sleep -Milliseconds 500};return $false}',
    ...renderWindowsAgentStartupGuard(),
    ...renderWindowsHubSqliteReaderGuard(),
    'Start-Sleep -Seconds 2',
    "$HubBootTask='Nexowire Hub Boot'",
    '$hubBootInstalled=Task-Exists $HubBootTask',
    '$hadAgent=Task-Enabled $AgentTask',
    '$hadHub=(Task-Enabled $HubTask) -and -not $hubBootInstalled',
    'try {',
    '  if(-not $hadAgent -and -not $hadHub){throw \'UPDATE_NO_ENABLED_USER_COMPONENTS\'}',
    '  if($hadAgent){',
    '    if(-not (Test-Path -LiteralPath $AgentLauncher -PathType Leaf)){throw \'UPDATE_AGENT_LAUNCHER_MISSING\'}',
    '    $AgentStartupDiagnostic=Get-AgentStartupDiagnosticPath',
    '  }',
    '  if($hadHub -and -not (Test-Path -LiteralPath $HubLauncher -PathType Leaf)){throw \'UPDATE_HUB_LAUNCHER_MISSING\'}',
    // The durable SQLite ledger may already contain effects absent from JSON.
    // Deny incompatible target BEFORE stopping either running component.
    '  if($hadHub){Assert-HubSqliteReader $NewRoot}',
    '  $CutoverStarted=$true',
    '  if($hadAgent){Stop-ScheduledTask -TaskName $AgentTask -ErrorAction Stop}',
    '  if($hadHub){Stop-ScheduledTask -TaskName $HubTask -ErrorAction Stop}',
    '  Start-Sleep -Seconds 1',
    '  Patch-Launcher $AgentLauncher',
    '  Patch-Launcher $HubLauncher',
    '  Patch-Launcher $AutoLauncher',
    '  if($hadHub){Start-ScheduledTask -TaskName $HubTask; if(-not (Wait-Port 43110 25)){throw \'Updated Hub did not become healthy on 43110\'}}',
    '  if($hadAgent){Start-ScheduledTask -TaskName $AgentTask; if(-not (Wait-Agent $AgentStartupTimeout)){throw \'Updated Agent did not start from the new runtime: UPDATE_AGENT_STARTUP_UNVERIFIED\'}; $AgentStartupVerified=$true}',
    '  $machinePending=(Task-Exists \'Nexowire Hub Boot\') -or (Task-Exists \'Nexowire Privileged Broker\')',
    '  Write-State \'succeeded\' $null $machinePending',
    '} catch {',
    '  $message=$_.Exception.Message',
    '  $AgentStartupVerified=$false',
    '  if(-not $CutoverStarted){Write-State \'failed\' $message $false; exit 1}',
    '  $rollbackErrors=New-Object System.Collections.Generic.List[string]',
    '  if($hadAgent){try {Stop-ScheduledTask -TaskName $AgentTask -ErrorAction Stop} catch {$rollbackErrors.Add("AGENT_STOP: "+$_.Exception.Message)}}',
    '  if($hadHub){try {Stop-ScheduledTask -TaskName $HubTask -ErrorAction Stop} catch {$rollbackErrors.Add("HUB_STOP: "+$_.Exception.Message)}}',
    '  if($rollbackErrors.Count -eq 0){try {Restore-Launchers} catch {$rollbackErrors.Add("LAUNCHER_RESTORE: "+$_.Exception.Message)}}',
    '  if($rollbackErrors.Count -eq 0){',
    // A failed new Hub may have CREATED SQLite after the initial preflight.
    // Never relaunch a restored JSON-only Hub into that new durable journal.
    '    if($hadHub){try {Assert-HubSqliteReader $HubPreviousRuntime} catch {$rollbackErrors.Add("HUB_SQLITE_ROLLBACK: "+$_.Exception.Message)}}',
    '    if($hadHub -and $rollbackErrors.Count -eq 0){try {Start-ScheduledTask -TaskName $HubTask -ErrorAction Stop} catch {$rollbackErrors.Add("HUB_RESTART: "+$_.Exception.Message)}}',
    '    if($hadAgent){try {Start-ScheduledTask -TaskName $AgentTask -ErrorAction Stop} catch {$rollbackErrors.Add("AGENT_RESTART: "+$_.Exception.Message)}}',
    '  }',
    '  if($rollbackErrors.Count -gt 0){Write-State \'rollback_failed\' ($message+"; "+($rollbackErrors -join "; ")) $false; exit 2}',
    '  Write-State \'rolled_back\' $message $false',
    '  exit 1',
    '}',
    '',
  ].join('\r\n');
}

/** Write the helper exactly as the pinned Windows PowerShell 5.1 reads it. */
export async function writeWindowsCutoverScript(
  file: string,
  input: Parameters<typeof renderWindowsCutoverScript>[0],
): Promise<void> {
  // Windows PowerShell 5.1 treats BOM-less scripts as the current ANSI code
  // page. Paths in script literals must survive regardless of system locale.
  await fs.writeFile(file, '\uFEFF' + renderWindowsCutoverScript(input), 'utf8');
}

async function applyLatestLiveUpdateUnlocked(
  options: LiveUpdateOptions,
): Promise<{
  scheduled: boolean;
  currentVersion: string;
  targetVersion: string;
  buildId?: string;
  targetRoot?: string;
}> {
  // An already staged operation may be running in a detached PowerShell
  // helper. Do not schedule another cutover into the same durable status
  // file, even when the current agent still reports its previous version.
  const existing = await readPersistedLiveUpdateState(options);
  if (existing.state === 'staging' || existing.state === 'cutover_scheduled') {
    throw new Error('Windows update already in progress: ' + existing.state);
  }
  const check = await checkLiveUpdate(options);
  if (!check.updateAvailable) {
    return {
      scheduled: false,
      currentVersion: NEXOWIRE_VERSION,
      targetVersion: check.latestVersion,
    };
  }
  if (process.platform !== 'win32') {
    throw new Error(
      'Live apply is currently implemented for Windows bundles only.',
    );
  }
  try {
    const staged = await stageWindowsRelease(check.release, options);
    // Do not report machine components as current before Broker readback.
    let machineComponentsPending = machineComponentsPendingBeforeCutover(
      check.latestVersion, null,
    );
    const broker = options.privilegedBroker;
    if (!broker && options.requireMachineUpdate) {
      throw new Error('Automatic update deferred: elevated Broker not provided.');
    }
    if (broker) {
      const probe = await broker.probe();
      machineComponentsPending = machineComponentsPendingBeforeCutover(
        check.latestVersion, probe,
      );
      if (
        probe.reachable &&
        probe.elevated &&
        probe.version !== check.latestVersion
      ) {
        machineComponentsPending = true;
        try {
          const applied = await broker.execute(
            'nexowire.machine_update.apply',
            {
              version: check.latestVersion,
              buildId: staged.buildId,
            },
            options.operationId,
          );
          if (
            options.requireMachineUpdate &&
            (!applied || typeof applied !== 'object' ||
              (applied as { scheduled?: unknown }).scheduled !== true)
          ) {
            throw new Error('Elevated machine update was not scheduled.');
          }
        } catch (error) {
          if (options.requireMachineUpdate) throw error;
          // Older brokers may not support this capability; the
          // explicit pending flag still records a partial update.
        }
      } else if (!probe.reachable || !probe.elevated) {
        if (options.requireMachineUpdate) {
          throw new Error('Automatic update deferred: elevated Broker is unavailable.');
        }
        machineComponentsPending = true;
      }
    }
    const root = updateRoot(options);
    await fs.mkdir(root, { recursive: true });
    const helper = path.join(
      root,
      'apply-' + staged.buildId + '.ps1',
    );
    await writeWindowsCutoverScript(
      helper,
      {
        targetVersion: check.latestVersion,
        buildId: staged.buildId,
        targetRoot: staged.targetRoot,
        localAppData: localAppData(options),
        currentVersion: NEXOWIRE_VERSION,
        homeDir: options.env?.USERPROFILE ?? process.env.USERPROFILE ?? os.homedir(),
      },
    );
    await writeState(options, {
      schemaVersion: 1,
      state: 'cutover_scheduled',
      currentVersion: NEXOWIRE_VERSION,
      targetVersion: check.latestVersion,
      buildId: staged.buildId,
      targetRoot: staged.targetRoot,
      machineComponentsPending,
      updatedAt: isoNow(),
      error: null,
    });
    const child = spawn(
      LIVE_UPDATE_POWERSHELL,
      [
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        helper,
      ],
      {
        detached: true,
        env: isolatedLiveUpdateEnvironment({...options.env,
          USERPROFILE: options.env?.USERPROFILE ?? process.env.USERPROFILE,
          LOCALAPPDATA: localAppData(options)}),
        cwd: LIVE_UPDATE_SYSTEM32, shell: false,
        windowsHide: true,
        stdio: 'ignore',
      },
    );
    await new Promise<void>((resolve, reject) => {
      child.once('spawn', resolve);
      child.once('error', reject);
    });
    child.unref();
    return {
      scheduled: true,
      currentVersion: NEXOWIRE_VERSION,
      targetVersion: check.latestVersion,
      buildId: staged.buildId,
      targetRoot: staged.targetRoot,
    };
  } catch (error) {
    await writeState(options, {
      schemaVersion: 1,
      state: 'failed',
      currentVersion: NEXOWIRE_VERSION,
      targetVersion: check.latestVersion,
      buildId: null,
      targetRoot: null,
      machineComponentsPending: false,
      updatedAt: isoNow(),
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
}

/** Serialize manual and automatic update application across Node processes. */
export async function applyLatestLiveUpdate(
  options: LiveUpdateOptions = {},
): ReturnType<typeof applyLatestLiveUpdateUnlocked> {
  if(process.platform==='win32')requireWindowsProtectedWriterAdmission('MANUAL');
  try {
    // Reuse the proven atomic directory/owner lock with dead-PID recovery.
    // The update-specific root isolates it from desktop lifecycle operations.
    // The lock is held through the detached helper's successful scheduling;
    // the durable cutover_scheduled marker then prevents later admission.
    return await withPrivateDesktopProcessLock(
      updateRoot(options),
      () => applyLatestLiveUpdateUnlocked(options),
      { timeoutMs: 600, staleMs: 30_000 },
    );
  } catch (error) {
    if (error instanceof PrivateLifecycleLockError &&
        error.code === 'PRIVATE_DESKTOP_LIFECYCLE_LOCK_BUSY') {
      throw new Error('Windows update already in progress: concurrent apply owner.');
    }
    throw error;
  }
}

export async function executeLiveUpdateCapability(
  capability: string,
  input: unknown,
  options: LiveUpdateOptions = {},
): Promise<unknown> {
  if (
    input !== undefined &&
    input !== null &&
    (typeof input !== 'object' || Array.isArray(input))
  ) {
    throw new Error('Update capability input must be an object.');
  }
  switch (capability) {
    case 'nexowire.update.status': {
      let state = await readLiveUpdateState(options);
      // A Broker version match cannot complete an unfinished user cutover.
      // Only the cutover helper can make a terminal success claim; status may
      // reconcile the machine-component flag after that success is persisted.
      if (
        state.state === 'succeeded' &&
        state.machineComponentsPending &&
        state.targetVersion &&
        options.privilegedBroker
      ) {
        const probe =
          await options.privilegedBroker.probe();
        if (
          probe.reachable &&
          probe.elevated &&
          probe.version === state.targetVersion
        ) {
          // A read-only status query cannot replace a concurrent Windows
          // cutover with its earlier snapshot. Cache the exact verified
          // success identity separately, then reread the current state.
          // Reconciliation changes persistent state; status-only readback is
          // not an admission capability. Preserve the original state when no
          // Windows supervisor authority is installed.
          if(process.platform==='win32')return {data:state};
          await writeMachineReconciliation(options, state);
          state = await readLiveUpdateState(options);
        }
      }
      return { data: state };
    }
    case 'nexowire.update.check':
      return { data: await checkLiveUpdate(options) };
    case 'nexowire.update.apply':
      return {
        data: await applyLatestLiveUpdate(options),
      };
    default:
      throw new Error('Unsupported live update capability: ' + capability);
  }
}

export async function runLiveUpdateCommand(
  args: readonly string[],
): Promise<void> {
  const action = args[0] ?? 'status';
  let output: unknown;
  if (action === 'status') {
    output = await readLiveUpdateState();
  } else if (action === 'check') {
    output = await checkLiveUpdate();
  } else if (action === 'apply') {
    output = await applyLatestLiveUpdate();
  } else {
    throw new Error(
      'Usage: nexowire update [status|check|apply]',
    );
  }
  process.stdout.write(JSON.stringify(output, null, 2) + '\n');
}
