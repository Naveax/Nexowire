import {requireWindowsProtectedWriterAdmission} from '../security/windows-protected-writer-admission.js';
import { randomUUID } from 'node:crypto';
import { executeTrustedNativeMutation, type TrustedNativeMutationProvider } from './native-atomic-effect-admission.js';
import { NATIVE_TRANSFER_CAPABILITIES, isNativeTransferCapability, executeNativeTransferWire } from './native-transfer-wire.js';
import type { NativeTransferPublisher } from './native-transfer-publisher.js';
import {setTimeout as sleep} from 'node:timers/promises';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import WebSocket from 'ws';
import {
  AGENT_PROTOCOL_VERSION,
  HubRequestSchema,
  type AgentResponse,
} from '../protocol/agent.js';
import { capabilitiesForPlatform, isReadOnlyCapability } from '../protocol/capabilities.js';
import { browserCapabilitiesAvailable } from './browser-manager.js';
import { detectWsl } from './wsl-detection.js';
import { executeCapability, normalizeAgentError } from './executors.js';
import { parseAllowedRoots, PathPolicy } from './path-policy.js';
import { ProcessManager } from './process-manager.js';
import { ProtectedRuntimeDrain } from './protected-runtime-drain.js';
import { ProgressSupervisor } from './progress-supervisor.js';
import { TaskGraphStore } from './task-graph-store.js';
import { RunbookStore } from './runbook-store.js';
import {
  AgentRequestCache,
  fingerprintAgentRequest,
} from './request-cache.js';
import { AgentOperationJournal } from './operation-journal.js';
import {verifyAgentJournalWal} from './operation-journal-wal.js';
import {RemoteMutationCasClient,MutationCasError} from './remote-mutation-cas.js';
import { PrivilegedBrokerClient } from './privileged-broker-client.js';
import { loadOrCreatePrivilegedBrokerToken } from '../security/privileged-broker-secret.js';
import { resolveProtectedSingleSecret,inspectProtectedSecretFile } from '../security/protected-secret-files.js';
import {verifyWindowsPrivateAcl} from '../security/windows-programdata-acl.js';
import {assertWindowsPrivilegedRuntimeTrusted,assertNoPrivilegedNodeStartupFlags} from '../security/windows-privileged-runtime-trust.js';
import { optionalPlatformSecretSync } from '../security/platform-secret-store.js';
import { NEXOWIRE_VERSION } from '../version.js';
import { acquireNativeAgentSingleton } from './native-agent-singleton.js';
import {createWindowsCoreConsoleAdmission, type NativeCoreConsentAuthority} from './windows-core-console-provider.js';
import {revokePhysicalConsoleGrant} from './windows-console-grant.js';
import {initializeNativeAgentState} from './native-agent-startup-diagnostic.js';
import {
  getWindowsPreloginAgentMode,
  assertWindowsPreloginStartupConfiguration,
  filterWindowsPreloginCapabilities,
  preloginBootstrapAllowsCapability,
} from './windows-prelogin-bootstrap.js';


export interface AgentIdentity {
  id: string;
}

export async function loadOrCreateAgentIdentity(
  env: NodeJS.ProcessEnv = process.env,
): Promise<AgentIdentity> {
  const file = path.resolve(
    env.NEXOWIRE_AGENT_IDENTITY_FILE?.trim() ||
      path.join(os.homedir(), '.nexowire', 'agent.json'),
  );
  const dir = path.dirname(file);
  await fs.mkdir(dir, { recursive: true });

  try {
    const parsed = JSON.parse(await fs.readFile(file, 'utf8')) as AgentIdentity;
    if (typeof parsed.id === 'string' && parsed.id.length > 0) return parsed;
  } catch {
    // Create a fresh identity below.
  }

  const identity = { id: randomUUID() };
  const temp = file + '.tmp';
  await fs.writeFile(temp, JSON.stringify(identity, null, 2) + '\n', 'utf8');
  await fs.rename(temp, file);
  return identity;
}

export function agentVersion(): string {
  return NEXOWIRE_VERSION;
}

export function agentTokenFromEnv(
  env: NodeJS.ProcessEnv,
  platformSingle: (
    name: string | undefined,
    purpose: string,
  ) => string | undefined = (
    name: string | undefined,
    purpose: string,
  ) => optionalPlatformSecretSync(name, purpose),
): string | undefined {
  const platformToken = platformSingle(
    env.NEXOWIRE_AGENT_TOKEN_PLATFORM_NAME,
    'agent-bearer-token',
  );
  return resolveProtectedSingleSecret(
    env.NEXOWIRE_AGENT_TOKEN,
    env.NEXOWIRE_AGENT_TOKEN_FILE,
    env.NEXOWIRE_AGENT_TOKEN_DPAPI_FILE,
    'agent-bearer-token',
    'native-agent bearer token',
    platformToken,
  );
}

export function reconnectWaitMs(
  baseDelayMs: number,
  random: () => number = Math.random,
): number {
  const boundedBase = Math.min(30_000, Math.max(250, baseDelayMs));
  const sample = Math.min(1, Math.max(0, random()));
  const factor = 0.8 + sample * 0.4;
  return Math.min(30_000, Math.max(250, Math.round(boundedBase * factor)));
}

/** Bound opening handshake even if TCP accepts but no HTTP 101 ever arrives.
 * Without this deadline the Agent cannot rotate to a healthy local/remote Hub. */
export const HUB_HANDSHAKE_TIMEOUT_MS=10_000;
export function openHubTransportSocket(
  hubUrl:string,
  headers?:Record<string,string>,
  handshakeTimeoutMs=HUB_HANDSHAKE_TIMEOUT_MS,
):WebSocket{
  if(!Number.isSafeInteger(handshakeTimeoutMs)||
      handshakeTimeoutMs<250||handshakeTimeoutMs>30_000)
    throw new Error('Hub handshake timeout must be between 250 and 30000 milliseconds');
  return new WebSocket(hubUrl,{handshakeTimeout:handshakeTimeoutMs,
    ...(headers?{headers}:{})});
}

export function parseHubEndpoints(
  env: NodeJS.ProcessEnv,
): string[] {
  const raw: string[] = [];
  const primary = env.NEXOWIRE_HUB_WS_URL?.trim();
  if (primary) raw.push(primary);

  for (const part of env.NEXOWIRE_HUB_WS_URLS?.split(',') ?? []) {
    const value = part.trim();
    if (value) raw.push(value);
  }

  if (raw.length === 0) {
    raw.push('ws://127.0.0.1:43110/agent');
  }

  const seen = new Set<string>();
  const endpoints: string[] = [];
  for (const value of raw) {
    let parsed: URL;
    try {
      parsed = new URL(value);
    } catch {
      throw new Error(
        `Invalid Nexowire hub WebSocket URL: ${value}`,
      );
    }

    if (!['ws:', 'wss:'].includes(parsed.protocol)) {
      throw new Error(
        `Nexowire hub endpoints must use ws:// or wss://: ${value}`,
      );
    }
    if (parsed.username || parsed.password) {
      throw new Error(
        'Nexowire hub endpoint URLs must not embed credentials.',
      );
    }
    if (parsed.hash) {
      throw new Error(
        'Nexowire hub endpoint URLs must not contain fragments.',
      );
    }

    const normalized = parsed.toString();
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    endpoints.push(normalized);
    if (endpoints.length > 8) {
      throw new Error('At most eight distinct Hub endpoints are allowed.');
    }
  }

  return endpoints;
}


/**
 * Retry policy is for the transport ONLY. A new WebSocket never authorizes a
 * previously dispatched mutation, and 60-second session revalidation cannot
 * replace dispatch-time authorization.
 */
export type HubReconnectFailure = {
  httpStatus?: number;
  wsCloseCode?: number;
  errorCode?: string;
};
export interface HubReconnectDecision {
  retryable: boolean;
  minimumDelayMs: number;
  reason: 'transient' | 'overloaded' | 'reauthorization_required' | 'protocol_rejected';
}
/** Parse the exact ws HTTP upgrade rejection used by the runtime reconnect loop. */
export function parseHubHandshakeStatus(errorMessage:string): number | undefined {
  const match=/Unexpected server response:\s*(\d{3})/i.exec(errorMessage);
  return match ? Number(match[1]) : undefined;
}

export function classifyHubReconnectFailure(input: HubReconnectFailure): HubReconnectDecision {
  const status = input.httpStatus;
  if (status === 401 || status === 403) {
    return {retryable: false, minimumDelayMs: 0, reason: 'reauthorization_required'};
  }
  if (status === 429) {
    return {retryable: true, minimumDelayMs: 5_000, reason: 'overloaded'};
  }
  if (status !== undefined && status >= 400 && status < 500) {
    return {retryable: false, minimumDelayMs: 0, reason: 'protocol_rejected'};
  }
  if (input.wsCloseCode === 1008 || input.wsCloseCode === 4001) {
    return {retryable: false, minimumDelayMs: 0, reason: 'reauthorization_required'};
  }
  if ([1002, 1003, 1007, 1009].includes(input.wsCloseCode ?? -1)) {
    return {retryable: false, minimumDelayMs: 0, reason: 'protocol_rejected'};
  }
  if (input.errorCode && [
    'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
    'DEPTH_ZERO_SELF_SIGNED_CERT', 'CERT_HAS_EXPIRED',
  ].includes(input.errorCode)) {
    return {retryable: false, minimumDelayMs: 0, reason: 'protocol_rejected'};
  }
  if (input.wsCloseCode === 1013 || status === 503) {
    return {retryable: true, minimumDelayMs: 5_000, reason: 'overloaded'};
  }
  // 1006/1011, 5xx, DNS loss, route changes and TCP half-open can recover.
  return {retryable: true, minimumDelayMs: 0, reason: 'transient'};
}

/** Eight short failures maximum per burst; then a 30s cooldown, not a spin. */
export function boundHubRetryWait(input: {
  scheduledMs: number;
  consecutiveFailures: number;
  minimumDelayMs?: number;
}): number {
  const requested = Math.max(
    input.scheduledMs,
    input.minimumDelayMs ?? 0,
    input.consecutiveFailures >= 8 ? 30_000 : 0,
  );
  return Math.min(30_000, Math.max(250, Math.ceil(requested)));
}

export interface NextHubAttempt {
  endpointIndex: number;
  waitMs: number;
  nextBackoffMs: number;
  stableConnection: boolean;
}

export function planNextHubAttempt(input: {
  currentIndex: number;
  endpointCount: number;
  backoffMs: number;
  connectedMs: number;
  random?: () => number;
}): NextHubAttempt {
  if (!Number.isInteger(input.endpointCount) || input.endpointCount < 1) {
    throw new Error('Hub endpoint count must be at least one.');
  }
  if (
    !Number.isInteger(input.currentIndex) ||
    input.currentIndex < 0 ||
    input.currentIndex >= input.endpointCount
  ) {
    throw new Error('Current hub endpoint index is out of range.');
  }

  const stableConnection = input.connectedMs >= 10_000;
  if (stableConnection) {
    return {
      endpointIndex: 0,
      waitMs: reconnectWaitMs(1_000, input.random),
      nextBackoffMs: 1_000,
      stableConnection: true,
    };
  }

  const endpointIndex =
    (input.currentIndex + 1) % input.endpointCount;
  if (endpointIndex !== 0) {
    return {
      endpointIndex,
      waitMs: 250,
      nextBackoffMs: Math.min(
        30_000,
        Math.max(1_000, input.backoffMs),
      ),
      stableConnection: false,
    };
  }

  const backoffMs = Math.min(
    30_000,
    Math.max(1_000, input.backoffMs),
  );
  return {
    endpointIndex,
    waitMs: reconnectWaitMs(backoffMs, input.random),
    nextBackoffMs: Math.min(backoffMs * 2, 30_000),
    stableConnection: false,
  };
}

export async function resolveNativeAgentPrivilegeMode(
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform = process.platform,
  probe: () => Promise<{ready:boolean}> = async () => {
    const {probePrivilegedBrokerHealth} = await import('./privileged-broker-lifecycle.js');
    return probePrivilegedBrokerHealth({env});
  },
): Promise<'direct' | 'broker'> {
  // Older installed launchers predate the installer setting Broker mode for
  // CORE. Discover the already installed/authenticated Broker at startup too;
  // do not require an Agent reinstall or create a Broker/token during discovery.
  if (env.NEXOWIRE_PRIVILEGE_MODE === undefined && platform === 'win32' &&
      env.NEXOWIRE_CORE_AUTHORITY_URL?.trim()) {
    try { if ((await probe()).ready === true) return 'broker'; }
    catch { /* Optional CORE discovery must not prevent the Agent connecting. */ }
  }
  const raw =
    env.NEXOWIRE_PRIVILEGE_MODE?.trim().toLowerCase() ??
    'direct';
  if (raw === 'direct' || raw === 'broker') return raw;
  throw new Error(
    'NEXOWIRE_PRIVILEGE_MODE must be direct or broker.',
  );
}

async function privilegedBrokerFromEnv(
  env: NodeJS.ProcessEnv,
  mode: 'direct' | 'broker',
): Promise<PrivilegedBrokerClient | undefined> {
  if (mode !== 'broker') return undefined;

  const url =
    env.NEXOWIRE_PRIVILEGED_BROKER_URL?.trim() ||
    'http://127.0.0.1:43112';
  const token =
    env.NEXOWIRE_PRIVILEGED_BROKER_TOKEN?.trim() ||
    (await loadOrCreatePrivilegedBrokerToken({
      ...(env.NEXOWIRE_PRIVILEGED_BROKER_SECRET_FILE?.trim()
        ? {
            file: env.NEXOWIRE_PRIVILEGED_BROKER_SECRET_FILE.trim(),
          }
        : {}),
    }));

  return new PrivilegedBrokerClient({ url, token });
}

/** Do not advertise privileged readiness for a stale or incompatible Broker. */
export function isBridgeReadyForAgent(
  broker: { reachable: boolean; elevated: boolean; version?: string | null },
  expectedVersion: string,
): boolean {
  return broker.reachable === true && broker.elevated === true &&
    typeof broker.version === 'string' && broker.version === expectedVersion;
}

// An asynchronously probed Admin Bridge must not turn a dropped WSS
// connection into an unhandled error or falsely advertise elevation.
export async function sendAgentHelloWhenReady(
  socket: Pick<WebSocket, 'readyState' | 'send' | 'terminate'>,
  probeBridge: () => Promise<{ reachable: boolean; elevated: boolean; version?: string | null }>,
  createHello: (bridge: { reachable: boolean; elevated: boolean; version: string | null }) => unknown,
  probeTimeoutMs = 1_000,
): Promise<boolean> {
  // Hub helloTimeoutMs defaults to 5000ms; the bridge health probe can
  // itself consume 5000ms. Never let optional elevation block Agent hello.
  const deadline = Number.isFinite(probeTimeoutMs)
    ? Math.min(1_500, Math.max(25, probeTimeoutMs))
    : 1_000;
  const notReady = { reachable: false, elevated: false, version: null };
  let timeout: NodeJS.Timeout | undefined;
  const timeoutResult = new Promise<typeof notReady>((resolve) => {
    timeout = setTimeout(() => resolve(notReady), deadline);
  });
  const probeResult = Promise.resolve().then(probeBridge).catch(() => notReady);
  const result = await Promise.race([probeResult, timeoutResult]);
  if (timeout) clearTimeout(timeout);
  const bridge = {
    reachable: result.reachable === true,
    elevated: result.reachable === true && result.elevated === true,
    version: typeof result.version === 'string' ? result.version : null,
  };
  if (socket.readyState !== WebSocket.OPEN) return false;
  try {
    socket.send(JSON.stringify(createHello(bridge)));
    return true;
  } catch {
    try {
      socket.terminate();
    } catch {
      // Nothing else to do: reconnect loop owns the socket lifetime.
    }
    return false;
  }
}

function heartbeatMs(env: NodeJS.ProcessEnv): number {
  const raw = env.NEXOWIRE_AGENT_HEARTBEAT_MS?.trim();
  if (!raw) return 30_000;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) return 30_000;
  return Math.min(120_000, Math.max(5_000, Math.round(parsed)));
}

export function filterRuntimeCapabilities(
  platform: NodeJS.Platform,
  availability: {
    browser: boolean;
    wsl: boolean;
  },
): string[] {
  let capabilities = capabilitiesForPlatform(platform);

  if (!availability.browser) {
    capabilities = capabilities.filter(
      (capability) => !capability.startsWith('browser.'),
    );
  }

  if (platform === 'win32' && !availability.wsl) {
    capabilities = capabilities.filter(
      (capability) => capability !== 'wsl.exec',
    );
  }

  return capabilities;
}

export async function capabilitiesForAgent(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
): Promise<string[]> {
  const [browser, wsl] = await Promise.all([
    browserCapabilitiesAvailable({
      platform,
      env,
    }),
    Promise.resolve(
      platform === 'win32'
        ? detectWsl({ platform, env }).available
        : false,
    ),
  ]);

  return filterRuntimeCapabilities(platform, {
    browser,
    wsl,
  });
}

export async function runNativeAgent(
  env: NodeJS.ProcessEnv = process.env,
  trustedNativeMutationProvider?: TrustedNativeMutationProvider,
  trustedCoreConsentProvider?: NativeCoreConsentAuthority,
  trustedNativeTransferPublisher?: NativeTransferPublisher,
  trustedNativeTransferDeviceId?: string,
  trustedTransferLifetime?: AbortSignal,
  trustedTransferStop?:()=>void,
  trustedTransferShutdown?:AbortSignal,
): Promise<void> {
  if(trustedTransferLifetime?.aborted)throw Error('TRANSFER_HELPER_RUNTIME_LEASE_RELEASED');
  if(trustedTransferShutdown?.aborted)throw Error('PROTECTED_RUNTIME_STOPPED');
  const preloginBootstrap=getWindowsPreloginAgentMode(env);
  // Both Windows Agent entrypoints initialize mutable identity/journal state.
  // No protected supervisor transport is installed: deny before those writes.
  if(process.platform==='win32')requireWindowsProtectedWriterAdmission(preloginBootstrap?'PRELOGIN_AGENT':'NATIVE_AGENT');
  if(preloginBootstrap){
    // No user-writable code, owner DPAPI, identity creation, or journal I/O
    // may precede the privileged bootstrap's independent trust verification.
    const scope=assertWindowsPreloginStartupConfiguration(env);
    assertNoPrivilegedNodeStartupFlags(process.execArgv);
    assertWindowsPrivilegedRuntimeTrusted({
      executable:process.execPath,cliEntrypoint:process.argv[1]??'',env,
    });
    for(const trusted of [
      path.win32.dirname(scope.root),scope.root,scope.stateRoot,
      scope.identityFile,scope.tokenFile,
    ]) verifyWindowsPrivateAcl(trusted);
    const tokenEnvelope=inspectProtectedSecretFile(scope.tokenFile);
    if(tokenEnvelope.protection!=='windows-dpapi-local-machine'||
       tokenEnvelope.purpose!=='agent-bearer-token')
      throw new Error('PRELOGIN_AGENT_MACHINE_DPAPI_REQUIRED');
  }
  const identity = await loadOrCreateAgentIdentity(env);
  if(trustedNativeTransferDeviceId!==undefined && identity.id!==trustedNativeTransferDeviceId)
    throw Error('NATIVE_TRANSFER_ENROLLED_DEVICE_MISMATCH');
  const instanceId = randomUUID();
  const hubEndpoints = parseHubEndpoints(env);
  const token = agentTokenFromEnv(env);
  const name = env.NEXOWIRE_DEVICE_NAME?.trim() || os.hostname();
  const policy = new PathPolicy(parseAllowedRoots(env.NEXOWIRE_ALLOWED_ROOTS));
  const processStateFile =
    env.NEXOWIRE_PROCESS_STATE_FILE?.trim() ||
    path.join(os.homedir(), '.nexowire', 'process-sessions.json');
  const taskGraphStateFile =
    env.NEXOWIRE_TASK_GRAPH_STATE_FILE?.trim() ||
    path.join(os.homedir(), '.nexowire', 'task-graphs.json');
  const runbookStateFile =
    env.NEXOWIRE_RUNBOOK_STATE_FILE?.trim() ||
    path.join(os.homedir(), '.nexowire', 'runbooks.json');
  const socketHeartbeatMs = heartbeatMs(env);
  // A SYSTEM pre-login transport is restricted to machine status. It must
  // never resolve the owner Broker or infer CORE authorization from its token.
  const activePrivilegeMode = preloginBootstrap
    ? 'broker' as const
    : await resolveNativeAgentPrivilegeMode(env);
  const privilegedBroker = preloginBootstrap
    ? undefined
    : await privilegedBrokerFromEnv(env,activePrivilegeMode);
  const requestCache = new AgentRequestCache<AgentResponse>();
  // Fail closed: an independently provisioned, rollback-independent authority
  // is mandatory for native mutating agents. Never auto-create one from a
  // potentially rolled-back journal. Operator must attest legacy migration.
  const authorityFile=env.NEXOWIRE_AGENT_JOURNAL_AUTHORITY_FILE?.trim();
  const authorityId=env.NEXOWIRE_AGENT_JOURNAL_AUTHORITY_ID?.trim();
  const authorityGeneration=env.NEXOWIRE_AGENT_JOURNAL_AUTHORITY_GENERATION?.trim();
  // A local SQLite authority may remain for migration/test compatibility,
  // but it is NOT an anti-rollback trust root: both local DBs can roll back.
  const localAuthority=authorityFile&&authorityId&&authorityGeneration
    ? {file:authorityFile,authorityId,generation:authorityGeneration}
    : undefined;
  const operationJournalFile = env.NEXOWIRE_AGENT_OPERATION_JOURNAL_FILE?.trim() ||
    path.join(os.homedir(), '.nexowire', 'agent-operations.sqlite');
  const operationJournal = new AgentOperationJournal(
    operationJournalFile,
    localAuthority?{authority:localAuthority}:{},
  );
  // Do not throw on missing CAS while bootstrapping: read-only diagnosis
  // remains available. Every mutating request MUST first reserve via CAS.
  const casEndpoint=env.NEXOWIRE_AGENT_RESERVATION_CAS_URL?.trim();
  const casToken=env.NEXOWIRE_AGENT_RESERVATION_CAS_TOKEN?.trim();
  const casAuthorityId=env.NEXOWIRE_AGENT_RESERVATION_CAS_AUTHORITY_ID?.trim();
  const casEpoch=env.NEXOWIRE_AGENT_RESERVATION_CAS_EPOCH?.trim();
  const remoteCas=casEndpoint&&casToken&&casAuthorityId&&casEpoch
    ? new RemoteMutationCasClient({endpoint:casEndpoint,token:casToken,
        authorityId:casAuthorityId,epoch:casEpoch,deviceId:identity.id})
    : undefined;
  const nativeTransferEnabled=Boolean(!preloginBootstrap&&remoteCas&&trustedNativeMutationProvider&&
    trustedNativeTransferPublisher&&!trustedTransferLifetime?.aborted&&env.NEXOWIRE_AGENT_REQUIRE_ATOMIC_EFFECT_ADMISSION==='1');
  const advertisedCapabilities = filterWindowsPreloginCapabilities(
    await capabilitiesForAgent(process.platform,env),preloginBootstrap,
  );
  if(nativeTransferEnabled)advertisedCapabilities.push(...NATIVE_TRANSFER_CAPABILITIES);

  let stopped = false;
  const protectedDrain=trustedTransferLifetime?new ProtectedRuntimeDrain():undefined;
  let processDrain:Promise<void>|undefined;
  const shutdown = new AbortController();
  let currentSocket: WebSocket | undefined;
  const emitAgentEvent = (topic: string, data: unknown): void => {
    if (!currentSocket || currentSocket.readyState !== WebSocket.OPEN) return;
    currentSocket.send(
      JSON.stringify({
        type: 'event',
        eventId: randomUUID(),
        at: new Date().toISOString(),
        topic,
        data,
      }),
    );
  };
  const progressSupervisor = new ProgressSupervisor();
  const processes = new ProcessManager({
    stateFile: processStateFile,
    workerRoot:
      env.NEXOWIRE_PROCESS_WORKER_ROOT?.trim() ||
      path.join(os.homedir(), '.nexowire', 'process-workers'),
    workerEntrypoint: process.argv[1],
    workerExecArgv: process.execArgv,
    onEvent: (event) => {
      progressSupervisor.observeProcessEvent(event);
      emitAgentEvent(event.topic, event.data);
    },
  });
  const taskGraphs = new TaskGraphStore({ stateFile: taskGraphStateFile });
  const runbooks = new RunbookStore({
    stateFile:runbookStateFile,
    ownerId:os.userInfo().username,
    deviceId:identity.id,
  });
  // Acquire before initializing persisted worker/task state. Two installed
  // launchers using the same Windows user/device identity must never both
  // attach to the Hub or mutate the same state files.
  const singletonLock = await acquireNativeAgentSingleton(identity.id);
  const coreConsole = await initializeNativeAgentState(async () => {
    try {
      const initialized = await Promise.allSettled([
        processes.initialize(),
        taskGraphs.initialize(),
        runbooks.initialize(),
        // Read-only connectivity must not claim mutation journal ownership.
        // The first mutation still requires begin() to verify/claim the owner
        // before markDispatched() and before any executor is called.
        // Startup validates existing WAL without mutating recovery history.
        // Journal initialization remains behind the trusted remote CAS reserve.
        verifyAgentJournalWal(operationJournalFile),
      ]);
      const failed = initialized.find(result => result.status === 'rejected');
      if (failed?.status === 'rejected') throw failed.reason;
      // Optional local authority construction is also part of initialization.
      // A failed constructor must not leave a live singleton and a ready marker.
      return await createWindowsCoreConsoleAdmission({deviceId:identity.id,
        credential:token,broker:privilegedBroker,env,
        // A protected native Windows approval service must be injected by the
        // trusted process composition root, never selected by a tool payload
        // or self-proclaimed Agent environment flag.
        trustedNativeConsent:trustedCoreConsentProvider});
    } catch (error) {
      try { operationJournal.close(); } catch { /* Preserve the original failure. */ }
      await singletonLock?.close();
      throw error;
    }
  }, {env});
  progressSupervisor.recover(processes.list());
  const progressWatchdogTimer = setInterval(() => {
    // Do not consume de-duplicated alerts while the Hub is unreachable.
    // Reconciliation on reconnect can then surface a pending warning.
    if (!currentSocket || currentSocket.readyState !== WebSocket.OPEN) return;
    progressSupervisor.recover(processes.list());
    for (const warning of progressSupervisor.scan()) {
      emitAgentEvent('progress.watchdog.warning', warning);
    }
  }, 5_000);
  progressWatchdogTimer.unref();
  let reconnectDelay = 1_000;
  let endpointIndex = 0;
  let consecutiveFailures = 0;

  const stop = (): void => {
    if(stopped)return;
    stopped = true;
    protectedDrain?.seal();
    trustedTransferStop?.();
    shutdown.abort();
    coreConsole.close();
    clearInterval(progressWatchdogTimer);
    if(protectedDrain){
      currentSocket?.terminate();
      // Wait for accepted handlers before shutting down process state.
    }else{
      currentSocket?.close(1001, 'Agent shutting down');
      processDrain??=processes.shutdown();
      void processDrain.catch(()=>{});
    }
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  trustedTransferLifetime?.addEventListener('abort',stop,{once:true});
  trustedTransferShutdown?.addEventListener('abort',stop,{once:true});
  if(trustedTransferLifetime?.aborted||trustedTransferShutdown?.aborted)stop();

  while (!stopped) {
    const hubUrl = hubEndpoints[endpointIndex]!;
    const headers = token ? { Authorization: `Bearer ${token}` } : undefined;
    const socket = openHubTransportSocket(hubUrl, headers);
    currentSocket = socket;
    let openedAt: number | undefined;
    let closeCode: number | undefined;
    let httpStatus: number | undefined;
    let transportErrorCode: string | undefined;

    await new Promise<void>((resolve) => {
      const requestLifetime = new AbortController();
      const fenceRequest=()=>requestLifetime.abort();
      trustedTransferLifetime?.addEventListener('abort',fenceRequest,{once:true});
      if(protectedDrain)shutdown.signal.addEventListener('abort',fenceRequest,{once:true});
      if(trustedTransferLifetime?.aborted)fenceRequest();
      let heartbeatTimer: NodeJS.Timeout | undefined;
      let lastPongAt = Date.now();
      let settled = false;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        requestLifetime.abort();
        trustedTransferLifetime?.removeEventListener('abort',fenceRequest);
        shutdown.signal.removeEventListener('abort',fenceRequest);
        revokePhysicalConsoleGrant();
        if (heartbeatTimer) clearInterval(heartbeatTimer);
        resolve();
      };

      socket.once('open', async () => {
        openedAt = Date.now();
        lastPongAt = Date.now();
        socket.on('pong', () => {
          lastPongAt = Date.now();
        });
        heartbeatTimer = setInterval(() => {
          if (Date.now() - lastPongAt > socketHeartbeatMs * 2.5) {
            socket.terminate();
            return;
          }
          if (socket.readyState !== WebSocket.OPEN) return;
          try {
            socket.ping();
          } catch {
            socket.terminate();
          }
        }, socketHeartbeatMs);
        heartbeatTimer.unref();

        const greeted = await sendAgentHelloWhenReady(
          socket,
          privilegedBroker
            ? () => privilegedBroker.probe()
            : async () => ({ reachable: false, elevated: false }),
          (bridgeProbe) => ({
            type: 'hello',
            protocolVersion: AGENT_PROTOCOL_VERSION,
            instanceId,
            device: {
              id: identity.id,
              name,
              platform: process.platform,
              arch: process.arch,
              agentVersion: agentVersion(),
              capabilities: advertisedCapabilities,
              privilegeMode: activePrivilegeMode,
              adminBridgeReady:
                activePrivilegeMode === 'broker' &&
                isBridgeReadyForAgent(bridgeProbe, agentVersion()),
            },
          }),
        );
        if (!greeted) return;

        socket.on('message', async (raw) => {
          if(stopped||trustedTransferLifetime?.aborted)return;
          const handle=async()=>{
          if(stopped||trustedTransferLifetime?.aborted)return;
          // Seal the exact incoming bytes before any authorization await.
          const exactRequestFrame = raw.toString();
          let decoded: unknown;
          try {
            decoded = JSON.parse(exactRequestFrame);
          } catch {
            return;
          }

          const request = HubRequestSchema.safeParse(decoded);
          if (!request.success) return;

          const nativeTransferRequest=isNativeTransferCapability(request.data.capability);
          let response: AgentResponse;
          try {
            const fingerprint = fingerprintAgentRequest(
              request.data.capability,
              request.data.input,
              request.data.accessMode,
            );
            // Pre-login SYSTEM has no owner desktop. Deny even forged or
            // hidden Hub requests BEFORE cache, CAS, journal, or executor.
            response = preloginBootstrap &&
              !preloginBootstrapAllowsCapability(request.data.capability)
              ? {
                  type:'response',requestId:request.data.requestId,ok:false,
                  error:{code:'AGENT_PRELOGIN_CAPABILITY_UNAVAILABLE',
                    message:'The pre-login transport accepts only bounded machine status. Sign in for owner capabilities.'},
                }
              : nativeTransferRequest&&(!nativeTransferEnabled||trustedTransferLifetime?.aborted||request.data.accessMode!=='full')
                ? {type:'response',requestId:request.data.requestId,ok:false,
                   error:{code:'NATIVE_TRANSFER_AUTHORITY_REQUIRED',message:'Protected Native transfer admission unavailable.'}}
              : await requestCache.run(
              request.data.requestId,
              fingerprint,
              async () => {
                // Keep read-only calls on the existing cache-only path.
                // Mutations reserve their ID on disk BEFORE executing, so a
                // reconnect/restart cannot silently repeat a shell or write.
                const mutation = !isReadOnlyCapability(request.data.capability);
                if (mutation) {
                  if(process.platform==='win32')requireWindowsProtectedWriterAdmission(preloginBootstrap?'PRELOGIN_AGENT':'NATIVE_AGENT');
                  if(!remoteCas){
                    throw new MutationCasError('CAS_CONFIGURATION_REQUIRED',
                      'Remote mutation reservation unavailable; read-only access remains enabled.');
                  }
                  // This server stores authoritative IDs OUTSIDE the Agent's
                  // journal+SQLite rollback domain. Network ambiguity or
                  // service failure means NO dispatch, never blind replay.
                  const reserved=await remoteCas.reserve(
                    request.data.requestId,fingerprint,request.data.capability);
                  if(!reserved.created){
                    return {
                      type:'response' as const,requestId:request.data.requestId,
                      ok:false,error:{
                        code:'AGENT_OPERATION_ALREADY_RECORDED',
                        message:'Trusted CAS already recorded this request ID; no replay.',
                        details:{requestId:request.data.requestId},
                      },
                    };
                  }
                  const begun = await operationJournal.begin(
                    request.data.requestId,
                    fingerprint,
                    request.data.capability,
                  );
                  // OS incarnation readback can await a native helper. A lost
                  // socket during that wait must never admit a late mutation.
                  // A disconnect during async OS process readback denies execution.
                  requestLifetime.signal.throwIfAborted();
                  if (!begun.created) {
                    return {
                      type: 'response' as const,
                      requestId: request.data.requestId,
                      ok: false,
                      error: {
                        code: 'AGENT_OPERATION_ALREADY_RECORDED',
                        message: 'This agent mutation request ID was already recorded; it will not be executed again. Inspect the local agent operation journal to reconcile.',
                        details: {
                          requestId: request.data.requestId,
                          status: begun.record.status,
                        },
                      },
                    };
                  }
                }
                // Persist a separate dispatch marker BEFORE the executor.
                // If this CAS fails, no mutation can reach the target.
                if(mutation){
                  await operationJournal.markDispatched(
                    request.data.requestId,fingerprint,
                  );
                  requestLifetime.signal.throwIfAborted();
                }
                let outcome: AgentResponse;
                try {
                  const execute = () => nativeTransferRequest
                    ? executeNativeTransferWire(trustedNativeTransferPublisher,identity.id,request.data.requestId,
                        request.data.capability,request.data.input,policy)
                    : executeCapability(
                    request.data.capability,
                    request.data.input,
                    policy,
                    {
                      processes,
                      progressSupervisor,
                      operationJournal,
                      taskGraphs,
                      runbooks,
                      privilegeMode: activePrivilegeMode,
                      accessMode: request.data.accessMode,
                      requestId: request.data.requestId,
                      requestSignal: requestLifetime.signal,
                      coreConsole,
                      ...(privilegedBroker
                        ? { privilegedBroker }
                        : {}),
                    },
                  );
                  // The local CAS/journal is NOT a substitute for authoritative
                  // owner/device epoch + native one-time effect admission.
                  // Opt-in mode refuses effects when the independently trusted
                  // authority is unavailable; do not infer a grant from the wire.
                  const data = mutation &&
                    (process.platform==='win32'||nativeTransferRequest||env.NEXOWIRE_AGENT_REQUIRE_ATOMIC_EFFECT_ADMISSION === '1')
                    ? await executeTrustedNativeMutation({
                        provider: trustedNativeMutationProvider,
                        deviceId: identity.id,
                        requestId: request.data.requestId,
                        capability: request.data.capability,
                        exactFrame: exactRequestFrame,
                        signal: requestLifetime.signal,
                      }, execute)
                    : await execute();
                  outcome = {
                    type: 'response',
                    requestId: request.data.requestId,
                    ok: true,
                    data,
                  };
                } catch (error) {
                  outcome = {
                    type: 'response',
                    requestId: request.data.requestId,
                    ok: false,
                    error: normalizeAgentError(error),
                  };
                }
                if (mutation) {
                  try {
                    // A returned shell transport is not proof of a
                    // successful command. Preserve exit-code/time-out
                    // evidence independently of the agent response.
                    const shellResult = outcome.ok &&
                      (request.data.capability === 'shell.exec' ||
                        request.data.capability === 'wsl.exec') &&
                      typeof outcome.data === 'object' && outcome.data !== null
                      ? outcome.data as {exitCode?:unknown;data?:{timedOut?:unknown}}
                      : undefined;
                    const exitCode = shellResult?.exitCode;
                    const execution = shellResult &&
                      (exitCode === null ||
                        (typeof exitCode === 'number' && Number.isInteger(exitCode)))
                      ? {
                          processExitCode: exitCode as number | null,
                          timedOut: shellResult.data?.timedOut === true,
                          taskSuccess: exitCode === 0 &&
                            shellResult.data?.timedOut !== true,
                        }
                      : undefined;
                    const evidence=outcome.ok
                      ? execution
                        ? {kind:'shell_exit' as const,
                            verified:execution.processExitCode!==null &&
                              !execution.timedOut}
                        : request.data.capability==='files.write'
                          ? {kind:'file_write_ack' as const,verified:false}
                          : request.data.capability==='windows.service.control'
                            ? {kind:'service_readback' as const,verified:false}
                            : undefined
                      : undefined;
                    await operationJournal.complete(
                      request.data.requestId,
                      outcome.ok ? 'succeeded' : 'failed',
                      execution,
                      evidence,
                      fingerprint,
                    );
                  } catch {
                    // Remote side effects may have completed, but the final
                    // durable acknowledgement is NOT confirmed. Never return
                    // the original success or suggest an automatic replay.
                    return {
                      type: 'response' as const,
                      requestId: request.data.requestId,
                      ok: false,
                      error: {
                        code: 'AGENT_OPERATION_COMPLETION_UNCONFIRMED',
                        message: 'The mutation finished but its agent journal completion could not be persisted. Inspect state before any new attempt.',
                        details: {requestId: request.data.requestId},
                      },
                    };
                  }
                }
                return outcome;
              },
            );
          } catch (error) {
            response = {
              type: 'response',
              requestId: request.data.requestId,
              ok: false,
              error: normalizeAgentError(error),
            };
          }

          if (socket.readyState === WebSocket.OPEN) {
            try {
              socket.send(JSON.stringify(response));
            } catch {
              // Lost transport means no confirmed ACK. Hub must reconcile.
              socket.terminate();
            }
          }
          };
          if(protectedDrain){
            try{await protectedDrain.run(handle);}catch{protectedDrain.markUnknown();}
          }else await handle();
        });
      });

      socket.once('close', (code) => { closeCode = code; finish(); });
      socket.once('error', (error: Error & {code?: string}) => {
        transportErrorCode = error.code;
        httpStatus = parseHubHandshakeStatus(error.message);
        finish();
      });
    });

    currentSocket = undefined;
    if (stopped) break;

    const retry = classifyHubReconnectFailure({
      ...(httpStatus !== undefined ? {httpStatus} : {}),
      ...(closeCode !== undefined ? {wsCloseCode: closeCode} : {}),
      ...(transportErrorCode ? {errorCode: transportErrorCode} : {}),
    });
    if (!retry.retryable) {
      stop();
      if(protectedDrain)await protectedDrain.wait();
      try { await (processDrain??=processes.shutdown()); }
      finally {
        operationJournal.close();
        await singletonLock?.close();
      }
      throw new Error('Hub reconnect denied: ' + retry.reason + '. Manual remediation required.');
    }

    const connectedMs =
      openedAt === undefined ? 0 : Date.now() - openedAt;
    const plan = planNextHubAttempt({
      currentIndex: endpointIndex,
      endpointCount: hubEndpoints.length,
      backoffMs: reconnectDelay,
      connectedMs,
    });
    endpointIndex = plan.endpointIndex;
    reconnectDelay = plan.nextBackoffMs;
    consecutiveFailures = plan.stableConnection ? 0 : consecutiveFailures + 1;
    const waitMs = boundHubRetryWait({
      scheduledMs: plan.waitMs,
      minimumDelayMs: retry.minimumDelayMs,
      consecutiveFailures,
    });
    try {
      await sleep(waitMs, undefined, {signal: shutdown.signal});
    } catch {
      // An operator shutdown interrupts a long reconnect cooldown immediately.
      if (!shutdown.signal.aborted) throw new Error('Reconnect delay failed.');
    }
  }

  trustedTransferLifetime?.removeEventListener('abort',stop);
  trustedTransferShutdown?.removeEventListener('abort',stop);
  process.removeListener('SIGINT',stop);
  process.removeListener('SIGTERM',stop);
  if(protectedDrain){
    await protectedDrain.wait();
    // These local closures are not an independent native drain receipt.
    // The caller may request RELEASE only after this function returns.
    await (processDrain??=processes.shutdown());
    operationJournal.close();
    await singletonLock?.close();
    if(trustedTransferLifetime?.aborted)throw Error('TRANSFER_HELPER_RUNTIME_LEASE_RELEASED');
    return;
  }
  process.exit(0);
}
