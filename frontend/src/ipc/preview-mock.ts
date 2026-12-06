/**
 * Preview fixtures: what the workbench answers when there is no Tauri host.
 *
 * `npm run dev` in a plain browser tab is how the UI gets reviewed, so every one
 * of the 52 commands needs an answer that renders — but a preview must never
 * pass for a live host. Three rules keep that honest:
 *
 * - every payload is obviously synthetic (serial `PREVIEW0001`, packages under
 *   `com.example.*`, pids in the 4200s);
 * - anything user-visible carries the `[preview]` marker or the word "preview",
 *   so a screenshot cannot be mistaken for a device session;
 * - values are fixed and deterministic. No clock, no randomness, so a preview
 *   line does not drift between renders.
 *
 * Only `ipc/client.ts` calls in here; nothing else may read a fixture.
 */

import type {
  AppEntry,
  AppInfo,
  AppLogEvent,
  BundleOutcome,
  CodeshareSearchRequest,
  CommandName,
  CommandRequest,
  CommandResponse,
  Device,
  DeviceAppsRequest,
  DiagnosticFinding,
  ImportedScript,
  LocalScript,
  LogEntry,
  LogExportOutcome,
  LoggingSettings,
  McpStartRequest,
  McpStatus,
  OpenUrlRequest,
  OperationOutput,
  OperationRequest,
  ParameterSchema,
  PreflightCheck,
  PreflightReport,
  PreflightRequest,
  ProcessInfo,
  Profile,
  ProfileSaveRequest,
  ScriptParseRequest,
  ScriptSaveRequest,
  ScriptTemplate,
  SearchResult,
  ServerArtifact,
  ServerStatus,
  SessionInfo,
  SessionCallRpcRequest,
  SessionEvalRequest,
  SessionExportLogsRequest,
  SessionRestartRequest,
  SessionRpcExportsRequest,
  SessionStartRequest,
  Settings,
  SharedProject,
  ToolState,
  ToolchainSnapshot,
  TrustState,
  UpdateCheckResult,
  UpdateInstallOutcome,
  UpdateInstallRequest,
  ConnectionSettings
} from "./types";

/** Prefix every preview-generated line carries. */
export const PREVIEW_PREFIX = "[preview]";

/** One line explaining where an answer came from; the terminal shows it on boot. */
export const PREVIEW_NOTICE = `${PREVIEW_PREFIX} no Tauri host — commands resolve to ipc/preview-mock.ts, events are synthetic`;

const AT = "2025-01-01T00:00:00.000Z";
const SERIAL = "PREVIEW0001";

/**
 * The Gadget endpoint a preview assumes when none was saved.
 *
 * A copy of `stores/DEFAULT_GADGET_HOST` rather than an import: `ipc/` sits below
 * the stores, and a fixture that reached up into one would invert the layering
 * the whole module map rests on.
 */
const GADGET_HOST = "127.0.0.1:27042";

/** The one process a Gadget endpoint exposes. */
const GADGET_TARGET = "Gadget";

/**
 * The one event a preview emits: the subscription is real, the stream is not.
 *
 * Sending it through the normal `app:log` path means the terminal proves the
 * fan-out works in a browser tab without inventing device output.
 */
export function previewBootEvent(): AppLogEvent {
  return {
    seq: 0,
    at: AT,
    level: "info",
    source: "preview",
    message: PREVIEW_NOTICE
  };
}

const APP_INFO: AppInfo = {
  name: "Frida GUI Helper",
  version: __APP_VERSION__,
  platform: "browser",
  arch: "browser",
  fridaTargetVersion: __FRIDA_VERSION__,
  toolchainMode: "preview"
};

function binding(tool: ToolState["tool"], path: string, version: string): ToolState {
  return {
    tool,
    binding: { tool, path, version, source: "path" },
    error: null,
    attempts: []
  };
}

const TOOLCHAIN: ToolchainSnapshot = {
  tools: [
    binding("adb", "/usr/local/bin/adb", "1.0.41"),
    binding("frida", "/usr/local/bin/frida", __FRIDA_VERSION__),
    binding("frida_ps", "/usr/local/bin/frida-ps", __FRIDA_VERSION__)
  ],
  managedEnabled: false,
  managedDir: null,
  capturedAt: AT
};

const DEVICES: Device[] = [
  {
    serial: SERIAL,
    state: "device",
    model: "Preview Device",
    product: "preview",
    transportId: "1",
    isAuthorized: true
  }
];

const APPS: AppEntry[] = [
  {
    package: "com.example.target",
    path: "/data/app/com.example.target/base.apk",
    name: "Example Target",
    system: false
  },
  {
    package: "com.example.demo",
    path: "/data/app/com.example.demo/base.apk",
    name: "Example Demo",
    system: false
  }
];

const PROCESSES: ProcessInfo[] = [
  { pid: 4242, user: "u0_a100", name: "com.example.target", package: "com.example.target" },
  { pid: 4243, user: "u0_a101", name: "com.example.demo", package: "com.example.demo" }
];

const SERVER_STATUS: ServerStatus = {
  state: "running",
  pid: "4244",
  path: "/data/local/tmp/frida-server",
  serverVersion: __FRIDA_VERSION__,
  cliVersion: __FRIDA_VERSION__,
  versionMatch: true,
  error: null
};

const SERVER_ARTIFACT: ServerArtifact = {
  path: "<AppCache>/preview/frida-server-android-arm64",
  version: __FRIDA_VERSION__,
  abi: "arm64-v8a",
  sha256: "0".repeat(64),
  size: 0,
  source: "preview",
  fromCache: true
};

const SESSION: SessionInfo = {
  sessionId: "preview-session-1",
  serial: SERIAL,
  mode: "attach",
  targetKind: "package",
  target: "com.example.target",
  scriptName: "preview.js",
  state: "running",
  startedAt: AT,
  durationMs: 0,
  logCount: 0
};

function check(
  id: PreflightCheck["id"],
  label: string,
  status: PreflightCheck["status"],
  message: string,
  action: string | null
): PreflightCheck {
  return { id, label, status, message, action };
}

const PREFLIGHT: PreflightReport = {
  ready: false,
  deviceSerial: SERIAL,
  abi: "arm64-v8a",
  cliVersion: __FRIDA_VERSION__,
  serverVersion: null,
  serverPath: null,
  targetAvailable: true,
  checkedAt: AT,
  checks: [
    check("device", "Device and ADB authorization", "pass", "PREVIEW0001 is online", null),
    check("root", "Root access", "pass", "uid=0 (root)", null),
    check("abi", "Device ABI", "pass", "arm64-v8a", null),
    check("cli", "Frida CLI", "pass", `${__FRIDA_VERSION__} on PATH`, null),
    check("server-binary", "Server for this ABI", "pass", "cached artifact verified", null),
    check(
      "server",
      "frida-server state and version",
      "fail",
      "preview: not started",
      "Start or restart frida-server with the matching binary"
    ),
    check("target", "Target app or process", "pass", "com.example.target (4242)", null)
  ]
};

const REPAIRED_PREFLIGHT: PreflightReport = {
  ...PREFLIGHT,
  ready: true,
  serverVersion: __FRIDA_VERSION__,
  serverPath: "/data/local/tmp/frida-server",
  checks: PREFLIGHT.checks.map((entry) =>
    entry.id === "server"
      ? { ...entry, status: "pass", message: `${__FRIDA_VERSION__} running (4244)`, action: null }
      : entry
  )
};

const PARAMETER_SCHEMA: ParameterSchema = {
  name: "Preview script",
  description: `${PREVIEW_PREFIX} schema returned without parsing the source`,
  parameters: [
    {
      name: "targetClass",
      label: "Target class",
      description: "Fully qualified Java class to hook",
      placeholder: "com.example.target.MainActivity",
      type: "string",
      required: true,
      hasDefault: false
    },
    {
      name: "verbose",
      label: "Verbose output",
      type: "boolean",
      required: false,
      default: false,
      hasDefault: true
    }
  ]
};

const LOCAL_SCRIPT: LocalScript = {
  id: "preview-script-1",
  name: "Preview hook",
  description: `${PREVIEW_PREFIX} saved locally`,
  tags: ["preview"],
  favorite: false,
  source: "Java.perform(() => {});\n",
  origin: "preview",
  createdAt: AT,
  updatedAt: AT,
  lastUsedAt: AT
};

/**
 * Two hub entries, not fourteen: the preview proves the shape and the ordering,
 * and inventing a full catalog here would let the fixture drift away from
 * `core/script_hub.rs` unnoticed. Real sources come from the host.
 */
const SCRIPT_TEMPLATES: ScriptTemplate[] = [
  {
    id: "preview-probe",
    name: "Preview probe",
    category: "Diagnostics",
    description: `${PREVIEW_PREFIX} a template from ipc/preview-mock.ts`,
    apiGeneration: "16/17",
    safetyTier: "safe",
    safetyNotes: "prints one line and touches nothing else",
    tags: ["preview", "probe"],
    source: "console.log(\"[preview] probe loaded\");\n",
    parameterCount: 0
  },
  {
    id: "preview-hook",
    name: "Preview hook",
    category: "Java",
    description: `${PREVIEW_PREFIX} a template with a declared parameter`,
    apiGeneration: "16/17",
    safetyTier: "moderate",
    safetyNotes: "hooks a Java class named by the parameter",
    tags: ["preview", "java"],
    source:
      "/* @frida-gui {\"parameters\":[{\"name\":\"targetClass\",\"type\":\"string\",\"required\":true}]} */\n" +
      "const targetClass = {{targetClass}};\n" +
      "console.log(\"[preview] hooking \" + targetClass);\n",
    parameterCount: 1
  }
];

const PROFILE: Profile = {
  id: "preview-profile-1",
  name: "Preview profile",
  deviceSerial: SERIAL,
  packageName: "com.example.target",
  target: "com.example.target",
  mode: "attach",
  targetKind: "package",
  scriptName: "preview.js",
  scriptSource: "Java.perform(() => {});\n",
  scriptID: "preview-script-1",
  variables: {},
  serverPath: "/data/local/tmp/frida-server",
  createdAt: AT,
  updatedAt: AT,
  lastRunAt: AT,
  extraArgs: []
};

const SETTINGS: Settings = {
  toolchain: {},
  managedDir: "",
  mirrorBaseUrl: "https://github.com/frida/frida/releases",
  proxyUrl: "",
  theme: "dark",
  terminalHeight: 216,
  autoPreflightBeforeInject: false,
  mcp: {
    enabled: false,
    port: 27045,
    requireAuth: true,
    authToken: `${PREVIEW_PREFIX}token`
  },
  connection: {
    mode: "usb",
    remoteHost: "",
    token: ""
  },
  logging: {
    mode: "off",
    customDir: "",
    maxFileMb: 50
  }
};

/**
 * The connection a preview `settings_save` last wrote.
 *
 * A browser tab has no `settings.json`, so the fixture keeps the last saved block
 * in memory: otherwise saving a remote or Gadget endpoint and then opening the
 * target list would answer as if the workbench were still on USB.
 */
let savedConnection: ConnectionSettings = { ...(SETTINGS.connection as ConnectionSettings) };

/**
 * The logging block a preview `settings_save` last wrote.
 *
 * Same reason as {@link savedConnection}: a browser tab has no `settings.json`,
 * so the fixture remembers what the logging panel just saved and answers the next
 * `settings_get` with it.
 */
let savedLogging: LoggingSettings = { ...(SETTINGS.logging as LoggingSettings) };

/** The last profile a preview `profile_save` wrote; `profile_list` answers it. */
let savedProfileRecord: Profile = PROFILE;

/** The endpoint a remote or Gadget answer should name. */
function endpointHost(remoteHost: string | null | undefined): string {
  const typed = (remoteHost ?? savedConnection.remoteHost).trim();
  return typed === "" ? GADGET_HOST : typed;
}

/**
 * True when a request addresses a Gadget.
 *
 * An explicit `isGadget` wins over the saved mode, exactly as it does at the Rust
 * boundary, so one call can name a gadget without changing the saved setting.
 */
function gadgetRequested(isGadget: boolean | undefined): boolean {
  return isGadget === true || savedConnection.mode === "gadget";
}

/**
 * True when a device-list request has no device to read but an endpoint instead.
 *
 * A blank serial is correct for a remote server, a Gadget, and a USB iPhone: all
 * three answer through `frida-ps`, so the fixture must not answer "no device"
 * just because there is no Android serial in the payload.
 */
function addressedRemotely(request: { serial?: string; remoteHost?: string | null }): boolean {
  const serial = (request.serial ?? "").trim();
  return (
    serial === "" &&
    ((request.remoteHost ?? "").trim() !== "" ||
      savedConnection.mode === "remote" ||
      savedConnection.mode === "gadget")
  );
}

/**
 * The update a browser tab pretends the release feed answered.
 *
 * The version is one patch ahead of this build, so the panel's "update available"
 * branch is what a reviewer sees — and the installer is a preview URL that no
 * allowlist would ever launch.
 */
const UPDATE_CHECK: UpdateCheckResult = {
  currentVersion: __APP_VERSION__,
  latestVersion: `${__APP_VERSION__}+preview`,
  updateAvailable: true,
  releaseName: `${PREVIEW_PREFIX} release fixture`,
  releaseUrl: "https://github.com/2218164692/Frida-GUI-Helper/releases",
  publishedAt: AT,
  notes: `${PREVIEW_PREFIX} no release feed was read\n\n- preview note one\n- preview note two`,
  installerName: `frida-gui-helper_${__APP_VERSION__}_x64-setup.exe`,
  installerUrl: "https://github.com/2218164692/Frida-GUI-Helper/releases/download/preview/setup.exe",
  installerSize: 8 * 1024 * 1024,
  sha256SumsUrl: "https://github.com/2218164692/Frida-GUI-Helper/releases/download/preview/SHA256SUMS"
};

const UPDATE_OUTCOME: UpdateInstallOutcome = {
  version: UPDATE_CHECK.latestVersion,
  installerPath: "<AppCache>/updates/preview/frida-gui-helper-setup.exe",
  sha256: "0".repeat(64),
  launched: false,
  releaseUrl: UPDATE_CHECK.releaseUrl
};

/** The endpoint a browser tab pretends the workbench is not running. */
const MCP_STATUS: McpStatus = {
  running: false,
  host: "127.0.0.1",
  port: 27045,
  endpointUrl: "http://127.0.0.1:27045/mcp",
  requireAuth: true,
  authToken: `${PREVIEW_PREFIX}previewtoken`,
  totalCalls: 0,
  lastTool: null,
  lastCallAt: null,
  lastError: null,
  toolCount: 32
};

const SEARCH_RESULT: SearchResult = {
  items: [
    {
      reference: "preview/ssl-pinning",
      name: "SSL pinning bypass",
      description: `${PREVIEW_PREFIX} no project was fetched`,
      owner: "preview",
      slug: "ssl-pinning",
      likes: 0,
      views: "0",
      url: "https://codeshare.frida.re/@preview/ssl-pinning/"
    },
    {
      reference: "preview/dex-dump",
      name: "DEX dump",
      description: `${PREVIEW_PREFIX} no project was fetched`,
      owner: "preview",
      slug: "dex-dump",
      likes: 0,
      views: "0",
      url: "https://codeshare.frida.re/@preview/dex-dump/"
    }
  ],
  query: "",
  page: 1,
  totalPages: 1,
  source: "online",
  cachedAt: null,
  warning: PREVIEW_NOTICE
};

const SHARED_PROJECT: SharedProject = {
  reference: "preview/ssl-pinning",
  id: "preview-project-1",
  name: "SSL pinning bypass",
  description: `${PREVIEW_PREFIX} no project was fetched`,
  owner: "preview",
  slug: "ssl-pinning",
  fridaVersion: __FRIDA_VERSION__,
  likes: 0,
  source: "// preview source\n",
  fingerprint: "0".repeat(64),
  trustState: "new",
  url: "https://codeshare.frida.re/@preview/ssl-pinning/",
  origin: "online",
  cachedAt: null,
  warning: PREVIEW_NOTICE
};

const LOG_LINES: LogEntry[] = [
  {
    seq: 1,
    timestamp: AT,
    level: "info",
    source: "preview",
    message: PREVIEW_NOTICE
  }
];

/** One finding per failure the classifier knows, keyed by a phrase in the message. */
const FINDINGS: readonly { match: string; finding: DiagnosticFinding }[] = [
  {
    match: "timeout",
    finding: {
      code: "spawn-timeout",
      title: "Spawn timed out",
      reason: `${PREVIEW_PREFIX} the app did not reach a paused state`,
      action: "Increase the spawn timeout, or attach instead of spawning",
      recovery: { kind: "attach_instead", label: "Attach instead", target: SERIAL },
      recoverable: true
    }
  },
  {
    match: "gadget",
    finding: {
      code: "gadget-required",
      title: "Gadget required",
      reason: `${PREVIEW_PREFIX} the app cannot be spawned by frida-server`,
      action: "Repackage the app with Frida Gadget",
      recovery: { kind: "open_settings", label: "Open settings", target: null },
      recoverable: false
    }
  },
  {
    match: "permission",
    finding: {
      code: "permission-denied",
      title: "Permission denied",
      reason: `${PREVIEW_PREFIX} the device refused the write`,
      action: "Check root access and the remote server path",
      recovery: { kind: "run_preflight", label: "Run pre-flight", target: "root" },
      recoverable: true
    }
  }
];

function classify(message: string): DiagnosticFinding | null {
  const needle = message.toLowerCase();
  return FINDINGS.find((entry) => needle.includes(entry.match))?.finding ?? null;
}

/**
 * Echoes a save request back as a record, the way `storage` fills the fields a
 * partial request left out.
 */
function savedScript(request: ScriptSaveRequest): LocalScript {
  return {
    ...LOCAL_SCRIPT,
    id: request.id ?? LOCAL_SCRIPT.id,
    name: request.name ?? LOCAL_SCRIPT.name,
    description: request.description ?? LOCAL_SCRIPT.description,
    tags: request.tags ?? LOCAL_SCRIPT.tags,
    favorite: request.favorite ?? LOCAL_SCRIPT.favorite,
    source: request.source ?? LOCAL_SCRIPT.source,
    origin: request.origin ?? LOCAL_SCRIPT.origin
  };
}

function savedProfile(request: ProfileSaveRequest): Profile {
  const saved: Profile = {
    ...PROFILE,
    id: request.id ?? PROFILE.id,
    name: request.name ?? PROFILE.name,
    deviceSerial: request.deviceSerial ?? PROFILE.deviceSerial,
    packageName: request.packageName ?? PROFILE.packageName,
    target: request.target ?? PROFILE.target,
    mode: request.mode ?? PROFILE.mode,
    targetKind: request.targetKind ?? PROFILE.targetKind,
    scriptName: request.scriptName ?? PROFILE.scriptName,
    scriptSource: request.scriptSource ?? PROFILE.scriptSource,
    scriptID: request.scriptID ?? PROFILE.scriptID,
    variables: request.variables ?? PROFILE.variables,
    serverPath: request.serverPath ?? PROFILE.serverPath,
    extraArgs: request.extraArgs ?? PROFILE.extraArgs
  };

  // A browser tab has no `profiles.json`, so the last saved record is what the
  // next list or get answers with — including the extra CLI flags.
  savedProfileRecord = saved;
  return saved;
}

type Responder = (request: never) => unknown;

const RESPONDERS: Record<CommandName, Responder> = {
  get_app_info: () => APP_INFO,
  app_open_url: (request) => {
    // Nothing is opened from a browser tab; echoing the URL proves the wire shape.
    void (request as OpenUrlRequest).url;
    return null;
  },

  update_check: () => UPDATE_CHECK,
  update_install: (request) => ({
    ...UPDATE_OUTCOME,
    version: (request as UpdateInstallRequest).version
  }),

  toolchain_snapshot: () => TOOLCHAIN,
  toolchain_set_override: () => TOOLCHAIN,
  toolchain_prepare: () => TOOLCHAIN,
  server_ensure: () => SERVER_ARTIFACT,

  device_list: () => DEVICES,
  device_apps: (request) => {
    const payload = request as DeviceAppsRequest;
    const serial = (payload.serial ?? "").trim();
    return serial === "" && !addressedRemotely(payload) ? [] : APPS;
  },
  device_processes: () => PROCESSES,
  server_status: (request) => {
    const payload = request as { serial?: string; remoteHost?: string | null };
    // The wire has no gadget flag here: only the saved mode can say what the
    // endpoint is, which is exactly how the Rust side decides too.
    if (savedConnection.mode === "gadget") {
      return { ...SERVER_STATUS, path: `gadget://${endpointHost(payload.remoteHost)}` };
    }

    // A remote endpoint has no device path either, so the fixture names the
    // transport rather than borrowing the Android one.
    return addressedRemotely(payload)
      ? { ...SERVER_STATUS, path: `remote://${endpointHost(payload.remoteHost)}` }
      : SERVER_STATUS;
  },
  server_start: () => SERVER_STATUS,
  server_stop: () => ({ wasRunning: false, detail: `${PREVIEW_PREFIX} nothing to stop` }),

  session_start: (request) => {
    const payload = request as SessionStartRequest;
    if (!gadgetRequested(payload.isGadget)) {
      return SESSION;
    }

    const target = payload.target?.trim() ?? "";
    return {
      ...SESSION,
      serial: `gadget:${endpointHost(payload.remoteHost)}`,
      mode: "attach",
      targetKind: target === "" ? "name" : payload.targetKind,
      target: target === "" ? GADGET_TARGET : target
    };
  },
  session_stop: () => ({ ...SESSION, state: "exited", exitReason: "stopped", durationMs: 1 }),
  session_restart: (request) => {
    const payload = request as SessionRestartRequest;
    // A restart mints a new session id, exactly as the bridge does, so the tab
    // and the header cannot keep addressing the one that exited.
    return {
      ...SESSION,
      sessionId: `${SESSION.sessionId}-again`,
      scriptName: payload.scriptName ?? SESSION.scriptName
    };
  },
  session_list: () => [],
  session_logs: () => [],
  session_call_rpc: (request) =>
    `${PREVIEW_PREFIX} ${(request as SessionCallRpcRequest).method}() was not called: a plain tab has no device`,
  session_eval: (request) =>
    `${PREVIEW_PREFIX} ${String((request as SessionEvalRequest).code ?? "")} was not evaluated`,
  session_rpc_exports: () => [`${PREVIEW_PREFIX}echo`, `${PREVIEW_PREFIX}version`],
  session_export_logs: (request): LogExportOutcome => {
    const payload = request as SessionExportLogsRequest;
    const destination = (payload.destination ?? "").trim();
    return {
      path: destination === "" ? `<AppData>/logs/${PREVIEW_PREFIX}session-1.log` : destination,
      lines: LOG_LINES.length,
      bytes: LOG_LINES.reduce((total, entry) => total + entry.message.length, 0)
    };
  },

  preflight_run: (request) => {
    const payload = request as PreflightRequest;
    if (!gadgetRequested(payload.isGadget)) {
      return PREFLIGHT;
    }

    // A Gadget needs no root, no `adb`, and no pushed binary: the checks that
    // only an Android device can answer are reported as such rather than
    // invented, so the dialog does not claim a probe that never ran.
    return {
      ...PREFLIGHT,
      deviceSerial: `gadget:${endpointHost(payload.remoteHost)}`,
      checks: PREFLIGHT.checks.map((entry) =>
        entry.id === "root"
          ? { ...entry, status: "pass" as const, message: `${PREVIEW_PREFIX} no root needed` }
          : entry.id === "device"
            ? {
                ...entry,
                status: "pass" as const,
                message: `${PREVIEW_PREFIX} gadget endpoint, no adb`
              }
            : entry
      )
    };
  },
  preflight_repair: () => REPAIRED_PREFLIGHT,

  script_parse: (request) =>
    String((request as ScriptParseRequest).source ?? "").includes("@frida-gui")
      ? PARAMETER_SCHEMA
      : null,
  script_hub_list: () => SCRIPT_TEMPLATES,
  script_local_list: () => [LOCAL_SCRIPT],
  script_local_save: (request) => savedScript(request as ScriptSaveRequest),
  script_local_delete: () => null,
  script_local_record_run: () => null,
  script_import: (request): ImportedScript => ({
    name: "preview-import.js",
    source: "// preview import\n",
    sizeBytes: 20,
    origin: String((request as { path?: string }).path ?? "preview.js")
  }),

  profile_list: () => [savedProfileRecord],
  profile_get: (request) =>
    (request as { id?: string }).id === savedProfileRecord.id ? savedProfileRecord : PROFILE,
  profile_save: (request) => savedProfile(request as ProfileSaveRequest),
  profile_delete: () => null,
  profile_last: () => savedProfileRecord,
  profile_mark_run: () => savedProfileRecord,

  settings_get: (): Settings => ({
    ...SETTINGS,
    connection: { ...savedConnection },
    logging: { ...savedLogging }
  }),
  settings_save: (request): Settings => {
    const saved = request as Settings;
    savedConnection = { ...(saved.connection ?? savedConnection) };
    savedLogging = { ...(saved.logging ?? savedLogging) };
    return { ...saved, connection: savedConnection, logging: savedLogging };
  },

  mcp_status: () => MCP_STATUS,
  mcp_start: (request): McpStatus => {
    const port = Number((request as McpStartRequest | null)?.port ?? MCP_STATUS.port);
    return {
      ...MCP_STATUS,
      running: true,
      port,
      endpointUrl: `http://127.0.0.1:${port}/mcp`,
      requireAuth: (request as McpStartRequest | null)?.requireAuth ?? MCP_STATUS.requireAuth
    };
  },
  mcp_stop: () => MCP_STATUS,
  mcp_rotate_token: (): McpStatus => ({
    ...MCP_STATUS,
    authToken: `${PREVIEW_PREFIX}rotatedtoken`
  }),

  codeshare_search: (request) => ({
    ...SEARCH_RESULT,
    query: String((request as CodeshareSearchRequest).query ?? ""),
    page: Number((request as CodeshareSearchRequest).page ?? 1)
  }),
  codeshare_project: () => SHARED_PROJECT,
  codeshare_trust: (): TrustState => "trusted",

  diagnostics_classify: (request) =>
    classify(String((request as { message?: string }).message ?? "")),
  diagnostics_run_operation: (request): OperationOutput => {
    const { id } = request as OperationRequest;
    return {
      id,
      ok: true,
      summary: `${PREVIEW_PREFIX}${id} ran without a device`,
      lines: [
        `${PREVIEW_PREFIX}${id} is answered by the browser preview`,
        `${PREVIEW_PREFIX}no adb or frida process exists in a plain tab`
      ]
    };
  },
  diagnostics_bundle: (request): BundleOutcome => ({
    path: `${String((request as { destination?: string }).destination ?? ".").replace(/\/+$/, "")}/${PREVIEW_PREFIX}diagnostics.zip`,
    sizeBytes: 0,
    redactions: 0
  }),
  log_list: () => LOG_LINES,
  log_clear: () => null
};

/**
 * Resolves one command to its fixture.
 *
 * The single cast is the price of answering 52 differently-typed commands from
 * one table: `RESPONDERS` is a total map over `CommandName`, so the value a key
 * returns is the one `Commands[K]["response"]` declares.
 */
export function previewResponse<K extends CommandName>(
  name: K,
  request: CommandRequest<K>
): CommandResponse<K> {
  return RESPONDERS[name](request as never) as CommandResponse<K>;
}

/** True when `name` is a command this module can answer. */
export function isPreviewCommand(name: string): name is CommandName {
  return Object.prototype.hasOwnProperty.call(RESPONDERS, name);
}
