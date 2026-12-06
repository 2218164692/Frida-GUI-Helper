/**
 * DTO mirrors of `src-tauri/src/commands/*.rs`.
 *
 * One type per wire payload, field-for-field, camelCase. When a Rust DTO moves,
 * this file moves with it in the same commit (docs/ARCHITECTURE.md §6.1).
 *
 * Two rules keep the mirror honest:
 * - a field the Rust side always sends (even as `null`) is non-optional here, so
 *   the compiler — not a runtime guard — catches a missed case;
 * - a field the Rust side omits when unknown (`#[serde(skip_serializing_if)]`) is
 *   `?` here, and must be treated as absent, never as `null`.
 */

/* -------------------------------------------------------------------------- */
/* Shell                                                                      */
/* -------------------------------------------------------------------------- */

/** Mirrors `commands::health::AppInfo` — the shell identity and pinned versions. */
export interface AppInfo {
  name: string;
  version: string;
  platform: string;
  arch: string;
  fridaTargetVersion: string;
  toolchainMode: string;
}

/** Where an `AppInfo` payload came from. */
export type AppInfoOrigin = "tauri" | "preview";

/**
 * The M0 tracer-bullet handshake: the payload plus how it was obtained, so the
 * terminal can show whether IPC is live or the shell is in browser preview.
 */
export interface AppInfoHandshake {
  info: AppInfo;
  origin: AppInfoOrigin;
  latencyMs: number;
  /** Present when a Tauri host answered with an error and the mock took over. */
  fallbackReason?: string;
}

/* -------------------------------------------------------------------------- */
/* Errors                                                                     */
/* -------------------------------------------------------------------------- */

/**
 * Mirrors `error::ErrorCode` — the stable classification codes from
 * docs/ARCHITECTURE.md §6.3. The frontend switches on these strings, never on
 * `message` text.
 */
export type ErrorCode =
  | "toolchain_missing"
  | "toolchain_version_mismatch"
  | "toolchain_probe_failed"
  | "adb_unavailable"
  | "device_not_found"
  | "device_unauthorized"
  | "abi_unsupported"
  | "server_not_running"
  | "server_version_mismatch"
  | "server_push_failed"
  | "target_not_found"
  | "spawn_timeout"
  | "session_not_found"
  | "session_exited"
  | "script_invalid"
  | "params_invalid"
  | "storage_corrupt"
  | "storage_io"
  | "codeshare_unreachable"
  | "codeshare_fingerprint_mismatch"
  | "download_failed"
  | "checksum_mismatch"
  | "cancelled"
  | "internal";

/** Mirrors `error::RecoveryKind` — what a recovery button does. */
export type RecoveryKind =
  | "retry"
  | "redetect"
  | "start_server"
  | "fetch_server"
  | "attach_instead"
  | "open_settings"
  | "reset_override"
  | "run_preflight"
  | "review_script";

/** Mirrors `error::RecoveryAction`. */
export interface RecoveryAction {
  kind: RecoveryKind;
  label: string;
  target: string | null;
}

/**
 * Mirrors `error::AppError` — the envelope every failing command returns.
 *
 * All five fields are always present; absent values arrive as `null`, so a
 * guard never has to distinguish "missing" from "empty".
 */
export interface AppError {
  code: ErrorCode;
  message: string;
  detail: string | null;
  recovery: RecoveryAction | null;
  retryable: boolean;
}

/* -------------------------------------------------------------------------- */
/* Events (docs/ARCHITECTURE.md §6.4)                                         */
/* -------------------------------------------------------------------------- */

/** Mirrors `events::EventName` — additive-only. */
export type EventName = "app:log" | "session:updated" | "session:log" | "runtime:progress";

/** Mirrors `events::LogLevel`. */
export type LogLevel = "debug" | "info" | "warn" | "error";

/** Mirrors `events::LogStream`. */
export type LogStream = "stdout" | "stderr" | "system";

/** Mirrors `events::SessionState`. */
export type SessionState = "starting" | "running" | "stopping" | "exited" | "failed";

/** Mirrors `events::RuntimePhase`. */
export type RuntimePhase = "resolve" | "download" | "verify" | "install" | "done" | "failed";

/**
 * The two fixed envelope fields every event carries.
 *
 * `seq` is monotonic per process and orders every event; `at` is RFC 3339 in UTC
 * with millisecond precision.
 */
export interface EventEnvelope {
  seq: number;
  at: string;
}

/** `app:log` — one application, ADB, or CLI line, already redacted. */
export interface AppLogEvent extends EventEnvelope {
  level: LogLevel;
  source: string;
  message: string;
  /** Present when the line matched a diagnostic rule. */
  finding?: DiagnosticFinding;
}

/** `session:updated` — the session DTO, flattened into the envelope. */
export interface SessionUpdatedEvent extends SessionInfo, EventEnvelope {}

/** `session:log` — one session line, with the session's own sequence. */
export interface SessionLogEvent extends EventEnvelope {
  sessionId: string;
  /** Per-session line number, identical to the retained history entry's. */
  sequence?: number;
  stream: LogStream;
  level: LogLevel;
  message: string;
  /** What produced it: `log`, `send`, `error`, `meta`, or `detached`. */
  eventType?: string;
  /** Binary data carried beside the payload, base64, bounded. */
  dataBase64?: string;
  /** The script line an uncaught exception came from, when Frida reported one. */
  lineNumber?: number;
}

/** `runtime:progress` — a tool or server download resolving, verifying, or installing. */
export interface RuntimeProgressEvent extends EventEnvelope {
  jobId: string;
  phase: RuntimePhase;
  stage: string;
  version?: string;
  asset?: string;
  abi?: string;
  downloadedBytes: number;
  totalBytes?: number;
  percent?: number;
  message?: string;
}

/* -------------------------------------------------------------------------- */
/* Toolchain (§5)                                                             */
/* -------------------------------------------------------------------------- */

/** Mirrors `toolchain::Tool`. */
export type Tool = "adb" | "frida" | "frida_ps";

/** Mirrors `toolchain::ToolSource` — where a binding came from. */
export type ToolSource = "custom" | "path" | "venv" | "conda" | "pipx" | "managed";

/** Mirrors `toolchain::ProbeFailure` — why one candidate was rejected. */
export type ProbeFailure =
  | { kind: "not_found" }
  | { kind: "not_executable" }
  | { kind: "probe_failed"; detail: string }
  | { kind: "no_version"; detail: string };

/** Mirrors `toolchain::ProbeAttempt`. */
export interface ProbeAttempt {
  source: ToolSource;
  path: string | null;
  failure: ProbeFailure;
}

/** Mirrors `toolchain::ToolBinding`. */
export interface ToolBinding {
  tool: Tool;
  path: string;
  version: string;
  source: ToolSource;
}

/** Mirrors `toolchain::ToolState` — one tool's outcome plus the probes behind it. */
export interface ToolState {
  tool: Tool;
  binding: ToolBinding | null;
  error: AppError | null;
  attempts: ProbeAttempt[];
}

/** Mirrors `toolchain::ToolchainSnapshot`. */
export interface ToolchainSnapshot {
  tools: ToolState[];
  managedEnabled: boolean;
  managedDir: string | null;
  capturedAt: string;
}

/** `toolchain_set_override` request. */
export interface ToolchainSetOverrideRequest {
  tool: string;
  /** Absolute executable path, or `null` to return to the resolution ladder. */
  path?: string | null;
}

/** `toolchain_prepare` request. */
export interface ToolchainPrepareRequest {
  tool: string;
  version?: string | null;
  url?: string | null;
  digest?: string | null;
}

/** Mirrors `toolchain::ServerArtifact` — one verified, installed server binary. */
export interface ServerArtifact {
  path: string;
  version: string;
  abi: string;
  /** SHA-256 of the installed executable, re-verified on every cache hit. */
  sha256: string;
  size: number;
  source: string;
  fromCache: boolean;
}

/** `server_ensure` request. */
export interface ServerEnsureRequest {
  /** Device ABI, either spelling: `arm64-v8a` or `android-arm64`. */
  abi: string;
  version?: string | null;
  digest?: string | null;
  url?: string | null;
}

/* -------------------------------------------------------------------------- */
/* Devices and `frida-server`                                                 */
/* -------------------------------------------------------------------------- */

/** Mirrors `adb::DevicePlatform` — which OS family a transport speaks. */
export type DevicePlatform = "android" | "ios";

/** Mirrors `adb::Device`. */
export interface Device {
  serial: string;
  state: string;
  model: string | null;
  product: string | null;
  transportId: string | null;
  isAuthorized: boolean;
  /**
   * Which OS family the transport speaks.
   *
   * The Rust side always sends it, but a fixture written before 2.0.2 omits it,
   * and an absent platform keeps behaving as Android did.
   */
  platform?: DevicePlatform;
  /** OS version string the transport reported, e.g. `iPhone OS 16.3.1`. */
  osVersion?: string;
}

/** Mirrors `adb::AppEntry` — one application installed on the device. */
export interface AppEntry {
  package: string;
  path: string | null;
  name: string;
  system: boolean;
}

/** Mirrors `adb::ProcessInfo`. */
export interface ProcessInfo {
  pid: number;
  user: string | null;
  name: string;
  package: string | null;
}

/** Mirrors `adb::ServerState`. */
export type ServerState = "running" | "stopped" | "mismatch" | "degraded" | "unavailable";

/** Mirrors `adb::ServerStatus`. */
export interface ServerStatus {
  state: ServerState;
  pid: string | null;
  path: string | null;
  serverVersion: string | null;
  cliVersion: string | null;
  versionMatch: boolean;
  error: string | null;
}

/** Mirrors `adb::ServerStop`. */
export interface ServerStop {
  wasRunning: boolean;
  detail: string;
}

/**
 * A request that may resolve a remote or Gadget endpoint instead of a USB serial.
 *
 * The Rust boundary defaults `serial` to `""` and accepts a blank one only when
 * the request names a `remoteHost`, the saved connection is remote, or the call
 * addresses a Gadget (`ConnectionSettings::resolve`), so the marker is optional
 * rather than a required string a caller has to invent a value for.
 */
export interface RemoteEndpointFields {
  /** Remote `frida-server` or Gadget endpoint (`host:port`); overrides the saved one. */
  remoteHost?: string | null;
  /** Bearer token that endpoint requires. A secret: never logged, never echoed. */
  token?: string | null;
}

/**
 * `device_apps` request.
 *
 * A remote endpoint, a Gadget, and a USB iPhone all answer through `frida-ps`,
 * so `serial` is required only in USB Android mode — exactly like
 * `device_processes`.
 */
export interface DeviceAppsRequest extends RemoteEndpointFields {
  /** Device serial; required unless a remote or Gadget endpoint is resolved. */
  serial?: string;
  includeSystem?: boolean;
}

/** `device_processes` request. */
export interface DeviceProcessesRequest extends RemoteEndpointFields {
  /** Device serial; required unless a remote endpoint is resolved. */
  serial?: string;
}

/** `server_status` request. */
export interface ServerStatusRequest extends RemoteEndpointFields {
  /** Device serial; required unless a remote endpoint is resolved. */
  serial?: string;
  remotePath?: string | null;
}

/** `server_start` request. */
export interface ServerStartRequest {
  serial: string;
  localPath?: string | null;
  remotePath?: string | null;
  forceRestart?: boolean;
}

/** `server_stop` request. */
export interface ServerStopRequest {
  serial: string;
}

/* -------------------------------------------------------------------------- */
/* Sessions                                                                   */
/* -------------------------------------------------------------------------- */

/** Mirrors `frida::InjectMode`. */
export type InjectMode = "attach" | "spawn";

/** Mirrors `frida::TargetKind`. */
export type SessionTargetKind = "pid" | "package" | "name";

/** Mirrors `frida::ExitReason`. */
export type ExitReason = "stopped" | "cancelled" | "completed" | "failed";

/**
 * Mirrors `frida::SessionInfo`.
 *
 * The optional fields are omitted by the Rust side while they are unknown: a
 * running session genuinely has no end time, exit code, or error.
 */
export interface SessionInfo {
  sessionId: string;
  /** Device serial, or `remote:<host>` for a session that connects remotely. */
  serial: string;
  /**
   * Remote `frida-server` endpoint, when the session connects over the network.
   *
   * Omitted by the Rust side for a USB session; the token never appears here.
   */
  remoteHost?: string;
  mode: InjectMode;
  targetKind: SessionTargetKind;
  target: string;
  scriptName: string;
  state: SessionState;
  startedAt: string;
  endedAt?: string;
  durationMs: number;
  exitReason?: ExitReason;
  exitCode?: number;
  error?: string;
  /**
   * Target process id, once the runner confirmed it.
   *
   * A pid target carries it immediately; a package or name target learns it from
   * the runner's ready frame, which is what makes the session correlate with
   * `ps`.
   */
  pid?: number;
  /** The workbook script this session was started from, when it has one. */
  scriptId?: string;
  /** The `@frida-gui` values the session was rendered with. */
  values?: Record<string, unknown>;
  /** RFC 3339 of the last line that was not CLI chrome; silence, not death. */
  lastEventAt?: string;
  /** Which runner owns the process: `bridge` or `cli`. */
  runner?: string;
  /** Crash evidence the runner collected, or that a caller attached. */
  crashEvidence?: unknown;
  logCount: number;
  /**
   * The file this session's complete output is written to, when one is.
   *
   * The retained ring is bounded, so this is what a user exports when they need
   * every line a long run produced (docs/ARCHITECTURE.md §6.2).
   */
  logFilePath?: string;
}

/** Mirrors `frida::SessionLogEntry`. */
export interface SessionLogEntry {
  sessionId: string;
  sequence: number;
  timestamp: string;
  stream: LogStream;
  level: LogLevel;
  message: string;
  /** What produced it: `log`, `send`, `error`, `meta`, or `detached`. */
  eventType?: string;
  /** The structured `send()` payload, when the entry came from one. */
  payload?: unknown;
  /** Binary data carried beside the payload, base64, bounded. */
  dataBase64?: string;
  /** Whether the line is runner chrome rather than script output. */
  meta?: boolean;
  /** The script line an uncaught exception came from, when Frida reported one. */
  lineNumber?: number;
}

/**
 * `session_restart`: re-run one session, optionally with changed inputs.
 *
 * Every override is optional, so `{ sessionId }` still means exactly what it
 * always meant: re-run the original request verbatim.
 */
export interface SessionRestartRequest {
  sessionId: string;
  /** Replacement script source; its `@frida-gui` block is re-read from it. */
  scriptSource?: string;
  /** Replacement script name for the tab. */
  scriptName?: string;
  /** Replacement parameter values; omitted keeps the original ones. */
  values?: Record<string, unknown>;
  /** Replacement extra Frida CLI flags. */
  extraArgs?: string[];
}

/** `session_call_rpc`: one `rpc.exports` method and its arguments. */
export interface SessionCallRpcRequest {
  sessionId: string;
  /** Export name, exactly as the script declares it. */
  method: string;
  /** Positional arguments the export receives. */
  args?: unknown[];
  /** How long to wait for the answer, clamped to `500..=60000` by the backend. */
  timeoutMs?: number;
}

/** `session_eval`: JavaScript evaluated in the live script's own realm. */
export interface SessionEvalRequest {
  sessionId: string;
  /** The expression or statements to evaluate. */
  code: string;
  /** How long to wait for the answer, clamped to `500..=60000` by the backend. */
  timeoutMs?: number;
}

/** `session_rpc_exports`: list the exports the live script declares. */
export interface SessionRpcExportsRequest {
  sessionId: string;
  /** How long to wait for the answer, clamped to `500..=30000` by the backend. */
  timeoutMs?: number;
}

/** `session_export_logs`: where one session's complete output is written. */
export interface SessionExportLogsRequest {
  sessionId: string;
  /** Target file; blank or absent picks a file in the configured log directory. */
  destination?: string;
}

/** Mirrors `frida::LogExportOutcome` — what one log export wrote. */
export interface LogExportOutcome {
  /** The file that now holds the export. */
  path: string;
  /** How many lines it carries. */
  lines: number;
  /** How many bytes it occupies. */
  bytes: number;
}

/** `session_start` request. */
export interface SessionStartRequest extends RemoteEndpointFields {
  /** Device serial; required unless a remote endpoint is resolved. */
  serial?: string;
  /**
   * Address a `frida-gadget` endpoint even when the saved mode is USB.
   *
   * A gadget needs no serial: the loopback endpoint is the default, and a blank
   * target becomes `Gadget` / `name` at the boundary.
   */
  isGadget?: boolean;
  mode: InjectMode;
  targetKind: SessionTargetKind;
  target: string;
  scriptName?: string;
  scriptSource: string;
  /** `@frida-gui` values, keyed by parameter name. */
  values?: Record<string, unknown>;
  /** Identity of the workbook script this run came from. */
  scriptId?: string;
  /** Extra Frida CLI flags; a CLI-only flag also forces the CLI runner. */
  extraArgs?: string[];
  /** Environment overrides, applied on top of the UTF-8 variables. */
  env?: Record<string, string>;
}

/** `session_stop` request — one session by id. */
export interface SessionIdRequest {
  sessionId: string;
}

/** `session_logs` request. */
export interface SessionLogsRequest {
  sessionId: string;
  afterSeq?: number | null;
}

/* -------------------------------------------------------------------------- */
/* Pre-flight                                                                 */
/* -------------------------------------------------------------------------- */

/** Mirrors `preflight::CheckId`. */
export type PreflightCheckId =
  | "device"
  | "root"
  | "abi"
  | "cli"
  | "server-binary"
  | "server"
  | "target";

/** Mirrors `preflight::CheckStatus`. */
export type CheckStatus = "pass" | "fail";

/** Mirrors `preflight::PreflightCheck`. */
export interface PreflightCheck {
  id: PreflightCheckId;
  label: string;
  status: CheckStatus;
  message: string;
  action: string | null;
}

/** Mirrors `preflight::PreflightWarning` — an advisory that cannot fail the gate. */
export interface PreflightWarning {
  /** Stable identifier, e.g. `host-encoding`. */
  id: string;
  /** `info`, `warn`, or `error`. */
  severity: string;
  message: string;
  suggestion: string;
}

/** Mirrors `adb::DetectedProtection` — one packer or anti-analysis product. */
export interface DetectedProtection {
  /** Product name, e.g. `360 Jiagu`. */
  vendor: string;
  /** `packer`, `dex-protector`, `anti-debug`, or `anti-tamper`. */
  category: string;
  /** The APK entries that matched, in detection order. */
  indicators: string[];
  /** `low`, `medium`, or `high`: how likely a naive hook fails. */
  riskLevel: string;
  /** What actually works against this product. */
  hookAdvice: string;
}

/** Mirrors `preflight::PreflightReport`. */
export interface PreflightReport {
  ready: boolean;
  deviceSerial: string;
  abi: string | null;
  cliVersion: string | null;
  serverVersion: string | null;
  serverPath: string | null;
  targetAvailable: boolean;
  checkedAt: string;
  checks: PreflightCheck[];
  /** Advisories that change what a run should expect, never whether it starts. */
  warnings?: PreflightWarning[];
  /** Packers and anti-analysis products the target APK ships. */
  protections?: DetectedProtection[];
}

/** The attach target, as the form submits it. */
export interface TargetRequest {
  kind: "pid" | "package" | "name";
  value: string;
}

/** `preflight_run` request — also the `context` of a repair. */
export interface PreflightRequest extends RemoteEndpointFields {
  /** Device serial; required unless a remote endpoint is resolved. */
  serial?: string;
  /** Address a `frida-gadget` endpoint even when the saved mode is USB. */
  isGadget?: boolean;
  /** OS family of the device, so an iPhone run never probes `adb`. */
  platform?: DevicePlatform | null;
  mode?: "attach" | "spawn" | null;
  target?: TargetRequest | null;
  serverPath?: string | null;
  serverDigest?: string | null;
}

/** `preflight_repair` request. */
export interface PreflightRepairRequest {
  checkId: string;
  context: PreflightRequest;
}

/* -------------------------------------------------------------------------- */
/* Scripts                                                                    */
/* -------------------------------------------------------------------------- */

/** Mirrors `script_params::ParameterType`. */
export type ParameterType = "string" | "number" | "boolean" | "select";

/**
 * Mirrors `script_params::Parameter`.
 *
 * `hasDefault` is what tells a declared `false`, `0`, or `""` apart from an
 * omitted default, so a form never invents one.
 */
export interface ScriptParameter {
  name: string;
  label: string;
  description?: string;
  placeholder?: string;
  type: ParameterType;
  required: boolean;
  default?: unknown;
  hasDefault: boolean;
  options?: string[];
}

/** Mirrors `script_params::ParameterSchema` (`Metadata`). */
export interface ParameterSchema {
  name: string;
  description: string;
  parameters: ScriptParameter[];
}

/** `script_parse` request. */
export interface ScriptParseRequest {
  source: string;
}

/**
 * Mirrors `script_hub::ScriptTemplate` — one curated catalog entry.
 *
 * `parameterCount` is derived from the source's `@frida-gui` block on the Rust
 * side, so a hub card can show "3 inputs" without parsing the script a second
 * time here; `source` is what actually loads into the editor.
 */
export interface ScriptTemplate {
  id: string;
  name: string;
  category: string;
  description: string;
  apiGeneration: string;
  /** One of `SAFETY_TIERS`: how much the template changes or reveals. */
  safetyTier: string;
  /** Why that tier, in one sentence. */
  safetyNotes: string;
  tags: string[];
  source: string;
  parameterCount: number;
}

/** Mirrors `storage::LocalScript`. */
export interface LocalScript {
  id: string;
  name: string;
  description: string;
  tags: string[];
  favorite: boolean;
  source: string;
  origin: string;
  createdAt: string;
  updatedAt: string;
  lastUsedAt: string;
}

/**
 * Mirrors `storage::ScriptSaveRequest`.
 *
 * Every field carries `#[serde(default)]` on the Rust side, so the wire accepts
 * a partial record and the store fills the rest — hence the optional markers.
 */
export interface ScriptSaveRequest {
  id?: string;
  name?: string;
  description?: string;
  tags?: string[];
  favorite?: boolean;
  source?: string;
  origin?: string;
}

/** Mirrors `commands::dto::ImportedScriptDto`. */
export interface ImportedScript {
  name: string;
  source: string;
  sizeBytes: number;
  origin: string;
}

/** `script_import` request. */
export interface ScriptImportRequest {
  path: string;
}

/** `script_local_delete`, `script_local_record_run`, `profile_*`: one record by id. */
export interface RecordIdRequest {
  id: string;
}

/* -------------------------------------------------------------------------- */
/* Profiles                                                                   */
/* -------------------------------------------------------------------------- */

/** Mirrors `storage::Profile`. */
export interface Profile {
  id: string;
  name: string;
  deviceSerial: string;
  packageName: string;
  target: string;
  mode: string;
  targetKind: string;
  scriptName: string;
  scriptSource: string;
  scriptID: string;
  variables: Record<string, string>;
  serverPath: string;
  createdAt: string;
  updatedAt: string;
  lastRunAt: string;
  /** Extra Frida CLI flags the profile runs with; omitted when there are none. */
  extraArgs?: string[];
}

/** Mirrors `storage::ProfileSaveRequest`. */
export interface ProfileSaveRequest {
  id?: string;
  name?: string;
  deviceSerial?: string;
  packageName?: string;
  target?: string;
  mode?: string;
  targetKind?: string;
  scriptName?: string;
  scriptSource?: string;
  scriptID?: string;
  variables?: Record<string, string>;
  serverPath?: string;
  /** Extra Frida CLI flags; the backend trims and bounds them. */
  extraArgs?: string[];
}

/* -------------------------------------------------------------------------- */
/* Settings                                                                   */
/* -------------------------------------------------------------------------- */

/** Mirrors `storage::Theme`. */
export type Theme = "dark" | "light" | "system";

/** Mirrors `storage::LogSaveMode` — whether a session's output is also a file. */
export type LogSaveMode = "off" | "app_dir" | "custom_dir";

/**
 * Mirrors `storage::LoggingSettings` — where session output is written, and how
 * large one file may grow.
 *
 * The mode and the directory are separate on purpose: switching to `app_dir`
 * must not forget the custom directory the user already picked.
 */
export interface LoggingSettings {
  mode: LogSaveMode;
  /** Directory `custom_dir` writes into; empty falls back to the app directory. */
  customDir: string;
  /** Cap on one session's log file, in megabytes, clamped by the backend. */
  maxFileMb: number;
}

/** Mirrors `storage::ToolchainSettings`. */
export interface ToolchainSettings {
  adbOverride?: string;
  fridaOverride?: string;
}

/** Mirrors `storage::ConnectionMode` — USB, a remote `frida-server`, or a Gadget. */
export type ConnectionMode = "usb" | "remote" | "gadget";

/**
 * Mirrors `storage::ConnectionSettings` — where sessions connect.
 *
 * Both address fields are plain strings, not a parsed URL: the value is handed to
 * the Frida CLI verbatim (`-H <host> --token <token>`), so a typo is rejected
 * where it is used instead of being silently "fixed" here.
 */
export interface ConnectionSettings {
  mode: ConnectionMode;
  /**
   * `host:port` of a remote `frida-server` or a Gadget; empty in USB mode.
   *
   * Gadget mode tolerates an empty value: the Rust boundary then defaults it to
   * `127.0.0.1:27042`, which is the port Frida's own Gadget configuration names.
   */
  remoteHost: string;
  /** Bearer token the remote server requires. Empty when it requires none. */
  token: string;
}

/** Mirrors `storage::Settings`. */
export interface Settings {
  toolchain: ToolchainSettings;
  managedDir: string;
  mirrorBaseUrl: string;
  proxyUrl: string;
  theme: Theme;
  terminalHeight: number;
  autoPreflightBeforeInject: boolean;
  /**
   * The built-in MCP server block. Optional so a fixture written before the MCP
   * panel existed still type-checks; the Rust side always sends it, and
   * `stores/workspace.ts` preserves whatever it read on every save.
   */
  mcp?: McpSettings;
  /**
   * USB or remote connection. Optional for the same reason as `mcp`: an older
   * fixture omits it, `stores/workspace.ts` normalises it to USB on read, and the
   * Rust side defaults a missing block to USB.
   */
  connection?: ConnectionSettings;
  /**
   * Where session output is also written. Optional for the same reason as the
   * blocks above: an older fixture omits it, and `stores/workspace.ts`
   * normalises it to "off" on read.
   */
  logging?: LoggingSettings;
}

/* -------------------------------------------------------------------------- */
/* MCP server                                                                 */
/* -------------------------------------------------------------------------- */

/** Mirrors `storage::McpSettings` — the persisted half of `settings.json`. */
export interface McpSettings {
  enabled: boolean;
  port: number;
  requireAuth: boolean;
  authToken: string;
}

/** Mirrors `core::mcp::McpStatus` — what the settings panel renders. */
export interface McpStatus {
  running: boolean;
  host: string;
  port: number;
  endpointUrl: string;
  requireAuth: boolean;
  authToken: string;
  totalCalls: number;
  lastTool: string | null;
  lastCallAt: string | null;
  lastError: string | null;
  toolCount: number;
}

/** Mirrors `commands::dto::McpStartRequest` — the fields a start may override. */
export interface McpStartRequest {
  port?: number | null;
  requireAuth?: boolean | null;
  enabled?: boolean | null;
}

/* -------------------------------------------------------------------------- */
/* CodeShare                                                                  */
/* -------------------------------------------------------------------------- */

/** Mirrors `codeshare::ResultSource`. */
export type ResultSource = "online" | "cache";

/** Mirrors `storage::TrustState`. */
export type TrustState = "new" | "trusted" | "changed";

/** Mirrors `codeshare::ProjectSummary`. */
export interface ProjectSummary {
  reference: string;
  name: string;
  description: string;
  owner: string;
  slug: string;
  likes: number;
  views: string;
  url: string;
}

/** Mirrors `codeshare::SearchResult`. */
export interface SearchResult {
  items: ProjectSummary[];
  query: string;
  page: number;
  totalPages: number;
  source: ResultSource;
  cachedAt: string | null;
  warning: string | null;
}

/** Mirrors `codeshare::SharedProject`. */
export interface SharedProject {
  reference: string;
  id: string;
  name: string;
  description: string;
  owner: string;
  slug: string;
  fridaVersion: string;
  likes: number;
  source: string;
  fingerprint: string;
  trustState: TrustState;
  url: string;
  origin: ResultSource;
  cachedAt: string | null;
  warning: string | null;
}

/** `codeshare_search` request. */
export interface CodeshareSearchRequest {
  query?: string;
  page?: number;
}

/** `codeshare_project` request. */
export interface CodeshareProjectRequest {
  reference: string;
}

/** `codeshare_trust` request. */
export interface CodeshareTrustRequest {
  reference: string;
  fingerprint: string;
}

/* -------------------------------------------------------------------------- */
/* Diagnostics and logs                                                       */
/* -------------------------------------------------------------------------- */

/** Mirrors `diagnostics::DiagnosticCode`. */
export type DiagnosticCode =
  | "spawn-timeout"
  | "gadget-required"
  | "early-end-of-stream"
  | "permission-denied"
  | "version-mismatch"
  | "attach-target-missing"
  | "device-unavailable"
  | "port-busy"
  | "script-error";

/** Mirrors `diagnostics::DiagnosticFinding`. */
export interface DiagnosticFinding {
  code: DiagnosticCode;
  title: string;
  reason: string;
  action: string;
  recovery: RecoveryAction;
  recoverable: boolean;
}

/** Mirrors `diagnostics::LogEntry` — one retained application log line. */
export interface LogEntry {
  seq: number;
  timestamp: string;
  level: LogLevel;
  source: string;
  message: string;
  finding?: DiagnosticFinding;
}

/**
 * The device facts a bundle may carry.
 *
 * Mirrors `dto::DeviceReportRequest`, whose every field is `#[serde(default)]`:
 * a bundle without a device snapshot sends no `device` at all, and one with a
 * partial snapshot sends only what it knows.
 */
export interface DeviceReport {
  serial?: string;
  androidRelease?: string | null;
  sdk?: string | null;
  abi?: string | null;
  selinux?: string | null;
  serverState?: string | null;
  serverVersion?: string | null;
  cliVersion?: string | null;
  versionMatch?: boolean | null;
}

/** `diagnostics_bundle` request. */
export interface BundleRequest {
  destination: string;
  device?: DeviceReport | null;
  serverLog?: string;
  logcat?: string;
}

/** Mirrors `diagnostics::BundleOutcome`. */
export interface BundleOutcome {
  path: string;
  sizeBytes: number;
  redactions: number;
}

/** `diagnostics_classify` request. */
export interface ClassifyRequest {
  source?: string;
  message: string;
}

/** `log_list` request. */
export interface LogListRequest {
  afterSeq?: number | null;
}

/**
 * Mirrors `operations::OperationId` — the eighteen allowlisted Ctrl+K ids.
 *
 * Each id runs compiled-in backend logic through one command. There is no
 * free-form operation: an id outside this union is refused as `params_invalid`
 * before anything is spawned, and the palette catalog keys its entries on it.
 */
export type OperationId =
  | "adb-forward-frida"
  | "android-version"
  | "device-abi"
  | "frida-apps"
  | "frida-compat-report"
  | "frida-devices"
  | "frida-logcat"
  | "frida-processes"
  | "frida-server-log"
  | "frida-server-path"
  | "frida-server-pid"
  | "frida-server-start"
  | "frida-server-stop"
  | "frida-server-user"
  | "frida-server-version"
  | "frida-smoke-usb"
  | "root-check"
  | "toolchain-report";

/**
 * Mirrors `operations::OperationOutput` — one operation's redacted report.
 *
 * `lines` are the stored log lines, so what a palette row shows is exactly what
 * the terminal appended. A failed operation still resolves: `ok: false` is the
 * answer ("the server did not start"), not a rejection.
 */
export interface OperationOutput {
  id: OperationId;
  ok: boolean;
  summary: string;
  lines: string[];
}

/** `diagnostics_run_operation` request. */
export interface OperationRequest {
  id: OperationId;
  /**
   * Required by every operation except `toolchain-report`, `frida-devices`, and
   * `frida-smoke-usb`; the boundary refuses the rest as `params_invalid`.
   */
  serial?: string | null;
}

/* -------------------------------------------------------------------------- */
/* Updater and external links                                                 */
/* -------------------------------------------------------------------------- */

/** `app_open_url` request — one of the updater's two allowlisted origins. */
export interface OpenUrlRequest {
  url: string;
}

/** Mirrors `core::updater::UpdateCheckResult` — the newest published release. */
export interface UpdateCheckResult {
  /** The version this build reports. */
  currentVersion: string;
  /** The newest published version, without its leading `v`. */
  latestVersion: string;
  updateAvailable: boolean;
  releaseName: string;
  /** The release's page on GitHub. */
  releaseUrl: string;
  /** RFC 3339 publication timestamp, verbatim from GitHub. */
  publishedAt: string;
  /** Release notes, as Markdown. Rendered as plain pre-wrapped text. */
  notes: string;
  installerName: string;
  installerUrl: string;
  /** Declared size of the installer asset, in bytes; zero when unknown. */
  installerSize: number;
  sha256SumsUrl: string;
}

/**
 * Mirrors `core::updater::UpdateInstallRequest`.
 *
 * Every field is echoed from the {@link UpdateCheckResult} the user just saw, so
 * the installer is identified by name and digest rather than by "the newest one".
 */
export interface UpdateInstallRequest {
  version: string;
  /** File name of the asset; also the digest list's key. */
  installerName: string;
  installerUrl: string;
  sha256SumsUrl: string;
  releaseUrl: string;
}

/** Mirrors `core::updater::UpdateInstallOutcome` — one verified download. */
export interface UpdateInstallOutcome {
  version: string;
  /** Where the verified installer was written. */
  installerPath: string;
  /** The SHA-256 that was verified, lowercase hex. */
  sha256: string;
  /** Whether the installer was started. `false` where the user must run it. */
  launched: boolean;
  /** The release page, so the UI can offer it either way. */
  releaseUrl: string;
}

/* -------------------------------------------------------------------------- */
/* Command map                                                                */
/* -------------------------------------------------------------------------- */

/**
 * The IPC surface, mirroring the registration order in `src-tauri/src/lib.rs`.
 *
 * Every entry is `request → response`; `null` means "no argument"/"no payload",
 * which is what Tauri's `()` maps to on the wire. Keeping the map here means a
 * store's `invoke<T>` gets its response type from one place.
 */
export interface Commands {
  get_app_info: { request: null; response: AppInfo };
  app_open_url: { request: OpenUrlRequest; response: null };

  update_check: { request: null; response: UpdateCheckResult };
  update_install: { request: UpdateInstallRequest; response: UpdateInstallOutcome };

  toolchain_snapshot: { request: null; response: ToolchainSnapshot };
  toolchain_set_override: {
    request: ToolchainSetOverrideRequest;
    response: ToolchainSnapshot;
  };
  toolchain_prepare: { request: ToolchainPrepareRequest; response: ToolchainSnapshot };
  server_ensure: { request: ServerEnsureRequest; response: ServerArtifact };

  device_list: { request: null; response: Device[] };
  device_apps: { request: DeviceAppsRequest; response: AppEntry[] };
  device_processes: { request: DeviceProcessesRequest; response: ProcessInfo[] };
  server_status: { request: ServerStatusRequest; response: ServerStatus };
  server_start: { request: ServerStartRequest; response: ServerStatus };
  server_stop: { request: ServerStopRequest; response: ServerStop };

  session_start: { request: SessionStartRequest; response: SessionInfo };
  session_stop: { request: SessionIdRequest; response: SessionInfo };
  session_restart: { request: SessionRestartRequest; response: SessionInfo };
  session_list: { request: null; response: SessionInfo[] };
  session_logs: { request: SessionLogsRequest; response: SessionLogEntry[] };
  session_call_rpc: { request: SessionCallRpcRequest; response: unknown };
  session_eval: { request: SessionEvalRequest; response: unknown };
  session_rpc_exports: { request: SessionRpcExportsRequest; response: string[] };
  session_export_logs: { request: SessionExportLogsRequest; response: LogExportOutcome };

  preflight_run: { request: PreflightRequest; response: PreflightReport };
  preflight_repair: { request: PreflightRepairRequest; response: PreflightReport };

  script_parse: { request: ScriptParseRequest; response: ParameterSchema | null };
  script_hub_list: { request: null; response: ScriptTemplate[] };
  script_local_list: { request: null; response: LocalScript[] };
  script_local_save: { request: ScriptSaveRequest; response: LocalScript };
  script_local_delete: { request: RecordIdRequest; response: null };
  script_local_record_run: { request: RecordIdRequest; response: null };
  script_import: { request: ScriptImportRequest; response: ImportedScript };

  profile_list: { request: null; response: Profile[] };
  profile_get: { request: RecordIdRequest; response: Profile };
  profile_save: { request: ProfileSaveRequest; response: Profile };
  profile_delete: { request: RecordIdRequest; response: null };
  profile_last: { request: null; response: Profile | null };
  profile_mark_run: { request: RecordIdRequest; response: Profile };

  settings_get: { request: null; response: Settings };
  settings_save: { request: Settings; response: Settings };

  mcp_status: { request: null; response: McpStatus };
  mcp_start: { request: McpStartRequest | null; response: McpStatus };
  mcp_stop: { request: null; response: McpStatus };
  mcp_rotate_token: { request: null; response: McpStatus };

  codeshare_search: { request: CodeshareSearchRequest; response: SearchResult };
  codeshare_project: { request: CodeshareProjectRequest; response: SharedProject };
  codeshare_trust: { request: CodeshareTrustRequest; response: TrustState };

  diagnostics_classify: { request: ClassifyRequest; response: DiagnosticFinding | null };
  diagnostics_run_operation: { request: OperationRequest; response: OperationOutput };
  diagnostics_bundle: { request: BundleRequest; response: BundleOutcome };
  log_list: { request: LogListRequest; response: LogEntry[] };
  log_clear: { request: null; response: null };
}

/** One registered command name. */
export type CommandName = keyof Commands;

/** The argument a command takes, or `null` when it takes none. */
export type CommandRequest<Name extends CommandName> = Commands[Name]["request"];

/** What a command resolves with. */
export type CommandResponse<Name extends CommandName> = Commands[Name]["response"];
