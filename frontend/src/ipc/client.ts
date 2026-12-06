/**
 * The typed IPC client: one function per registered command, plus the single
 * event subscription the whole workbench shares.
 *
 * Stores call these wrappers and never `invoke`. Two guarantees make the client
 * worth the indirection:
 *
 * - **Typed both ways.** Every wrapper's argument and result come from the
 *   `Commands` map in `ipc/types.ts`, so a DTO change breaks the caller, not the
 *   user.
 * - **One failure shape.** A rejected call leaves this module as an `AppError`
 *   (`lib/errors.ts`), so no store has to inspect what a promise rejected with.
 *
 * Without a Tauri host every call resolves to a labelled fixture from
 * `ipc/preview-mock.ts` instead of throwing, which is what makes `npm run dev`
 * in a browser a usable review surface.
 */

import { hasTauriHost, invokeCommand, listenEvent, type Unsubscribe } from "../lib/tauri-api";
import { normalizeError } from "../lib/errors";
import { previewBootEvent, previewResponse } from "./preview-mock";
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
  DiagnosticFinding,
  ImportedScript,
  LocalScript,
  LogEntry,
  LogExportOutcome,
  McpStartRequest,
  McpStatus,
  OperationOutput,
  ParameterSchema,
  PreflightReport,
  ProcessInfo,
  Profile,
  ProfileSaveRequest,
  RuntimeProgressEvent,
  ScriptParseRequest,
  ScriptSaveRequest,
  ScriptTemplate,
  SearchResult,
  ServerArtifact,
  ServerStatus,
  ServerStop,
  SessionCallRpcRequest,
  SessionEvalRequest,
  SessionExportLogsRequest,
  SessionInfo,
  SessionLogEntry,
  SessionLogEvent,
  SessionRestartRequest,
  SessionRpcExportsRequest,
  SessionUpdatedEvent,
  Settings,
  SharedProject,
  ToolchainSnapshot,
  TrustState,
  UpdateCheckResult,
  UpdateInstallOutcome
} from "./types";

/**
 * True in a bare Vite tab: commands answer from `ipc/preview-mock.ts` and no
 * event ever arrives from a device. The workbench labels itself accordingly.
 */
export function isPreviewMode(): boolean {
  return !hasTauriHost();
}

/** A payload command takes one argument; a null-request command takes none. */
type ArgsOf<Name extends CommandName> = CommandRequest<Name> extends null
  ? []
  : [request: CommandRequest<Name>];

/**
 * Sends one command and normalises whatever comes back.
 *
 * The wire argument is always `{ request }` for payload commands
 * (docs/ARCHITECTURE.md §6.1: Tauri takes a command's argument name from the
 * Rust parameter identifier, and every payload command names it `request`).
 */
async function call<Name extends CommandName>(
  name: Name,
  ...args: ArgsOf<Name>
): Promise<CommandResponse<Name>> {
  const request = (args.length === 0 ? null : args[0]) as CommandRequest<Name>;

  if (!hasTauriHost()) {
    return previewResponse(name, request);
  }

  try {
    return request === null
      ? await invokeCommand<CommandResponse<Name>>(name)
      : await invokeCommand<CommandResponse<Name>>(name, { request });
  } catch (error) {
    throw normalizeError(error);
  }
}

/* -------------------------------------------------------------------------- */
/* Shell and toolchain                                                        */
/* -------------------------------------------------------------------------- */

/** `get_app_info` — the shell identity and pinned versions. */
export const getAppInfo = (): Promise<AppInfo> => call("get_app_info");

/**
 * `app_open_url` — open one allowlisted address in the user's browser.
 *
 * A webview that navigates itself away from the workbench is a security problem,
 * so every external link goes through this command and the backend decides what
 * may be opened (docs/ARCHITECTURE.md §4.14).
 */
export const appOpenUrl = (request: CommandRequest<"app_open_url">): Promise<null> =>
  call("app_open_url", request);

/* -------------------------------------------------------------------------- */
/* Updates                                                                    */
/* -------------------------------------------------------------------------- */

/** `update_check` — the newest published release, compared with this build. */
export const updateCheck = (): Promise<UpdateCheckResult> => call("update_check");

/**
 * `update_install` — download, verify against the release's `SHA256SUMS`, and
 * launch one installer.
 *
 * The request echoes the check the user saw, so a release published in between
 * cannot swap the artifact under them.
 */
export const updateInstall = (
  request: CommandRequest<"update_install">
): Promise<UpdateInstallOutcome> => call("update_install", request);

/** `toolchain_snapshot` — the last probe of `adb`, `frida`, and `frida-ps`. */
export const toolchainSnapshot = (): Promise<ToolchainSnapshot> => call("toolchain_snapshot");

/** `toolchain_set_override` — pin one tool to a path, or `null` to redetect. */
export const toolchainSetOverride = (
  request: CommandRequest<"toolchain_set_override">
): Promise<ToolchainSnapshot> => call("toolchain_set_override", request);

/** `toolchain_prepare` — resolve or fetch one tool, verified by digest. */
export const toolchainPrepare = (
  request: CommandRequest<"toolchain_prepare">
): Promise<ToolchainSnapshot> => call("toolchain_prepare", request);

/** `server_ensure` — the verified single-ABI `frida-server` artifact. */
export const serverEnsure = (request: CommandRequest<"server_ensure">): Promise<ServerArtifact> =>
  call("server_ensure", request);

/* -------------------------------------------------------------------------- */
/* Devices and `frida-server`                                                 */
/* -------------------------------------------------------------------------- */

/** `device_list` — attached devices with their authorization state. */
export const deviceList = (): Promise<Device[]> => call("device_list");

/** `device_apps` — installed packages, optionally including system apps. */
export const deviceApps = (request: CommandRequest<"device_apps">): Promise<AppEntry[]> =>
  call("device_apps", request);

/** `device_processes` — running processes that can be attached to. */
export const deviceProcesses = (
  request: CommandRequest<"device_processes">
): Promise<ProcessInfo[]> => call("device_processes", request);

/** `server_status` — read-only server state and version match. */
export const serverStatus = (request: CommandRequest<"server_status">): Promise<ServerStatus> =>
  call("server_status", request);

/** `server_start` — push when needed, then launch and re-probe. */
export const serverStart = (request: CommandRequest<"server_start">): Promise<ServerStatus> =>
  call("server_start", request);

/** `server_stop` — kill every server process and report what happened. */
export const serverStop = (request: CommandRequest<"server_stop">): Promise<ServerStop> =>
  call("server_stop", request);

/* -------------------------------------------------------------------------- */
/* Sessions                                                                   */
/* -------------------------------------------------------------------------- */

/** `session_start` — inject a script and return the new session. */
export const sessionStart = (request: CommandRequest<"session_start">): Promise<SessionInfo> =>
  call("session_start", request);

/** `session_stop` — stop one session and return its final state. */
export const sessionStop = (request: CommandRequest<"session_stop">): Promise<SessionInfo> =>
  call("session_stop", request);

/**
 * `session_restart` — re-run one session, optionally with changed inputs.
 *
 * The request carries every override as optional, so `{ sessionId }` is still a
 * verbatim replay of the original request and `reinject()` keeps its meaning.
 */
export const sessionRestart = (request: SessionRestartRequest): Promise<SessionInfo> =>
  call("session_restart", request);

/** `session_list` — every session this process knows about. */
export const sessionList = (): Promise<SessionInfo[]> => call("session_list");

/** `session_logs` — retained lines, optionally after a sequence number. */
export const sessionLogs = (request: CommandRequest<"session_logs">): Promise<SessionLogEntry[]> =>
  call("session_logs", request);

/** `session_call_rpc` — call one `rpc.exports` method on a live script. */
export const sessionCallRpc = (request: SessionCallRpcRequest): Promise<unknown> =>
  call("session_call_rpc", request);

/** `session_eval` — evaluate JavaScript in the live script's own realm. */
export const sessionEval = (request: SessionEvalRequest): Promise<unknown> =>
  call("session_eval", request);

/** `session_rpc_exports` — the export names the live script declares. */
export const sessionRpcExports = (request: SessionRpcExportsRequest): Promise<string[]> =>
  call("session_rpc_exports", request);

/** `session_export_logs` — write one session's complete output and report it. */
export const sessionExportLogs = (
  request: SessionExportLogsRequest
): Promise<LogExportOutcome> => call("session_export_logs", request);

/* -------------------------------------------------------------------------- */
/* Pre-flight                                                                 */
/* -------------------------------------------------------------------------- */

/** `preflight_run` — the seven checks, read-only. */
export const preflightRun = (
  request: CommandRequest<"preflight_run">
): Promise<PreflightReport> => call("preflight_run", request);

/** `preflight_repair` — apply one check's repair and return a fresh report. */
export const preflightRepair = (
  request: CommandRequest<"preflight_repair">
): Promise<PreflightReport> => call("preflight_repair", request);

/* -------------------------------------------------------------------------- */
/* Scripts and profiles                                                       */
/* -------------------------------------------------------------------------- */

/** `script_parse` — the `@frida-gui` schema, or `null` when the script has none. */
export const scriptParse = (request: ScriptParseRequest): Promise<ParameterSchema | null> =>
  call("script_parse", request);

/**
 * `script_hub_list` — the curated template catalog, in catalog order.
 *
 * Embedded data on the Rust side, so the hub renders in browser preview and on a
 * host with no toolchain resolved.
 */
export const scriptHubList = (): Promise<ScriptTemplate[]> => call("script_hub_list");

/** `script_local_list` — scripts saved on this machine. */
export const scriptLocalList = (): Promise<LocalScript[]> => call("script_local_list");

/** `script_local_save` — upsert one local script. */
export const scriptLocalSave = (request: ScriptSaveRequest): Promise<LocalScript> =>
  call("script_local_save", request);

/** `script_local_delete` — remove one local script. */
export const scriptLocalDelete = (request: CommandRequest<"script_local_delete">): Promise<null> =>
  call("script_local_delete", request);

/** `script_local_record_run` — bump a script's last-used timestamp. */
export const scriptLocalRecordRun = (
  request: CommandRequest<"script_local_record_run">
): Promise<null> => call("script_local_record_run", request);

/** `script_import` — read a script from a path the picker returned. */
export const scriptImport = (request: CommandRequest<"script_import">): Promise<ImportedScript> =>
  call("script_import", request);

/** `profile_list` — every saved run configuration. */
export const profileList = (): Promise<Profile[]> => call("profile_list");

/** `profile_get` — one profile by id. */
export const profileGet = (request: CommandRequest<"profile_get">): Promise<Profile> =>
  call("profile_get", request);

/** `profile_save` — upsert one profile. */
export const profileSave = (request: ProfileSaveRequest): Promise<Profile> =>
  call("profile_save", request);

/** `profile_delete` — remove one profile. */
export const profileDelete = (request: CommandRequest<"profile_delete">): Promise<null> =>
  call("profile_delete", request);

/** `profile_last` — the profile the last run used, if any. */
export const profileLast = (): Promise<Profile | null> => call("profile_last");

/** `profile_mark_run` — record that a profile just ran. */
export const profileMarkRun = (request: CommandRequest<"profile_mark_run">): Promise<Profile> =>
  call("profile_mark_run", request);

/* -------------------------------------------------------------------------- */
/* Settings, CodeShare, diagnostics                                           */
/* -------------------------------------------------------------------------- */

/** `settings_get` — the preferences in force. */
export const settingsGet = (): Promise<Settings> => call("settings_get");

/** `settings_save` — persist and apply preferences; returns the saved values. */
export const settingsSave = (request: Settings): Promise<Settings> =>
  call("settings_save", request);

/* -------------------------------------------------------------------------- */
/* MCP server                                                                 */
/* -------------------------------------------------------------------------- */

/** `mcp_status` — the listener as the settings panel renders it. */
export const mcpStatus = (): Promise<McpStatus> => call("mcp_status");

/**
 * `mcp_start` — bind the loopback listener, persisting any override first.
 *
 * No request starts the listener on the stored settings; a request overrides the
 * fields it carries and saves them, so the next launch agrees with this start.
 */
export const mcpStart = (request?: McpStartRequest): Promise<McpStatus> =>
  call("mcp_start", request ?? null);

/** `mcp_stop` — release the port; idempotent. */
export const mcpStop = (): Promise<McpStatus> => call("mcp_stop");

/** `mcp_rotate_token` — mint, persist, and return a fresh bearer token. */
export const mcpRotateToken = (): Promise<McpStatus> => call("mcp_rotate_token");

/** `codeshare_search` — browse or search CodeShare, cache included. */
export const codeshareSearch = (request: CodeshareSearchRequest): Promise<SearchResult> =>
  call("codeshare_search", request);

/** `codeshare_project` — one project's source, fingerprint, and trust state. */
export const codeshareProject = (
  request: CommandRequest<"codeshare_project">
): Promise<SharedProject> => call("codeshare_project", request);

/** `codeshare_trust` — record review at one fingerprint. */
export const codeshareTrust = (request: CommandRequest<"codeshare_trust">): Promise<TrustState> =>
  call("codeshare_trust", request);

/** `diagnostics_classify` — the finding a log line matches, if any. */
export const diagnosticsClassify = (
  request: CommandRequest<"diagnostics_classify">
): Promise<DiagnosticFinding | null> => call("diagnostics_classify", request);

/** `diagnostics_run_operation` — run one allowlisted palette operation. */
export const diagnosticsRunOperation = (
  request: CommandRequest<"diagnostics_run_operation">
): Promise<OperationOutput> => call("diagnostics_run_operation", request);

/** `diagnostics_bundle` — write a redacted bundle and report its size. */
export const diagnosticsBundle = (request: CommandRequest<"diagnostics_bundle">): Promise<BundleOutcome> =>
  call("diagnostics_bundle", request);

/** `log_list` — retained application log lines, optionally after a sequence. */
export const logList = (request: CommandRequest<"log_list">): Promise<LogEntry[]> =>
  call("log_list", request);

/** `log_clear` — drop the retained application log. */
export const logClear = (): Promise<null> => call("log_clear");

/* -------------------------------------------------------------------------- */
/* Events                                                                     */
/* -------------------------------------------------------------------------- */

/**
 * What the app wants done with each event. Every handler is optional: a region
 * that does not show progress simply does not register for it.
 */
export interface AppEventHandlers {
  onLog?: (event: AppLogEvent) => void;
  onSessionUpdated?: (event: SessionUpdatedEvent) => void;
  onSessionLog?: (event: SessionLogEvent) => void;
  onProgress?: (event: RuntimeProgressEvent) => void;
  /** Receives a handler that threw, so the terminal can report it once. */
  onHandlerError?: (error: unknown, event: string) => void;
}

function guard<T>(
  event: string,
  handler: (payload: T) => void,
  report: AppEventHandlers["onHandlerError"]
): (payload: T) => void {
  return (payload: T) => {
    try {
      handler(payload);
    } catch (error) {
      // One bad handler must not unsubscribe the others: report and keep the
      // stream alive, because the backend will not resend.
      report?.(error, event);
    }
  };
}

/**
 * Subscribes once to all four events and fans them out by name.
 *
 * Subscribing here, rather than per component, is the contract in
 * docs/ARCHITECTURE.md §6.4: one listener per event per window, and correctness
 * never depends on an event arriving. Call the returned function on teardown.
 *
 * In preview mode a single labelled `app:log` line is emitted so the terminal
 * can say where it is, and nothing pretends to stream from a device.
 */
export async function subscribeAppEvents(
  handlers: AppEventHandlers
): Promise<Unsubscribe> {
  if (!hasTauriHost()) {
    queueMicrotask(() => {
      handlers.onLog?.(previewBootEvent());
    });

    return () => {};
  }

  const report = handlers.onHandlerError;

  /** Subscribes only for the handlers a caller actually supplied. */
  function subscribe<T>(
    event: string,
    handler: ((payload: T) => void) | undefined
  ): Promise<Unsubscribe> | null {
    if (handler === undefined) {
      return null;
    }

    return listenEvent<T>(event, guard(event, handler, report));
  }

  const pending = [
    subscribe<AppLogEvent>("app:log", handlers.onLog),
    subscribe<SessionUpdatedEvent>("session:updated", handlers.onSessionUpdated),
    subscribe<SessionLogEvent>("session:log", handlers.onSessionLog),
    subscribe<RuntimeProgressEvent>("runtime:progress", handlers.onProgress)
  ].filter((entry): entry is Promise<Unsubscribe> => entry !== null);

  const unsubscribes = await Promise.all(pending);

  return () => {
    for (const unsubscribe of unsubscribes) {
      unsubscribe();
    }
  };
}
