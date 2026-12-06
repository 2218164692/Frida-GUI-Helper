/**
 * Workspace store: the persisted preferences, and the one place they are applied.
 *
 * `settings.json` is the single source of truth (docs/ARCHITECTURE.md §6.2), so
 * this store owns the `Settings` document and pushes each value to the store that
 * renders it: theme → `stores/theme.ts`, terminal height → the drawer, the
 * pre-inject gate → `stores/preflight.ts`. Nothing else writes settings.
 *
 * Two rules keep a preference file from being destroyed by a race:
 *
 * 1. **No document, no write.** Before `loadSettings()` succeeds there is no
 *    document to merge into, so an edit is staged in memory and applied to the
 *    stores; it is written only once a real document is in hand. A failed read
 *    therefore leaves `settings.json` untouched instead of overwriting it with
 *    defaults.
 * 2. **An older answer never wins.** Every local edit bumps a generation, and a
 *    write records the generation of the snapshot it sends. When it resolves, the
 *    answer is adopted only if no newer edit happened meanwhile — so a slow save
 *    can no longer roll a mid-drag terminal height back to its old value.
 *
 * Writes are serialised through one promise chain, so `settings_save` calls
 * cannot interleave; a drag batches into a single debounced write.
 */

import { computed, ref } from "vue";

import { settingsGet, settingsSave } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  ConnectionMode,
  ConnectionSettings,
  LoggingSettings,
  McpSettings,
  Settings,
  Theme
} from "../ipc/types";
import { DEFAULT_MCP_SETTINGS, MCP_MAX_PORT, MCP_MIN_PORT } from "../domain/mcp-config";
import { cycleTheme, setTheme, themeMode, type ThemeMode } from "./theme";
import { setAutoBeforeInject } from "./preflight";

/** What the drawer opens at; matches `storage::DEFAULT_TERMINAL_HEIGHT`. */
export const DEFAULT_TERMINAL_HEIGHT = 216;

/** The drawer never collapses below a usable log line count (docs §7.3)... */
export const MIN_TERMINAL_HEIGHT = 160;

/** ...and never takes more than `storage` will accept, or half the viewport. */
export const MAX_TERMINAL_HEIGHT = 800;

/** A drag writes once, after the pointer settles. */
const HEIGHT_SAVE_DELAY_MS = 400;

/**
 * The connection a document without a `connection` block means.
 *
 * Mirrors `storage::ConnectionSettings::default`: USB, no endpoint, no token. The
 * Rust side de/serialises the block with `#[serde(default)]`, so an older
 * `settings.json` is USB mode rather than a parse failure.
 */
export const DEFAULT_CONNECTION: ConnectionSettings = {
  mode: "usb",
  remoteHost: "",
  token: ""
};

/**
 * The endpoint a Gadget listens on until the user saves another one.
 *
 * Mirrors `storage::DEFAULT_GADGET_HOST`: a `frida-gadget` opens a TCP port
 * inside the app it was built into, and `27042` is the port Frida's own Gadget
 * configuration names. Gadget mode therefore needs no host to be usable.
 */
export const DEFAULT_GADGET_HOST = "127.0.0.1:27042";

/**
 * The one process a Gadget endpoint exposes.
 *
 * Mirrors `storage::DEFAULT_GADGET_TARGET`: the boundary substitutes it for a
 * blank target in Gadget mode, so the header can offer the same value up front.
 */
export const DEFAULT_GADGET_TARGET = "Gadget";

/**
 * The logging block a document without one means.
 *
 * Mirrors `storage::LoggingSettings::default`: write nothing, no custom directory,
 * and a 50 MB cap for the moment a mode is chosen.
 */
export const DEFAULT_LOGGING: LoggingSettings = { mode: "off", customDir: "", maxFileMb: 50 };

/** The bounds `storage::LoggingSettings::normalize` clamps the cap to, in MB. */
export const MIN_MAX_LOG_FILE_MB = 1;
export const MAX_MAX_LOG_FILE_MB = 500;

const LOG_SAVE_MODES: readonly LoggingSettings["mode"][] = ["off", "app_dir", "custom_dir"];

/** A logging block with a known mode, a trimmed directory, and a legal cap. */
export function normalizeLogging(logging: LoggingSettings | undefined): LoggingSettings {
  if (logging === undefined) {
    return { ...DEFAULT_LOGGING };
  }

  const mode = LOG_SAVE_MODES.find((candidate) => candidate === logging.mode) ?? "off";
  const cap = Number.isFinite(logging.maxFileMb)
    ? Math.round(logging.maxFileMb)
    : DEFAULT_LOGGING.maxFileMb;

  return {
    mode,
    customDir: typeof logging.customDir === "string" ? logging.customDir.trim() : "",
    maxFileMb: Math.min(Math.max(cap, MIN_MAX_LOG_FILE_MB), MAX_MAX_LOG_FILE_MB)
  };
}

const settings = ref<Settings | null>(null);
const terminalHeight = ref(DEFAULT_TERMINAL_HEIGHT);
const hydrated = ref(false);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

/** Bumped by every local edit; a write adopts its answer only if it is newest. */
let generation = 0;

/** The newest generation a write has settled. */
let savedGeneration = 0;

/** The generation of the snapshot currently being written, when one is. */
let inFlightGeneration: number | null = null;

/** Edits made before a document existed, applied the moment one arrives. */
let staged: Partial<Settings> = {};

let saveTimer: ReturnType<typeof setTimeout> | null = null;
let queue: Promise<void> = Promise.resolve();
let loading: Promise<Settings | null> | null = null;

/** Clamps to the drawer's range and to half the viewport (docs §7.3). */
export function clampTerminalHeight(height: number): number {
  const viewportCap =
    typeof window === "undefined" ? MAX_TERMINAL_HEIGHT : Math.round(window.innerHeight / 2);
  const max = Math.min(MAX_TERMINAL_HEIGHT, Math.max(MIN_TERMINAL_HEIGHT, viewportCap));

  return Math.min(Math.max(Math.round(height), MIN_TERMINAL_HEIGHT), max);
}

/**
 * Applies a document to every store that renders part of it.
 *
 * Idempotent, so hydration and a write's answer can both run it. The connection
 * block is normalised on the way in: the Rust side always sends one, but a
 * fixture or an older document may omit it, and every reader (the device and run
 * stores, the connection panel) must see USB rather than `undefined`.
 */
export function applySettings(next: Settings): void {
  settings.value = { ...next, connection: normalizeConnection(next.connection) };
  terminalHeight.value = clampTerminalHeight(next.terminalHeight);
  setAutoBeforeInject(next.autoPreflightBeforeInject);

  if (themeMode.value !== next.theme) {
    setTheme(next.theme);
  }
}

/** A connection block with trimmed values, or USB when the block is absent. */
export function normalizeConnection(
  connection: ConnectionSettings | undefined
): ConnectionSettings {
  if (connection === undefined) {
    return { ...DEFAULT_CONNECTION };
  }

  return {
    mode:
      connection.mode === "remote" || connection.mode === "gadget" ? connection.mode : "usb",
    remoteHost: typeof connection.remoteHost === "string" ? connection.remoteHost.trim() : "",
    token: typeof connection.token === "string" ? connection.token.trim() : ""
  };
}

/**
 * Loads preferences once and hydrates the stores from them.
 *
 * Concurrent callers share the attempt. An edit made before the answer arrives
 * is staged, then layered on top: the user's click is newer than the file.
 */
export function loadSettings(): Promise<Settings | null> {
  if (loading !== null) {
    return loading;
  }

  const attempt = (async (): Promise<Settings | null> => {
    pending.value += 1;

    try {
      const loaded = await settingsGet();
      const stagedEdits = staged;
      staged = {};

      applySettings({ ...loaded, ...stagedEdits });
      hydrated.value = true;
      lastError.value = null;

      if (Object.keys(stagedEdits).length > 0) {
        // There is a document now, so a staged preference can be persisted.
        scheduleSave();
      }

      return settings.value;
    } catch (error) {
      lastError.value = normalizeError(error);
      return null;
    } finally {
      pending.value -= 1;
    }
  })();

  loading = attempt;
  void attempt.finally(() => {
    if (loading === attempt) {
      loading = null;
    }
  });

  return attempt;
}

/** Writes the current document, one call at a time, in issue order. */
function enqueueSave(): Promise<void> {
  const current = settings.value;
  if (current === null) {
    // Nothing has been read, so there is nothing honest to write.
    return queue;
  }

  const snapshot: Settings = { ...current };
  const snapshotGeneration = generation;

  queue = queue.then(async () => {
    pending.value += 1;
    inFlightGeneration = snapshotGeneration;

    try {
      const saved = await settingsSave(snapshot);
      lastError.value = null;

      if (generation === snapshotGeneration) {
        // Still the newest state: adopt the answer, which may be normalised.
        applySettings(saved);
        savedGeneration = snapshotGeneration;
      }
      // Otherwise a newer local edit exists and its own write is queued;
      // adopting this answer would silently roll that edit back.
    } catch (error) {
      lastError.value = normalizeError(error);
    } finally {
      pending.value -= 1;
      if (inFlightGeneration === snapshotGeneration) {
        inFlightGeneration = null;
      }
    }
  });

  return queue;
}

/** Persists after a delay, replacing any earlier pending write. */
function scheduleSave(delayMs = 0): void {
  if (saveTimer !== null) {
    clearTimeout(saveTimer);
  }

  saveTimer = setTimeout(() => {
    saveTimer = null;
    void enqueueSave();
  }, delayMs);
}

/**
 * Records one local edit.
 *
 * Before hydration the edit is staged for the document that will arrive; after
 * it, the document is updated optimistically and a write is scheduled.
 */
function stage(next: Partial<Settings>, delayMs = 0): void {
  generation += 1;

  if (settings.value === null) {
    staged = { ...staged, ...next };
    return;
  }

  settings.value = { ...settings.value, ...next };
  scheduleSave(delayMs);
}

/** Sets the drawer height; a drag batches into one debounced write. */
export function setTerminalHeight(height: number): number {
  const next = clampTerminalHeight(height);
  if (next === terminalHeight.value) {
    return next;
  }

  terminalHeight.value = next;
  stage({ terminalHeight: next }, HEIGHT_SAVE_DELAY_MS);

  return next;
}

/** Switches and persists the tri-state theme. */
export function setThemeMode(mode: ThemeMode): void {
  setTheme(mode);
  stage({ theme: mode });
}

/** Advances dark → light → system, persisting the result. */
export function cycleThemeMode(): ThemeMode {
  const next = cycleTheme();
  stage({ theme: next });
  return next;
}

/** Turns the pre-inject gate on or off and persists it. */
export function setAutoPreflight(value: boolean): void {
  setAutoBeforeInject(value);
  stage({ autoPreflightBeforeInject: value });
}

/**
 * The two tools a user may pin, and the field that carries each one.
 *
 * Mirrors `core::toolchain::Tool::parse` and
 * `storage::ToolchainSettings` exactly: `frida-ps` resolves beside the CLI and is
 * never named on its own, so the backend refuses it and there is no field for it
 * here. One map, so the panel and the sync cannot disagree about which tools are
 * overridable.
 */
const OVERRIDE_FIELDS = {
  adb: "adbOverride",
  frida: "fridaOverride"
} as const;

/** A tool the resolver accepts an override for. */
export type OverridableTool = keyof typeof OVERRIDE_FIELDS;

/** True for the tools `toolchain_set_override` accepts. */
export function canOverride(tool: string): tool is OverridableTool {
  return tool === "adb" || tool === "frida";
}

function overrideValue(path: string | null): string | undefined {
  if (path === null) {
    return undefined;
  }

  const trimmed = path.trim();
  return trimmed === "" ? undefined : trimmed;
}

/**
 * Adopts an override that `toolchain_set_override` has already persisted.
 *
 * The override lives in `settings.json` and is written by its own command, but
 * every other preference is written by `settings_save` from this store's
 * document. Without this sync the document keeps the *previous* overrides, and
 * the next theme click or drawer drag sends them back — silently deleting the pin
 * the user just made. The Rust side serialises an absent override by skipping the
 * key, so clearing deletes the field rather than setting `undefined`.
 *
 * No write is scheduled for the pin itself: the file already has it. The one
 * exception is a write that was already in flight with the pre-pin document —
 * its answer is refused by the generation guard, and a corrective write carries
 * the merged document so the pin wins on disk too.
 */
export function syncToolOverride(tool: string, path: string | null): void {
  if (!canOverride(tool)) {
    return;
  }

  const current = settings.value;
  if (current === null) {
    // Nothing has been read yet, so there is no stale document to repair; the
    // file already holds the override and the first read will pick it up.
    return;
  }

  const toolchain: Settings["toolchain"] = { ...current.toolchain };
  const value = overrideValue(path);

  if (value === undefined) {
    delete toolchain[OVERRIDE_FIELDS[tool]];
  } else {
    toolchain[OVERRIDE_FIELDS[tool]] = value;
  }

  settings.value = { ...current, toolchain };

  if (inFlightGeneration !== null) {
    // Supersede the snapshot that is being written, then repair the file with the
    // merged document. `flushSettings` issues this one immediately.
    generation += 1;
    scheduleSave();
  }
}

/** The document fields the Settings dialog edits as one unit. */
export interface SettingsPatch {
  managedDir?: string;
  mirrorBaseUrl?: string;
  proxyUrl?: string;
  theme?: Theme;
  autoPreflightBeforeInject?: boolean;
  /**
   * The MCP block, field by field: the caller sends only what it changed and the
   * merge below keeps the rest of the block (including the token it never saw).
   */
  mcp?: Partial<McpSettings>;
  /**
   * Where sessions connect. Sent whole, because USB, remote, and Gadget are three
   * states of one setting: a half-updated endpoint would be an address the user
   * never typed.
   */
  connection?: ConnectionSettings;
  /**
   * Where session output is also written. Sent whole for the same reason as the
   * connection block: the mode, the directory, and the cap describe one choice.
   */
  logging?: LoggingSettings;
}

/**
 * What one Settings dialog save did.
 *
 * `rejected` never reached the backend: a value that cannot be a URL is refused
 * here, so `settings.json` still holds the working value. `failed` is the
 * backend's own refusal (an unusable proxy, an unwritable file); the document is
 * re-read, so the panel shows the values that actually survived.
 */
export type SettingsUpdateOutcome =
  | { status: "saved"; settings: Settings }
  | { status: "rejected"; error: AppError }
  | { status: "failed"; error: AppError };

/** Schemes a proxy may use; reqwest builds an `http`, `https`, or socks proxy. */
const PROXY_SCHEMES = ["http:", "https:", "socks5:", "socks5h:"] as const;

/** A mirror is an HTTP(S) base URL, because an artifact is fetched from it. */
const MIRROR_SCHEMES = ["http:", "https:"] as const;

const THEMES: readonly Theme[] = ["dark", "light", "system"];

const CONNECTION_MODES: readonly ConnectionMode[] = ["usb", "remote", "gadget"];

/**
 * Characters a remote `host:port` may not contain.
 *
 * Mirrors `core::adb::validate_remote_host`: the value is one CLI argument, so a
 * space, a control character, or a shell metacharacter either splits it in two or
 * means something else entirely.
 */
const FORBIDDEN_HOST_CHARS = /[\s\u0000-\u001f\u007f;&|$`"'<>]/;

function paramsInvalid(message: string): AppError {
  return {
    code: "params_invalid",
    message,
    detail: null,
    recovery: null,
    retryable: false
  };
}

/** `null` when the value is an absolute URL of an allowed scheme. */
function urlError(
  field: string,
  value: string,
  schemes: readonly string[]
): AppError | null {
  let parsed: URL;

  try {
    parsed = new URL(value);
  } catch {
    return paramsInvalid(`${field} must be an absolute URL, for example https://host/path`);
  }

  if (!schemes.includes(parsed.protocol) || parsed.hostname === "") {
    return paramsInvalid(`${field} must use one of ${schemes.join(" ")}`);
  }

  return null;
}

/**
 * Whitelists a patch before anything is written.
 *
 * The backend is the authority — it applies the candidate to the resolver and
 * rolls back when the proxy cannot build a client — but a value that cannot even
 * be a URL should never reach it, because a failed save is a write attempt. An
 * empty field is not an error: it means "unset"/"use the official mirror",
 * which is exactly what the Rust normaliser does.
 */
export function validateSettingsPatch(patch: SettingsPatch): AppError | null {
  if (patch.theme !== undefined && !THEMES.includes(patch.theme)) {
    return paramsInvalid(`theme must be one of ${THEMES.join(", ")}`);
  }

  if (patch.managedDir !== undefined) {
    const dir = patch.managedDir.trim();
    if (dir.length > 4096) {
      return paramsInvalid("managedDir is longer than any filesystem accepts");
    }
    if (dir.includes("\u0000")) {
      return paramsInvalid("managedDir contains a NUL byte");
    }
  }

  if (patch.mirrorBaseUrl !== undefined && patch.mirrorBaseUrl.trim() !== "") {
    const failure = urlError("mirrorBaseUrl", patch.mirrorBaseUrl.trim(), MIRROR_SCHEMES);
    if (failure !== null) {
      return failure;
    }
  }

  if (patch.proxyUrl !== undefined && patch.proxyUrl.trim() !== "") {
    return urlError("proxyUrl", patch.proxyUrl.trim(), PROXY_SCHEMES);
  }

  if (patch.mcp?.port !== undefined) {
    const port = patch.mcp.port;
    if (!Number.isInteger(port) || port < MCP_MIN_PORT || port > MCP_MAX_PORT) {
      return paramsInvalid(`port must be an integer between ${MCP_MIN_PORT} and ${MCP_MAX_PORT}`);
    }
  }

  if (patch.connection !== undefined) {
    const connection = patch.connection;
    if (!CONNECTION_MODES.includes(connection.mode)) {
      return paramsInvalid(`connection.mode must be one of ${CONNECTION_MODES.join(", ")}`);
    }

    const host = connection.remoteHost.trim();
    if (host.length > 512) {
      return paramsInvalid("connection.remoteHost is longer than any host:port value");
    }
    if (host !== "" && FORBIDDEN_HOST_CHARS.test(host)) {
      return paramsInvalid(
        "connection.remoteHost may not contain whitespace, control characters, or any of ; & | $ ` \" ' < >"
      );
    }

    if (connection.mode === "remote" && host === "") {
      return paramsInvalid("connection.remoteHost is required in remote mode, for example 127.0.0.1:7891");
    }

    // Gadget mode tolerates a blank host: the endpoint is the loopback port
    // Frida's Gadget configuration names, so "use the default" is a real
    // choice rather than a missing value. A host that *is* typed is validated
    // by the same rule above, because it is the same one CLI argument.

    if (connection.token.length > 4096) {
      return paramsInvalid("connection.token is longer than any token the CLI accepts");
    }
  }

  if (patch.logging !== undefined) {
    const logging = patch.logging;
    if (!LOG_SAVE_MODES.includes(logging.mode)) {
      return paramsInvalid(`logging.mode must be one of ${LOG_SAVE_MODES.join(", ")}`);
    }

    if (!Number.isFinite(logging.maxFileMb)) {
      return paramsInvalid("logging.maxFileMb must be a number");
    }

    if (logging.customDir.length > 4096) {
      return paramsInvalid("logging.customDir is longer than any filesystem accepts");
    }
  }

  return null;
}

/**
 * Re-reads what the backend persisted after a refused write.
 *
 * This is what keeps the rollback guarantee visible: `settings_save` restores
 * the previous resolver configuration and leaves the file alone, so the panel has
 * to stop showing the value the backend rejected.
 */
async function reloadPersistedSettings(): Promise<void> {
  try {
    applySettings(await settingsGet());
    hydrated.value = true;
    savedGeneration = generation;
  } catch {
    // The read failed too; keep what is on screen and the failure that caused it.
  }
}

/**
 * Saves the fields the Settings dialog edits, one document.
 *
 * Validation happens before the edit is staged, so an invalid proxy cannot be
 * written, cannot be applied optimistically, and cannot be rolled back from — it
 * simply never leaves the dialog. A valid patch is staged, written once, and
 * answered with what the backend normalised (an empty mirror becomes the default
 * URL on the Rust side).
 */
export async function updateSettings(
  patch: SettingsPatch
): Promise<SettingsUpdateOutcome> {
  const invalid = validateSettingsPatch(patch);
  if (invalid !== null) {
    return { status: "rejected", error: invalid };
  }

  const next: Partial<Settings> = {};
  if (patch.managedDir !== undefined) {
    next.managedDir = patch.managedDir.trim();
  }
  if (patch.mirrorBaseUrl !== undefined) {
    next.mirrorBaseUrl = patch.mirrorBaseUrl.trim();
  }
  if (patch.proxyUrl !== undefined) {
    next.proxyUrl = patch.proxyUrl.trim();
  }
  if (patch.theme !== undefined) {
    next.theme = patch.theme;
  }
  if (patch.autoPreflightBeforeInject !== undefined) {
    next.autoPreflightBeforeInject = patch.autoPreflightBeforeInject;
  }
  if (patch.mcp !== undefined) {
    // A partial block is merged onto the document, so a port change never clears
    // the token the UI deliberately does not round-trip.
    next.mcp = { ...(settings.value?.mcp ?? DEFAULT_MCP_SETTINGS), ...patch.mcp };
  }
  if (patch.connection !== undefined) {
    next.connection = normalizeConnection(patch.connection);
  }
  if (patch.logging !== undefined) {
    next.logging = normalizeLogging(patch.logging);
  }

  stage(next);

  // Two fields are also store inputs, and the dialog has to see them applied
  // whether or not the write succeeds.
  if (next.theme !== undefined) {
    setTheme(next.theme);
  }
  if (next.autoPreflightBeforeInject !== undefined) {
    setAutoBeforeInject(next.autoPreflightBeforeInject);
  }

  if (settings.value === null) {
    // Nothing has been read yet: the edit is staged on the document that arrives.
    await loadSettings();
  }

  await flushSettings();

  const failure = lastError.value;
  const saved = settings.value;

  if (failure !== null) {
    await reloadPersistedSettings();
    return { status: "failed", error: failure };
  }

  if (saved === null) {
    return { status: "failed", error: paramsInvalid("settings.json could not be read") };
  }

  return { status: "saved", settings: saved };
}

/**
 * Waits for every pending local edit to settle.
 *
 * Used before a window close and by the store tests: it cancels the debounce,
 * issues the outstanding write, and awaits the serialised chain.
 */
export async function flushSettings(): Promise<void> {
  if (saveTimer !== null) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }

  const newestIsWritten =
    inFlightGeneration !== null && inFlightGeneration === generation;

  if (settings.value !== null && generation > savedGeneration && !newestIsWritten) {
    void enqueueSave();
  }

  await queue;
}

export const workspaceSettings = computed(() => settings.value);
export const workspaceTerminalHeight = computed(() => terminalHeight.value);
export const workspaceTheme = computed<Theme>(() => settings.value?.theme ?? themeMode.value);
export const workspaceHydrated = computed(() => hydrated.value);
export const workspaceBusy = computed(() => pending.value > 0);
export const workspaceError = computed(() => lastError.value);

/**
 * The saved connection, USB when nothing has been read yet.
 *
 * Every reader — the device store, the run gate, the connection panel — uses this
 * rather than reaching into the document, so a cold start addresses a USB device
 * and a remote endpoint is never half-known.
 */
export const workspaceConnection = computed<ConnectionSettings>(() =>
  normalizeConnection(settings.value?.connection)
);

/**
 * True when requests should be addressed over the network rather than over USB.
 *
 * Both halves matter for `remote`: `mode` says the user chose the network, and a
 * non-empty host is what the commands can actually use. "Remote" with a blank
 * host would be a request with no address — the Rust boundary refuses it as
 * `params_invalid` — so the workbench stays on USB until there is somewhere to
 * connect. A Gadget is the exception: it always has an endpoint, because the
 * boundary defaults a blank host to {@link DEFAULT_GADGET_HOST}.
 */
export const isRemoteConnection = computed(
  () =>
    (workspaceConnection.value.mode === "remote" &&
      workspaceConnection.value.remoteHost.trim() !== "") ||
    workspaceConnection.value.mode === "gadget"
);

/** True when the saved connection addresses a `frida-gadget` endpoint. */
export const isGadgetConnection = computed(
  () => workspaceConnection.value.mode === "gadget"
);

/**
 * The saved logging block, normalised to "off" when nothing has been read yet.
 *
 * Every reader — the settings panel and the session-start path the backend owns —
 * uses this rather than reaching into the document, so a cold start never writes
 * a log file the user did not ask for.
 */
export const workspaceLogging = computed<LoggingSettings>(() =>
  normalizeLogging(settings.value?.logging)
);

/**
 * Saves the logging block on its own, because it is its own deliberate choice.
 *
 * The cap is clamped and the directory trimmed before anything is staged, so the
 * file and the panel cannot disagree about what was saved. Returns whether the
 * backend kept it; a refusal already re-read the persisted document.
 */
export async function updateLoggingSettings(next: LoggingSettings): Promise<boolean> {
  const outcome = await updateSettings({ logging: normalizeLogging(next) });
  return outcome.status === "saved";
}

/**
 * The `host:port` a badge or a title renders; empty in USB mode.
 *
 * Gadget mode never renders empty: an unsaved host is the default endpoint, which
 * is exactly what a run will use.
 */
export const remoteHostLabel = computed(() => {
  const connection = workspaceConnection.value;
  if (connection.mode === "gadget") {
    return connection.remoteHost.trim() || DEFAULT_GADGET_HOST;
  }

  return isRemoteConnection.value ? connection.remoteHost.trim() : "";
});
