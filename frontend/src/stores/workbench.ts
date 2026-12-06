/**
 * Workbench store: the shell's identity, its layout state, and the one event
 * subscription the window opens.
 *
 * This is where the transport becomes visible to the UI. `initWorkbench()` reads
 * `get_app_info`, subscribes to the four events once (docs/ARCHITECTURE.md §6.4),
 * and fans them out: application lines stay here for the terminal, session
 * events go to the session store. Components never subscribe and never invoke.
 *
 * Layout state lives here too — the selected section, both collapse flags, and
 * the command palette — because it is window state, not component state, and
 * losing it on a remount would be a visible regression.
 */

import { computed, ref } from "vue";

import { getAppInfo, isPreviewMode, subscribeAppEvents } from "../ipc/client";
import type { Unsubscribe } from "../lib/tauri-api";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  AppInfoHandshake,
  AppLogEvent,
  DiagnosticFinding,
  LogLevel,
  RuntimeProgressEvent
} from "../ipc/types";
import { SIDEBAR_SECTIONS, sectionLabel, type SectionId } from "../domain/sections";
import { DEFAULT_SETTINGS_TAB, type SettingsTabId } from "../domain/settings-tabs";
import { hydrateProfiles } from "./profiles";
import { appendSessionLog, applySessionUpdated, setSessionNoteSink } from "./sessions";
import { recordRuntimeProgress } from "./toolchain";

/** Terminal retention in the UI; the backend keeps more. */
export const MAX_WORKBENCH_LINES = 500;

/** One application, ADB, or CLI line as the terminal renders it. */
export interface WorkbenchLine {
  id: string;
  at: string;
  level: LogLevel;
  source: string;
  message: string;
  finding?: DiagnosticFinding;
}

const handshake = ref<AppInfoHandshake | null>(null);
const bootError = ref<AppError | null>(null);
const activeSection = ref<SectionId | null>(SIDEBAR_SECTIONS[1]?.id ?? "targets");
const sidebarCollapsed = ref(false);
const terminalCollapsed = ref(false);
const paletteOpen = ref(false);
const preflightOpen = ref(false);
const saveProfileOpen = ref(false);
const parametersOpen = ref(false);
const settingsOpen = ref(false);
const settingsTab = ref<SettingsTabId>(DEFAULT_SETTINGS_TAB);
const lines = ref<WorkbenchLine[]>([]);
const lastFinding = ref<DiagnosticFinding | null>(null);
/** When the last finding arrived, so two sources can be ordered. */
const lastFindingAt = ref<string | null>(null);

let lineSequence = 0;
let unsubscribe: Unsubscribe | null = null;
let subscribing: Promise<void> | null = null;
let stopRequested = false;
let handshakeRead = false;

const transport = computed<"tauri" | "preview" | "pending">(() =>
  handshake.value === null ? "pending" : handshake.value.origin
);

const section = computed(() =>
  activeSection.value === null ? "" : sectionLabel(activeSection.value)
);

/** Preview mode is decided by the transport, not by a failed call. */
const preview = computed(() => isPreviewMode());

function nowIso(): string {
  return new Date().toISOString();
}

/** Appends one line, keeping the buffer bounded. */
function recordLine(
  level: LogLevel,
  source: string,
  message: string,
  at = nowIso(),
  finding?: DiagnosticFinding
): void {
  lineSequence += 1;
  const line: WorkbenchLine = {
    id: `line-${lineSequence}`,
    at,
    level,
    source,
    message,
    ...(finding === undefined ? {} : { finding })
  };

  const next = [...lines.value, line];
  lines.value =
    next.length > MAX_WORKBENCH_LINES ? next.slice(next.length - MAX_WORKBENCH_LINES) : next;

  if (finding !== undefined) {
    lastFinding.value = finding;
    lastFindingAt.value = at;
  }
}

/** Records one line from outside the store — a store action or a test. */
export function recordNote(message: string, level: LogLevel = "info", source = "workbench"): void {
  recordLine(level, source, message);
}

// The session store owns the export and re-inject outcomes but not the terminal's
// line buffer, so it writes through this sink instead of importing this module.
setSessionNoteSink(recordNote);

/** Empties the application log; the retained finding is a diagnosis, not a line. */
export function clearWorkbenchLines(): void {
  lines.value = [];
}

function progressMessage(event: RuntimeProgressEvent): string {
  const target = event.asset ?? event.abi ?? "";
  const version = event.version === undefined ? "" : ` ${event.version}`;
  const percent = event.percent === undefined ? "" : ` ${Math.round(event.percent)}%`;
  const detail = event.message === undefined ? "" : ` — ${event.message}`;

  return `${event.phase} ${event.stage}${version}${target === "" ? "" : ` ${target}`}${percent}${detail}`;
}

function elapsedMs(startedAt: number): number {
  return Math.round((performance.now() - startedAt) * 10) / 10;
}

/**
 * Reads the shell identity and records how long it took.
 *
 * A failing `get_app_info` is a real bug, not a reason to show mock data: the
 * error is kept and surfaced in the terminal, and the sidebar keeps its
 * unresolved placeholders.
 */
export async function refreshAppInfo(): Promise<AppInfoHandshake | null> {
  const startedAt = performance.now();

  try {
    const info = await getAppInfo();
    const payload: AppInfoHandshake = {
      info,
      origin: isPreviewMode() ? "preview" : "tauri",
      latencyMs: elapsedMs(startedAt)
    };

    handshake.value = payload;
    bootError.value = null;
    recordLine(
      "info",
      "ipc",
      `get_app_info → ${payload.origin} (${payload.latencyMs.toFixed(1)} ms) · ${info.name} ${info.version}`
    );

    return payload;
  } catch (error) {
    const failure = normalizeError(error);
    bootError.value = failure;
    recordLine("error", "ipc", `get_app_info failed: ${failure.message}`);
    if (failure.detail !== null) {
      recordLine("debug", "ipc", failure.detail);
    }
    return null;
  }
}

/**
 * Opens the single event subscription, once per window.
 *
 * A concurrent caller — a remount racing boot — awaits the subscription already
 * being opened instead of registering a second listener for the same four event
 * names. Resolves when the subscription is live (or has been torn down because
 * `stopEventBridge()` arrived while it was still in flight).
 */
export function startEventBridge(): Promise<void> {
  if (subscribing !== null) {
    return subscribing;
  }

  if (unsubscribe !== null) {
    return Promise.resolve();
  }

  stopRequested = false;
  subscribing = (async () => {
    try {
      const teardown = await subscribeAppEvents({
        onLog: (event: AppLogEvent) => {
          recordLine(event.level, event.source, event.message, event.at, event.finding);
        },
        onSessionUpdated: applySessionUpdated,
        onSessionLog: appendSessionLog,
        onProgress: (event) => {
          // One event, two regions: the terminal keeps the line, the toolchain
          // store folds the same payload into a job the Settings panel renders.
          recordRuntimeProgress(event);
          recordLine("debug", "runtime", progressMessage(event), event.at);
        },
        onHandlerError: (error, event) => {
          recordLine("error", "events", `${event}: ${normalizeError(error).message}`);
        }
      });

      if (stopRequested) {
        // The window closed while the listeners were being attached; release
        // them now rather than leaking a subscription nobody will stop.
        teardown();
      } else {
        unsubscribe = teardown;
      }
    } catch (error) {
      recordLine("error", "events", `subscribe failed: ${normalizeError(error).message}`);
    } finally {
      subscribing = null;
      stopRequested = false;
    }
  })();

  return subscribing;
}

/**
 * Tears the subscription down; safe to call when nothing is subscribed, and when
 * the subscription is still being opened.
 */
export function stopEventBridge(): void {
  if (subscribing !== null) {
    stopRequested = true;
    return;
  }

  if (unsubscribe !== null) {
    unsubscribe();
    unsubscribe = null;
  }
}

/**
 * Boots the shell: subscribe first, then read the identity and the profiles, so a
 * line emitted during start-up is not lost between the two.
 *
 * The bridge is re-established on every mount. `startEventBridge` is idempotent
 * while a subscription is live and re-subscribes after `stopEventBridge`, so a
 * teardown followed by a remount — a window reopened, a hot reload — cannot
 * leave the window deaf to `app:log`. Only the handshake is once: the identity
 * does not change while the window lives, and a failed read is retried by the
 * next mount rather than remembered.
 *
 * Profiles hydrate beside the handshake, not before it: `profileLastRun` has to
 * be ready at launch for one-click repeat, and an unreadable `profiles.json`
 * must not keep the workbench from painting. The profile store reports that
 * failure on its own, so this call cannot reject.
 */
export async function initWorkbench(): Promise<void> {
  await startEventBridge();

  const hydration = hydrateProfiles();

  if (!handshakeRead && (await refreshAppInfo()) !== null) {
    handshakeRead = true;
  }

  await hydration;
}

/** Selected sidebar section. */
export function selectSection(next: SectionId): void {
  activeSection.value = next;
  sidebarCollapsed.value = false;
}

/** Expands a collapsed section, or collapses the active one when clicked again. */
export function toggleSection(next: SectionId): void {
  if (activeSection.value === next) {
    activeSection.value = null;
    return;
  }

  selectSection(next);
}

export function toggleSidebar(force?: boolean): void {
  sidebarCollapsed.value = force ?? !sidebarCollapsed.value;
}

export function toggleTerminal(force?: boolean): void {
  terminalCollapsed.value = force ?? !terminalCollapsed.value;
}

/**
 * Opens the Ctrl+K palette. The catalog, the search, and the run action live in
 * `domain/command-catalog.ts` and `stores/palette.ts`; this store only owns
 * whether the overlay is up, because that is window state.
 */
export function openPalette(): void {
  paletteOpen.value = true;
}

/** Closes the palette without running anything. */
export function closePalette(): void {
  paletteOpen.value = false;
}

/** Ctrl+K: open when closed, close when open. */
export function togglePalette(): void {
  paletteOpen.value = !paletteOpen.value;
}

/**
 * Opens the pre-flight dialog. Overlay visibility is window state, like the
 * palette, so the header, the badge, and a blocked injection all raise the same
 * flag instead of each owning a copy.
 */
export function openPreflight(): void {
  preflightOpen.value = true;
}

export function closePreflight(): void {
  preflightOpen.value = false;
}

/** Opens the save-profile dialog from the header or the sidebar. */
export function openSaveProfile(): void {
  saveProfileOpen.value = true;
}

export function closeSaveProfile(): void {
  saveProfileOpen.value = false;
}

/**
 * Opens the Settings dialog, optionally on a specific tab.
 *
 * Overlay visibility is window state here, like pre-flight and save-profile. The
 * tab is part of the same flag because a recovery action that says "fetch the
 * server artifact" is useless if it lands on General.
 */
export function openSettings(tab: SettingsTabId = DEFAULT_SETTINGS_TAB): void {
  settingsTab.value = tab;
  settingsOpen.value = true;
}

export function closeSettings(): void {
  settingsOpen.value = false;
}

/** Switches tabs without closing the dialog. */
export function selectSettingsTab(tab: SettingsTabId): void {
  settingsTab.value = tab;
}

/** Shows or hides the `@frida-gui` parameter rail. */
export function toggleParameters(force?: boolean): void {
  parametersOpen.value = force ?? !parametersOpen.value;
}

export const workbenchHandshake = computed(() => handshake.value);
export const workbenchBootError = computed(() => bootError.value);
export const workbenchTransport = transport;
export const workbenchPreview = preview;
export const workbenchSection = computed(() => activeSection.value);
export const workbenchSectionLabel = section;
export const workbenchSidebarCollapsed = computed(() => sidebarCollapsed.value);
export const workbenchTerminalCollapsed = computed(() => terminalCollapsed.value);
export const workbenchPaletteOpen = computed(() => paletteOpen.value);
export const workbenchPreflightOpen = computed(() => preflightOpen.value);
export const workbenchSaveProfileOpen = computed(() => saveProfileOpen.value);
export const workbenchSettingsOpen = computed(() => settingsOpen.value);
export const workbenchSettingsTab = computed(() => settingsTab.value);
export const workbenchParametersOpen = computed(() => parametersOpen.value);
export const workbenchLines = computed(() => lines.value);
export const workbenchFinding = computed(() => lastFinding.value);
export const workbenchFindingAt = computed(() => lastFindingAt.value);
