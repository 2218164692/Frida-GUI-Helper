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
import type { AppError, Settings, Theme } from "../ipc/types";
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
 * Idempotent, so hydration and a write's answer can both run it.
 */
export function applySettings(next: Settings): void {
  settings.value = next;
  terminalHeight.value = clampTerminalHeight(next.terminalHeight);
  setAutoBeforeInject(next.autoPreflightBeforeInject);

  if (themeMode.value !== next.theme) {
    setTheme(next.theme);
  }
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

/** Persists the toolchain overrides a settings dialog collected. */
export async function saveToolchainSettings(toolchain: Settings["toolchain"]): Promise<void> {
  stage({ toolchain });
  await flushSettings();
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
