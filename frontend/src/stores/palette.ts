/**
 * Palette store: the one place a catalog row becomes a backend call or a
 * workbench action.
 *
 * The catalog stays pure (`domain/command-catalog.ts`); this module supplies the
 * two effects a row may use. Two rules matter:
 *
 * - **The drawer opens on the System tab first.** Every operation publishes its
 *   lines through the backend log ring, which lands in the drawer's System tab.
 *   Revealing the drawer *and* selecting that tab before
 *   `diagnostics_run_operation` means the streamed lines are visible even when a
 *   session tab was active when the palette opened.
 * - **A transport failure is reported once.** A rejected call is normalised and
 *   written to the terminal; an operation that resolves `ok: false` publishes its
 *   own redacted error lines and is not reported twice.
 */

import { computed, ref } from "vue";

import { diagnosticsRunOperation } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppError, OperationId, OperationOutput } from "../ipc/types";
import type {
  NavigationAction,
  PaletteCommand,
  PaletteContext,
  PaletteState
} from "../domain/command-catalog";
import { openCodeShare } from "./codeshare";
import { deviceSelectedSerial } from "./device";
import { cycleLocale } from "./locale";
import { runLastProfile } from "./run";
import { setActiveSession } from "./sessions";
import {
  clearWorkbenchLines,
  openPreflight,
  openSaveProfile,
  openSettings,
  recordNote,
  toggleSidebar,
  toggleTerminal
} from "./workbench";
import { cycleThemeMode } from "./workspace";

const runningId = ref<string | null>(null);
const lastError = ref<AppError | null>(null);

/** What the availability predicates read: the selected device, and nothing else. */
const state = computed<PaletteState>(() => ({ serial: deviceSelectedSerial.value }));

/** Runs one navigation row; every case is a store action, not a UI edit. */
function navigate(action: NavigationAction): void {
  switch (action) {
    case "toggle-sidebar":
      toggleSidebar();
      return;
    case "toggle-terminal":
      toggleTerminal();
      return;
    case "cycle-theme":
      cycleThemeMode();
      return;
    case "cycle-locale":
      cycleLocale();
      return;
    case "clear-terminal":
      clearWorkbenchLines();
      return;
    case "save-profile":
      openSaveProfile();
      return;
    case "run-last-profile":
      // One-click repeat is the run store's action, not a second run path: the
      // pre-flight gate, the terminal line, and the blocked dialog are the ones
      // the header and the profile menu already use. The profile carries its own
      // device, so the row needs no selected serial.
      void runLastProfile();
      return;
    case "run-preflight":
      openPreflight();
      return;
    case "open-codeshare":
      // The dialog is the review surface. Opening it lists the first page; a
      // source is only fetched, and trusted, from a card or a reference.
      void openCodeShare();
      return;
    case "open-settings":
      openSettings();
      return;
    case "open-mcp-settings":
      // The panel is where the endpoint is started and the token is shown, so the
      // row lands on it rather than toggling a listener the user cannot see.
      openSettings("mcp");
      return;
    case "export-bundle":
      // The destination is a path the user chooses, so the row lands on the
      // panel that collects it rather than inventing one.
      openSettings("diagnostics");
      return;
    case "check-updates":
      // The About tab owns the release check, so the row opens it there: a
      // palette row that fired a network call invisibly would be a surprise.
      openSettings("about");
      return;
  }
}

/** Runs one operation, revealing the drawer so its streamed lines are visible. */
async function runOperation(
  id: OperationId,
  serial: string | null
): Promise<OperationOutput | null> {
  // The operation's lines arrive as `app:log`, which the System tab renders. A
  // session tab left selected would swallow the output the command was run for.
  toggleTerminal(false);
  setActiveSession(null);

  try {
    const output = await diagnosticsRunOperation({ id, serial });
    lastError.value = null;
    return output;
  } catch (error) {
    const failure = normalizeError(error);
    lastError.value = failure;
    recordNote(`${id}: ${failure.message}`, "error", "palette");
    return null;
  }
}

/** The effects a row may use, bound to the state that was checked. */
function contextFor(current: PaletteState): PaletteContext {
  return { ...current, runOperation, navigate };
}

/**
 * Executes one row.
 *
 * A disabled row is a no-op, so a stale keyboard index or a programmatic caller
 * can never send an operation the backend would refuse. `run` receives the
 * state that was checked, so the serial it sends is the serial that was enabled.
 */
export async function executePaletteCommand(command: PaletteCommand): Promise<void> {
  const current = state.value;
  if (!command.enabled(current)) {
    return;
  }

  runningId.value = command.id;

  try {
    await command.run(contextFor(current));
  } finally {
    runningId.value = null;
  }
}

export const paletteState = state;
export const paletteRunningId = computed(() => runningId.value);
export const paletteError = computed(() => lastError.value);
