/**
 * Recovery store: the newest actionable diagnosis, and the one place a recovery
 * button becomes a store action.
 *
 * `lib/errors.ts` owns the dispatch mechanics — which handler slot a
 * `RecoveryKind` maps to, and what happens when none is registered. This module
 * owns the *registration*: which capabilities the workbench actually has, and
 * the terminal line that reports the outcome. A kind nobody can honour is left
 * out on purpose, so the click reports "no handler is registered" instead of a
 * silent no-op that looks like success (docs/ARCHITECTURE.md §6.3).
 *
 * Two finding sources meet here. `app:log` lines arrive with a finding already
 * attached; a failed session is classified on demand by
 * `store/sessions.ts`. The bar shows whichever is newer, because the newest
 * diagnosis is the one the user is looking at.
 */

import { computed, ref } from "vue";

import { toolchainSetOverride } from "../ipc/client";
import { newestFinding } from "../domain/finding";
import {
  dispatchRecoveryAction,
  type RecoveryHandlers,
  type RecoveryOutcome
} from "../lib/errors";
import type { DiagnosticFinding, RecoveryAction } from "../ipc/types";
import { openCodeShare } from "./codeshare";
import {
  deviceError,
  deviceSelectedSerial,
  refreshDevices,
  selectDevice,
  startServer as startDeviceServer
} from "./device";
import { inject, reinject, runSessionLive, setRunMode, type RunOutcome } from "./run";
import { sessionFinding } from "./sessions";
import { refreshToolchain, toolchainError } from "./toolchain";
import {
  openPreflight,
  recordNote,
  workbenchFinding,
  workbenchFindingAt
} from "./workbench";

const pending = ref(false);
const outcome = ref<RecoveryOutcome | null>(null);

/**
 * Turns a run outcome into a throw.
 *
 * `dispatchRecoveryAction` reports a thrown handler as a failed recovery and a
 * handler that returns as a success, so every store call that can fail must be
 * inspected here — a swallowed failure would print "done" over a run that never
 * reached the device.
 */
function throwOnRunFailure(result: RunOutcome): void {
  if (result.status === "failed") {
    throw result.error;
  }

  if (result.status === "unavailable") {
    throw new Error(result.reason);
  }
}

/**
 * What this workbench can do about a failure.
 *
 * Registered: retry the run, redetect the toolchain, start `frida-server`,
 * reset a tool override, fall back to attach, open pre-flight, and open the
 * CodeShare review on the script a failure names. Not registered, because the
 * capability does not exist yet: `fetch_server` (single-ABI artifact download)
 * and `open_settings` (settings dialog). Their absence is reported, never faked.
 */
const handlers: RecoveryHandlers = {
  retry: async () => {
    throwOnRunFailure(runSessionLive.value ? await reinject() : await inject());
  },
  redetect: async () => {
    await refreshDevices();
    const deviceFailure = deviceError.value;
    if (deviceFailure !== null) {
      throw deviceFailure;
    }

    await refreshToolchain();
    const toolFailure = toolchainError.value;
    if (toolFailure !== null) {
      throw toolFailure;
    }
  },
  startServer: async (action) => {
    // The action names the device the failure came from, which is not
    // necessarily the one selected since.
    if (action.target !== null && action.target !== deviceSelectedSerial.value) {
      selectDevice(action.target);
    }

    if (deviceSelectedSerial.value === null) {
      throw new Error("no device is selected");
    }

    const status = await startDeviceServer({});

    // The store keeps the failure, so reporting it here cannot misattribute a
    // stale `server.value` to this attempt.
    const failure = deviceError.value;
    if (failure !== null) {
      throw failure;
    }

    if (status === null || status.state !== "running") {
      throw new Error(`frida-server did not start (${status?.state ?? "unknown"})`);
    }
  },
  attachInstead: () => {
    setRunMode("attach");
  },
  runPreflight: () => {
    // The dialog runs the seven checks when it opens.
    openPreflight();
  },
  reviewScript: async (action) => {
    const target = action.target;

    // A failure that names the script lands the user on that project; one that
    // does not opens the browser, because a review still has to start somewhere.
    // Only a failure of this open is reported: the store returns the outcome of
    // the call, so a remembered error from an earlier attempt cannot fail a
    // review that just succeeded.
    const outcome = await openCodeShare(
      target === null || target.trim() === "" ? null : target
    );

    if (outcome.kind === "failed") {
      throw outcome.error;
    }
  },
  resetOverride: async (action) => {
    const tool = action.target ?? "frida";
    await toolchainSetOverride({ tool, path: null });
    await refreshToolchain();

    const failure = toolchainError.value;
    if (failure !== null) {
      throw failure;
    }
  }
};

function report(result: RecoveryOutcome): void {
  if (result.status === "handled") {
    recordNote(`recovery: ${result.label}`, "info", "recovery");
    return;
  }

  if (result.status === "unhandled") {
    recordNote(`recovery: ${result.label} — ${result.reason}`, "warn", "recovery");
    return;
  }

  recordNote(`recovery: ${result.label} failed — ${result.error.message}`, "error", "recovery");
}

/** Runs one action and reports it; never throws. */
export async function runRecovery(action: RecoveryAction): Promise<RecoveryOutcome> {
  pending.value = true;

  try {
    const result = await dispatchRecoveryAction(action, handlers);
    outcome.value = result;
    report(result);
    return result;
  } finally {
    pending.value = false;
  }
}

/** Clears the last outcome, so a dismissed bar does not reopen with it. */
export function clearRecoveryOutcome(): void {
  outcome.value = null;
}

/**
 * The newest finding of the two sources.
 *
 * The rule itself is in `domain/finding.ts`, so "newest wins" is unit tested
 * without a store graph.
 */
const newest = computed<DiagnosticFinding | null>(() =>
  newestFinding([
    sessionFinding.value,
    workbenchFinding.value === null
      ? null
      : { finding: workbenchFinding.value, at: workbenchFindingAt.value }
  ])
);

export const recoveryFinding = newest;
export const recoveryPending = computed(() => pending.value);
export const recoveryOutcome = computed(() => outcome.value);

/** One short sentence for the bar: what the last click did. */
export const recoveryMessage = computed<string | null>(() => {
  const value = outcome.value;
  if (value === null) {
    return null;
  }

  if (value.status === "handled") {
    return `${value.label} — done`;
  }

  if (value.status === "unhandled") {
    return `${value.label} — not available here`;
  }

  return `${value.label} — ${value.error.message}`;
});
