/**
 * Pre-flight store: the last seven-check report, the repair in flight, and the
 * persisted "run pre-flight before inject" preference.
 *
 * Pre-flight is read-only on the device; only `preflight_repair` writes, which is
 * why repair is a separate action and never implicit in `run`.
 */

import { computed, ref } from "vue";

import { preflightRepair, preflightRun } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  PreflightCheck,
  PreflightCheckId,
  PreflightReport,
  PreflightRequest
} from "../ipc/types";

const report = ref<PreflightReport | null>(null);
const running = ref(false);
const repairingCheckId = ref<PreflightCheckId | null>(null);
const autoBeforeInject = ref(false);
const lastError = ref<AppError | null>(null);

const checks = computed<PreflightCheck[]>(() => report.value?.checks ?? []);
const failures = computed<PreflightCheck[]>(() =>
  checks.value.filter((check) => check.status === "fail")
);
const ready = computed(() => report.value?.ready ?? false);

/** Runs the seven checks for one target. */
export async function runPreflight(request: PreflightRequest): Promise<PreflightReport | null> {
  if (running.value) {
    return report.value;
  }

  running.value = true;
  try {
    const next = await preflightRun(request);
    report.value = next;
    lastError.value = null;
    return next;
  } catch (error) {
    lastError.value = normalizeError(error);
    return null;
  } finally {
    running.value = false;
  }
}

/** Applies one check's repair and stores the fresh report it returns. */
export async function repairCheck(
  checkId: PreflightCheckId,
  context: PreflightRequest
): Promise<PreflightReport | null> {
  if (repairingCheckId.value !== null) {
    return report.value;
  }

  repairingCheckId.value = checkId;
  try {
    const next = await preflightRepair({ checkId, context });
    report.value = next;
    lastError.value = null;
    return next;
  } catch (error) {
    lastError.value = normalizeError(error);
    return null;
  } finally {
    repairingCheckId.value = null;
  }
}

/** The persisted preference; hydrated from settings by the workspace store. */
export function setAutoBeforeInject(value: boolean): void {
  autoBeforeInject.value = value;
}

/**
 * The inject gate.
 *
 * Returns `null` when the preference is off — the caller injects immediately —
 * and the fresh report when it is on, so the caller decides on `ready`. It never
 * blocks silently: a preference that does not run is a preference the user would
 * not believe.
 */
export async function preflightBeforeInject(
  request: PreflightRequest
): Promise<PreflightReport | null> {
  if (!autoBeforeInject.value) {
    return null;
  }

  return runPreflight(request);
}

/** Forgets the report, for a device switch. */
export function clearPreflight(): void {
  report.value = null;
  repairingCheckId.value = null;
  lastError.value = null;
}

/** The check with this id, for a badge or a repair button. */
export function checkById(id: PreflightCheckId): PreflightCheck | null {
  return checks.value.find((check) => check.id === id) ?? null;
}

export const preflightReport = computed(() => report.value);
export const preflightChecks = checks;
export const preflightFailures = failures;
export const preflightReady = ready;
export const preflightRunning = computed(() => running.value);
export const preflightRepairingId = computed(() => repairingCheckId.value);
export const preflightAutoBeforeInject = computed(() => autoBeforeInject.value);
export const preflightError = computed(() => lastError.value);
