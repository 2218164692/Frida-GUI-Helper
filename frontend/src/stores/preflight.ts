/**
 * Pre-flight store: the last seven-check report, the repair in flight, and the
 * persisted "run pre-flight before inject" preference.
 *
 * Pre-flight is read-only on the device; only `preflight_repair` writes, which is
 * why repair is a separate action and never implicit in `run`.
 */

import { computed, ref } from "vue";

import { preflightContextKey } from "../domain/preflight";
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
/** The context the stored report answers; `null` when no report is held. */
const reportKey = ref<string | null>(null);
const running = ref(false);
const repairingCheckId = ref<PreflightCheckId | null>(null);
const autoBeforeInject = ref(false);
const lastError = ref<AppError | null>(null);

const checks = computed<PreflightCheck[]>(() => report.value?.checks ?? []);
const failures = computed<PreflightCheck[]>(() =>
  checks.value.filter((check) => check.status === "fail")
);
const ready = computed(() => report.value?.ready ?? false);

/** The run in flight, so two callers share one report instead of racing. */
let inFlight: Promise<PreflightReport | null> | null = null;
let inFlightKey: string | null = null;

async function startRun(request: PreflightRequest): Promise<PreflightReport | null> {
  const key = preflightContextKey(request);
  running.value = true;
  inFlightKey = key;

  // A report for another context would be read as this one's answer.
  if (report.value !== null && reportKey.value !== key) {
    report.value = null;
    reportKey.value = null;
  }

  const attempt = (async (): Promise<PreflightReport | null> => {
    try {
      const next = await preflightRun(request);
      report.value = next;
      reportKey.value = key;
      lastError.value = null;
      return next;
    } catch (error) {
      lastError.value = normalizeError(error);
      return null;
    } finally {
      running.value = false;
      inFlight = null;
      inFlightKey = null;
    }
  })();

  inFlight = attempt;
  return attempt;
}

/**
 * Runs the seven checks for one context.
 *
 * A second caller joins the run in flight only when it asks the same question
 * (same device, mode, target, and server path). Otherwise the join waits for the
 * first run to settle and starts its own, so a report is never handed to a
 * context it does not describe.
 */
export function runPreflight(request: PreflightRequest): Promise<PreflightReport | null> {
  const key = preflightContextKey(request);

  if (inFlight !== null) {
    // Read the key now, not inside the callback: the in-flight run clears it
    // when it settles, and the callback runs after that.
    const currentKey = inFlightKey;

    return inFlight.then((result) => (currentKey === key ? result : startRun(request)));
  }

  return startRun(request);
}

/**
 * Runs the checks for a context unless a report for that exact context is in
 * hand. Idempotent, so a remount or a repeated call cannot queue the same run.
 */
export async function ensurePreflight(
  request: PreflightRequest
): Promise<PreflightReport | null> {
  if (report.value !== null && reportKey.value === preflightContextKey(request)) {
    return report.value;
  }

  return runPreflight(request);
}

/** The stored report, but only when it answers this exact context. */
export function preflightReportFor(request: PreflightRequest | null): PreflightReport | null {
  if (request === null || report.value === null) {
    return null;
  }

  return reportKey.value === preflightContextKey(request) ? report.value : null;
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
  const key = preflightContextKey(context);
  try {
    const next = await preflightRepair({ checkId, context });
    report.value = next;
    reportKey.value = key;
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

  const report = await runPreflight(request);
  if (report !== null && reportKey.value !== preflightContextKey(request)) {
    return runPreflight(request);
  }

  return report;
}

/** Forgets the report, for a device switch. */
export function clearPreflight(): void {
  report.value = null;
  reportKey.value = null;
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
