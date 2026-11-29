/**
 * Diagnostics store: the redacted support bundle, and the destination the user
 * picked for it.
 *
 * One concern, deliberately: the bundle is the only thing in the workbench that
 * writes a file the user chose, so it owns its own draft destination, the call in
 * flight, and the outcome the panel reads back — including the redaction count,
 * which is the point of the archive (docs/ARCHITECTURE.md §4.7).
 *
 * The backend composes the archive from the shared log ring and this build's
 * version. Nothing here sends log text: a second copy of the logs would be a
 * second redaction pass, and the panel must never be the thing that decides what
 * is safe to write.
 */

import { computed, ref } from "vue";

import { diagnosticsBundle } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppError, BundleOutcome } from "../ipc/types";
import { recordNote } from "./workbench";

const destination = ref("");
const busy = ref(false);
const outcome = ref<BundleOutcome | null>(null);
const lastError = ref<AppError | null>(null);

/** Records the destination the user typed; clears the last answer. */
export function setBundleDestination(value: string): void {
  destination.value = value;
  outcome.value = null;
  lastError.value = null;
}

/** Drops the last answer, so a reopened panel does not show a stale archive. */
export function clearBundleOutcome(): void {
  outcome.value = null;
  lastError.value = null;
}

/**
 * Writes the bundle to the destination in force.
 *
 * Reports once — to the terminal and to the panel — because the export can be
 * started from the palette row that opened this panel as well as from the button.
 * Resolves `null` on any failure, so a caller never has to catch.
 */
export async function exportBundle(): Promise<BundleOutcome | null> {
  const target = destination.value.trim();
  if (target === "") {
    return null;
  }

  busy.value = true;

  try {
    const answer = await diagnosticsBundle({ destination: target });
    outcome.value = answer;
    lastError.value = null;
    recordNote(
      `bundle: ${answer.path} · ${answer.sizeBytes} bytes · ${answer.redactions} redactions`,
      "info",
      "diagnostics"
    );

    return answer;
  } catch (error) {
    const failure = normalizeError(error);
    lastError.value = failure;
    outcome.value = null;
    recordNote(`bundle export failed: ${failure.message}`, "error", "diagnostics");

    return null;
  } finally {
    busy.value = false;
  }
}

export const bundleDestination = computed(() => destination.value);
export const bundleBusy = computed(() => busy.value);
export const bundleOutcome = computed(() => outcome.value);
export const bundleError = computed(() => lastError.value);
