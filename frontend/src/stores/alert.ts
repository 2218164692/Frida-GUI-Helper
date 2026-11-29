/**
 * Global alert store: the newest failure the shell itself owns, and whether the
 * user has dismissed it.
 *
 * The stores already keep their own `AppError` (`workbenchBootError`,
 * `deviceError`, `toolchainError`, `workspaceError`); this module only decides
 * which one the banner shows and in what order. Nothing is copied: the banner
 * receives the store's error object.
 *
 * Two rules keep the banner honest:
 *
 * - **Priority, not recency.** A broken handshake outranks a device failure,
 *   because nothing downstream can be trusted while the shell cannot read its
 *   own identity. The order is `boot` → `device` → `toolchain` → `settings`.
 * - **Dismissal is per failure, not per banner.** Dismissed errors are filtered
 *   out *before* the first candidate is picked, so closing the device failure
 *   reveals a toolchain failure that was already waiting instead of hiding the
 *   banner until something new breaks. A fresh `AppError` object from any source
 *   is not in the set, so it raises the banner again.
 */

import { computed, ref } from "vue";

import type { AppError } from "../ipc/types";
import { deviceError } from "./device";
import { toolchainError } from "./toolchain";
import { workbenchBootError } from "./workbench";
import { workspaceError } from "./workspace";

/** Which store raised the alert; shown as the banner's source label. */
export type AlertSource = "boot" | "device" | "toolchain" | "settings";

export interface GlobalAlert {
  source: AlertSource;
  error: AppError;
}

/**
 * Dismissed by object identity.
 *
 * A `WeakSet` holds no reference to an error the owners have dropped, and it is
 * keyed on the object the store hands out, so the same failure cannot be
 * dismissed twice by accident.
 */
const dismissed = new WeakSet<AppError>();

/** Bumped on every dismissal; the computed below reads it to re-evaluate. */
const dismissals = ref(0);

const candidates = computed<GlobalAlert[]>(() =>
  (
    [
      ["boot", workbenchBootError.value],
      ["device", deviceError.value],
      ["toolchain", toolchainError.value],
      ["settings", workspaceError.value]
    ] as const
  )
    .filter((entry): entry is readonly [AlertSource, AppError] => entry[1] !== null)
    .map(([source, error]) => ({ source, error }))
);

/** The highest-priority failure the user has not dismissed. */
const newest = computed<GlobalAlert | null>(() => {
  // Reading the counter is what makes a `WeakSet` lookup participate in
  // reactivity; without it the banner would keep its pre-dismissal answer.
  void dismissals.value;

  return candidates.value.find((candidate) => !dismissed.has(candidate.error)) ?? null;
});

/** The banner's content, or `null` when every failure has been dismissed. */
export const globalAlert = computed<GlobalAlert | null>(() => newest.value);

/** Hides the failure on screen; the owning store keeps it for its own region. */
export function dismissAlert(): void {
  const current = newest.value;
  if (current === null) {
    return;
  }

  dismissed.add(current.error);
  dismissals.value += 1;
}
