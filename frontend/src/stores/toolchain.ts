/**
 * Toolchain store: the resolved `adb`, `frida`, and `frida-ps` bindings.
 *
 * The sidebar's status strip is the one place the workbench explains a
 * surprising version, so it reads the same snapshot the Rust resolver produced
 * rather than a second guess assembled from `AppInfo` (docs/ARCHITECTURE.md §5.1).
 */

import { computed, ref } from "vue";

import { toolchainSnapshot } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppError, Tool, ToolState, ToolchainSnapshot } from "../ipc/types";

const snapshot = ref<ToolchainSnapshot | null>(null);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

async function track<T>(task: () => Promise<T>): Promise<T | null> {
  pending.value += 1;
  try {
    const value = await task();
    lastError.value = null;
    return value;
  } catch (error) {
    lastError.value = normalizeError(error);
    return null;
  } finally {
    pending.value -= 1;
  }
}

/** Re-probes the toolchain and stores the snapshot. */
export async function refreshToolchain(): Promise<ToolchainSnapshot | null> {
  const next = await track(toolchainSnapshot);
  if (next !== null) {
    snapshot.value = next;
  }

  return snapshot.value;
}

/** One tool's state from the last snapshot. */
export function toolState(tool: Tool): ToolState | null {
  return snapshot.value?.tools.find((entry) => entry.tool === tool) ?? null;
}

/** The version a resolved tool reports, or `null` when it is missing. */
export function toolVersion(tool: Tool): string | null {
  return toolState(tool)?.binding?.version ?? null;
}

/** Where a resolved tool came from, or `null` when it is missing. */
export function toolSource(tool: Tool): string | null {
  return toolState(tool)?.binding?.source ?? null;
}

export const toolchainState = computed(() => snapshot.value);
export const toolchainTools = computed(() => snapshot.value?.tools ?? []);
export const toolchainManagedEnabled = computed(() => snapshot.value?.managedEnabled ?? false);
export const toolchainBusy = computed(() => pending.value > 0);
export const toolchainError = computed(() => lastError.value);
