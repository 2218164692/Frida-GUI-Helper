/**
 * Toolchain store: the resolved `adb`, `frida`, and `frida-ps` bindings, plus the
 * two on-demand install paths and the progress book that reports them.
 *
 * The sidebar's status strip is the one place the workbench explains a
 * surprising version, so it reads the same snapshot the Rust resolver produced
 * rather than a second guess assembled from `AppInfo` (docs/ARCHITECTURE.md §5.1).
 *
 * Three rules keep this store honest:
 *
 * - **The snapshot is only ever the backend's.** `toolchain_snapshot`,
 *   `toolchain_set_override`, and `toolchain_prepare` all answer with the whole
 *   `ToolchainSnapshot`, so a write adopts the answer instead of patching a local
 *   copy — a probe that failed during the override is visible immediately.
 * - **An override has two homes, and both are updated.** The pin is persisted by
 *   `toolchain_set_override`, but it lives in `settings.json`, which
 *   `stores/workspace.ts` owns. A successful pin is therefore handed to
 *   `workspace.syncToolOverride`, so the next unrelated `settings_save` cannot
 *   send back a document that still forgets it.
 * - **Nothing here downloads implicitly.** `prepareManagedTool` and
 *   `ensureServerArtifact` are explicit calls the Settings panel makes on a click,
 *   exactly as §5.2 requires; the resolver stays read-only.
 * - **Progress is folded, not accumulated.** `runtime:progress` is a stream; one
 *   pure reducer (`domain/runtime-progress.ts`) turns it into per-`jobId` state,
 *   so the same event that writes a terminal line also moves a bar.
 */

import { computed, ref } from "vue";

import {
  serverEnsure,
  toolchainPrepare,
  toolchainSetOverride,
  toolchainSnapshot
} from "../ipc/client";
import {
  applyRuntimeProgress,
  activeJobs,
  latestJob,
  type RuntimeJob
} from "../domain/runtime-progress";
import { normalizeError } from "../lib/errors";
import { syncToolOverride } from "./workspace";
import type {
  AppError,
  RuntimeProgressEvent,
  ServerArtifact,
  ServerEnsureRequest,
  Tool,
  ToolState,
  ToolchainPrepareRequest,
  ToolchainSnapshot
} from "../ipc/types";

const snapshot = ref<ToolchainSnapshot | null>(null);
const pending = ref(0);
const lastError = ref<AppError | null>(null);
const jobs = ref<readonly RuntimeJob[]>([]);
const artifact = ref<ServerArtifact | null>(null);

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

/** Adopts the snapshot a command answered with, when it answered at all. */
function adopt(next: ToolchainSnapshot | null): ToolchainSnapshot | null {
  if (next !== null) {
    snapshot.value = next;
  }

  return snapshot.value;
}

/** Re-probes the toolchain and stores the snapshot. */
export async function refreshToolchain(): Promise<ToolchainSnapshot | null> {
  return adopt(await track(toolchainSnapshot));
}

/**
 * Pins one tool to an absolute path, or returns it to the resolution ladder when
 * `path` is `null`.
 *
 * The answer is the whole snapshot, because an override can break a probe: the
 * state of every tool may have changed, not just the one that was pinned. The
 * command persists the pin itself, so the settings document is synced here rather
 * than written a second time (see `workspace.syncToolOverride`).
 */
export async function setToolOverride(
  tool: Tool | string,
  path: string | null
): Promise<ToolchainSnapshot | null> {
  // A blank path is not a path: it is the same intent as "redetect", and the
  // resolver refuses an empty override anyway.
  const trimmed = path === null || path.trim() === "" ? null : path.trim();
  const next = await track(() => toolchainSetOverride({ tool, path: trimmed }));

  if (next === null) {
    return null;
  }

  // `frida-ps` has no override, so the backend refused and nothing was persisted;
  // `syncToolOverride` ignores it for the same reason.
  syncToolOverride(tool, trimmed);

  return adopt(next);
}

/**
 * Installs one managed tool (`toolchain_prepare`).
 *
 * Explicit by design: this is the only path in the workbench that downloads a
 * tool, and the backend fails closed without a digest, so a request that names
 * neither a cached version nor a `digest` is refused before any byte moves.
 */
export async function prepareManagedTool(
  request: ToolchainPrepareRequest
): Promise<ToolchainSnapshot | null> {
  const next = await track(() => toolchainPrepare(request));

  // `null` means this call produced no snapshot; the last good one stays in
  // `toolchainState`, so a panel can still render the tools it already had.
  return next === null ? null : adopt(next);
}

/**
 * Resolves, downloads, and verifies the single-ABI `frida-server` artifact the
 * caller needs (`server_ensure`), keeping the verified artifact for the panel.
 */
export async function ensureServerArtifact(
  request: ServerEnsureRequest
): Promise<ServerArtifact | null> {
  const next = await track(() => serverEnsure(request));

  if (next !== null) {
    artifact.value = next;
  }

  return next;
}

/**
 * Folds one `runtime:progress` event into the book.
 *
 * Called from `stores/workbench.ts#onProgress`, beside the terminal line, so one
 * subscription serves both regions. The reducer returns the same array when an
 * event cannot change anything, so a replay does not re-render.
 */
export function recordRuntimeProgress(event: RuntimeProgressEvent): void {
  const next = applyRuntimeProgress(jobs.value, event);
  if (next !== jobs.value) {
    jobs.value = next;
  }
}

/** Empties the progress book; settled rows are dismissed with the panel. */
export function clearRuntimeProgress(): void {
  jobs.value = [];
}

/** Forgets the last verified artifact, so a new ABI starts from no answer. */
export function clearServerArtifact(): void {
  artifact.value = null;
}

const jobsBook = computed<readonly RuntimeJob[]>(() => jobs.value);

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
export const toolchainJobs = computed<readonly RuntimeJob[]>(() => jobsBook.value);
export const toolchainActiveJobs = computed(() => activeJobs(jobsBook.value));
export const toolchainLatestJob = computed(() => latestJob(jobsBook.value));
export const toolchainArtifact = computed(() => artifact.value);
