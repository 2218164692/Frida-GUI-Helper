/**
 * `runtime:progress` reducer: one `RuntimeProgressEvent` becomes one job, and a
 * job becomes a rendered progress row.
 *
 * The backend emits a *stream* per download, not a state document: the same
 * `jobId` arrives many times while a tool or a `frida-server` artifact is
 * resolved, downloaded, verified, and installed. The UI needs a job, so the fold
 * lives here — pure, no Vue, no clock, no `ipc` — and is unit tested with plain
 * event literals.
 *
 * Four rules make the reducer trustworthy:
 *
 * - **The envelope sequence orders everything.** An event whose `seq` is not
 *   newer than the job's last one is dropped. Tauri delivers in order today, but
 *   a reattached listener can replay, and a replayed `download` event must not
 *   undo a finished install.
 * - **Terminal is final.** Once a job is `done` or `failed`, later events for
 *   that `jobId` are ignored, so a late byte count cannot reopen a failed job.
 * - **The pipeline only moves forward.** `resolve → download → verify → install`
 *   is ordered; an event naming an earlier phase keeps the furthest phase and
 *   its stage, because a slow verify line after an install line is noise.
 * - **Counters are monotonic.** Downloaded bytes and percent never decrease, so
 *   a progress bar cannot jump backwards; percent is capped at 100.
 *
 * History is bounded by `MAX_PROGRESS_JOBS`. When the book is full the oldest
 * *settled* job is dropped first: an active download is never evicted by a newer
 * one that has only just started.
 */

import type { RuntimePhase, RuntimeProgressEvent } from "../ipc/types";

/** How many jobs the book keeps; older settled jobs are dropped first. */
export const MAX_PROGRESS_JOBS = 12;

/** The three states a job renders as: in flight, finished, or failed. */
export type RuntimeJobStatus = "active" | "done" | "failed";

/** One download/verify/install job, folded from its events. */
export interface RuntimeJob {
  jobId: string;
  phase: RuntimePhase;
  stage: string;
  /** Tool or artifact version the job named, when it named one. */
  version: string | null;
  /** Artifact name, when the backend named one. */
  asset: string | null;
  /** Device ABI for a `frida-server` artifact. */
  abi: string | null;
  downloadedBytes: number;
  /** `formatBytes(downloadedBytes)`, computed once per fold. */
  downloadedLabel: string;
  totalBytes: number | null;
  /** `formatBytes(totalBytes)`, or `null` while the total is unknown. */
  totalLabel: string | null;
  /** 0–100 integer, or `null` when neither a percent nor a total is known. */
  percent: number | null;
  message: string | null;
  status: RuntimeJobStatus;
  startedAt: string;
  updatedAt: string;
  /** The newest envelope sequence folded into this job. */
  seq: number;
  /** How many events this job has folded, including the first. */
  updates: number;
}

/** Pipeline order; `done` and `failed` share the last rank. */
const PHASE_RANK: Record<RuntimePhase, number> = {
  resolve: 0,
  download: 1,
  verify: 2,
  install: 3,
  done: 4,
  failed: 4
};

const UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

/**
 * Formats a byte count for the terminal and the progress row.
 *
 * Bytes stay whole (`512 B`), every larger unit keeps one decimal (`1.5 KB`),
 * and gigabytes keep two, because "1.00 GB" reads as a cap rather than an
 * estimate. Deterministic: same number in, same string out, no locale.
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }

  let value = bytes;
  let unit = 0;

  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }

  if (unit === 0) {
    return `${Math.round(value)} B`;
  }

  return `${value.toFixed(unit >= 3 ? 2 : 1)} ${UNITS[unit]}`;
}

/** The status a phase renders as. */
export function jobStatus(phase: RuntimePhase): RuntimeJobStatus {
  if (phase === "done") {
    return "done";
  }

  return phase === "failed" ? "failed" : "active";
}

/** The jobs still worth animating, newest first. */
export function activeJobs(jobs: readonly RuntimeJob[]): RuntimeJob[] {
  return jobs.filter((job) => job.status === "active");
}

/** One job by id, or `null` when this window has never seen it. */
export function jobById(jobs: readonly RuntimeJob[], jobId: string): RuntimeJob | null {
  return jobs.find((job) => job.jobId === jobId) ?? null;
}

/** The most recently updated job, which is what a panel shows first. */
export function latestJob(jobs: readonly RuntimeJob[]): RuntimeJob | null {
  return jobs.reduce<RuntimeJob | null>(
    (newest, job) => (newest === null || job.seq > newest.seq ? job : newest),
    null
  );
}

/**
 * True when a command with this `jobId` prefix started the job.
 *
 * The backend mints ids as `<prefix>-<nanos>-<sequence>`, where the prefix is
 * `server` for the artifact cache and the tool name for a managed install — so a
 * panel can show its own downloads without guessing from the stage text.
 */
export function jobPrefixedBy(job: RuntimeJob, prefix: string): boolean {
  return job.jobId.startsWith(`${prefix}-`);
}

/**
 * The newest `limit` jobs owned by one of `prefixes`, newest first.
 *
 * Two panels share one progress book (a managed tool and a server artifact), so
 * each filters to the command that produced its rows; a job nobody claims is
 * still in the terminal.
 */
export function jobsFor(
  jobs: readonly RuntimeJob[],
  prefixes: readonly string[],
  limit: number
): RuntimeJob[] {
  return jobs
    .filter((job) => prefixes.some((prefix) => jobPrefixedBy(job, prefix)))
    .sort((left, right) => right.seq - left.seq)
    .slice(0, Math.max(0, limit));
}

function byteCount(value: number | undefined): number {
  return typeof value === "number" && Number.isFinite(value) ? Math.max(0, value) : 0;
}

function sizeOf(value: number | undefined): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : null;
}

/**
 * The job's percent after one event.
 *
 * The event's own `percent` wins over a derivation from bytes, because the
 * backend knows the total including the archive it has not finished reading.
 * `done` is always 100; `failed` keeps whatever was reached.
 */
function percentOf(
  event: RuntimeProgressEvent,
  downloaded: number,
  total: number | null,
  previous: number | null
): number | null {
  if (event.phase === "done") {
    return 100;
  }

  const reported =
    typeof event.percent === "number" && Number.isFinite(event.percent)
      ? event.percent
      : null;
  const derived = total === null ? null : (downloaded / total) * 100;
  const candidate = reported ?? derived;

  if (candidate === null) {
    return previous;
  }

  const clamped = Math.round(Math.min(100, Math.max(0, candidate)));

  return previous === null ? clamped : Math.max(previous, clamped);
}

function createJob(event: RuntimeProgressEvent): RuntimeJob {
  const downloaded = byteCount(event.downloadedBytes);
  const total = sizeOf(event.totalBytes);

  return {
    jobId: event.jobId,
    phase: event.phase,
    stage: event.stage,
    version: event.version ?? null,
    asset: event.asset ?? null,
    abi: event.abi ?? null,
    downloadedBytes: downloaded,
    downloadedLabel: formatBytes(downloaded),
    totalBytes: total,
    totalLabel: total === null ? null : formatBytes(total),
    percent: percentOf(event, downloaded, total, null),
    message: event.message ?? null,
    status: jobStatus(event.phase),
    startedAt: event.at,
    updatedAt: event.at,
    seq: event.seq,
    updates: 1
  };
}

/** Folds one later event into an existing job. */
function fold(current: RuntimeJob, event: RuntimeProgressEvent): RuntimeJob {
  const total = sizeOf(event.totalBytes) ?? current.totalBytes;
  const downloaded = Math.max(current.downloadedBytes, byteCount(event.downloadedBytes));

  const forward = PHASE_RANK[event.phase] >= PHASE_RANK[current.phase];
  const phase = forward ? event.phase : current.phase;

  return {
    ...current,
    phase,
    stage: forward ? event.stage : current.stage,
    version: event.version ?? current.version,
    asset: event.asset ?? current.asset,
    abi: event.abi ?? current.abi,
    downloadedBytes: downloaded,
    downloadedLabel: formatBytes(downloaded),
    totalBytes: total,
    totalLabel: total === null ? null : formatBytes(total),
    percent: percentOf(event, downloaded, total, current.percent),
    message: event.message ?? current.message,
    status: jobStatus(phase),
    updatedAt: event.at,
    seq: event.seq,
    updates: current.updates + 1
  };
}

/** Drops the oldest settled job, or the oldest one when all are in flight. */
function bound(jobs: RuntimeJob[]): RuntimeJob[] {
  if (jobs.length <= MAX_PROGRESS_JOBS) {
    return jobs;
  }

  let drop = jobs.length - 1;
  for (let index = jobs.length - 1; index >= 0; index -= 1) {
    if (jobs[index]?.status !== "active") {
      drop = index;
      break;
    }
  }

  return jobs.filter((_, index) => index !== drop);
}

/**
 * Folds one event into the book, returning the *same array* when the event
 * cannot change anything.
 *
 * Identity matters: the store assigns the result to a `ref`, so returning the
 * input for a duplicate or stale event keeps Vue from re-rendering a book that
 * did not move.
 */
export function applyRuntimeProgress(
  jobs: readonly RuntimeJob[],
  event: RuntimeProgressEvent
): readonly RuntimeJob[] {
  const index = jobs.findIndex((job) => job.jobId === event.jobId);

  if (index === -1) {
    return bound([createJob(event), ...jobs]);
  }

  const current = jobs[index];
  if (current === undefined || event.seq <= current.seq || current.status !== "active") {
    return jobs;
  }

  const next = [...jobs];
  next[index] = fold(current, event);

  return next;
}
