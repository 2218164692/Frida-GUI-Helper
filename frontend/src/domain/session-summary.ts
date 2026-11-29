/**
 * Session tab labels: state, exit code, and duration, as the drawer prints them.
 *
 * Pure, because a tab label is data, not markup: the badge, the tooltip, and a
 * future status bar all read the same sentence instead of three formatters that
 * drift. Durations are short and absolute — a session lives for seconds or
 * minutes, so "1.2s" says more than a locale-formatted timestamp would.
 */

import type { SessionInfo, SessionState } from "../ipc/types";

/** `0ms`, `1.2s`, `23s`, `2m 07s` — a session's lifetime, never a clock time. */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) {
    return "0ms";
  }

  if (ms < 1000) {
    return `${Math.round(ms)}ms`;
  }

  if (ms < 10_000) {
    return `${(ms / 1000).toFixed(1)}s`;
  }

  if (ms < 60_000) {
    return `${Math.round(ms / 1000)}s`;
  }

  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.round((ms % 60_000) / 1000);

  return `${minutes}m ${seconds.toString().padStart(2, "0")}s`;
}

const STATE_LABELS: Record<SessionState, string> = {
  starting: "starting",
  running: "running",
  stopping: "stopping",
  exited: "exited",
  failed: "failed"
};

/** The lowercase word the badge prints. */
export function sessionStateLabel(state: SessionState): string {
  return STATE_LABELS[state];
}

/** True while the session still owns a process on the device. */
export function sessionIsLive(session: SessionInfo): boolean {
  return session.state === "running" || session.state === "starting" || session.state === "stopping";
}

/** True once the process ended, however it ended. */
export function sessionIsFinished(session: SessionInfo): boolean {
  return session.state === "exited" || session.state === "failed";
}

/**
 * What the tab's second line says.
 *
 * A live session has no end time, so it reports its state. A finished one
 * reports how it ended — `exit 0`, `stopped`, `failed` — and how long it ran,
 * which is the pair needed to tell "my script ended at once" from "it ran fine
 * for an hour".
 */
export function sessionOutcome(session: SessionInfo): string {
  if (!sessionIsFinished(session)) {
    return sessionStateLabel(session.state);
  }

  const exit =
    session.exitCode !== undefined
      ? `exit ${session.exitCode}`
      : (session.exitReason ?? sessionStateLabel(session.state));

  return `${exit} · ${formatDuration(session.durationMs)}`;
}

/** Tooltip text: what was injected where, and how. */
export function sessionTitle(session: SessionInfo): string {
  return `${session.mode} ${session.targetKind} ${session.target} · ${session.scriptName}`;
}
