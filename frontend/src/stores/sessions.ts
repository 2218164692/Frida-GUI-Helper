/**
 * Session store: one tab per injection, with a bounded log buffer each.
 *
 * Two counters travel with a log line — the event envelope's `seq` and the
 * session's own `sequence` (docs/ARCHITECTURE.md §6.4). History from
 * `session_logs` and live `session:log` events therefore describe the same
 * lines, and appending by `sequence` makes a late history fetch and a live event
 * idempotent instead of duplicated.
 *
 * The store is state and actions only: no markup, no classes, no formatting.
 * Rendering a line belongs to the terminal components. Tab selection, history
 * hydration, dismissal, and the finding a failure classified to live here too,
 * because they are rules about sessions rather than about the strip that draws
 * them.
 */

import { computed, ref } from "vue";

import {
  diagnosticsClassify,
  sessionList,
  sessionLogs,
  sessionRestart,
  sessionStart,
  sessionStop
} from "../ipc/client";
import { normalizeError } from "../lib/errors";
import { MAX_VIEW_LINES, insertLine, mergeSessionLines } from "../domain/log-filter";
import { sessionIsLive } from "../domain/session-summary";
import type {
  AppError,
  DiagnosticFinding,
  SessionInfo,
  SessionLogEntry,
  SessionLogEvent,
  SessionStartRequest,
  SessionUpdatedEvent
} from "../ipc/types";

/** Rendering retains 1,000 lines per tab; the backend keeps 2,000. */
export const MAX_LINES_PER_SESSION = MAX_VIEW_LINES;

const sessions = ref<SessionInfo[]>([]);
const logs = ref<Record<string, SessionLogEntry[]>>({});
const activeSessionId = ref<string | null>(null);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

/** Sessions whose retained history has already been fetched once. */
const hydratedSessions = new Set<string>();

/** The newest finding `diagnostics_classify` returned for a failed session. */
const sessionFindingRef = ref<{ finding: DiagnosticFinding; at: string } | null>(null);

/**
 * Bumped by a teardown. A classification or history fetch that started before it
 * is dropped, so a slow answer cannot resurrect state the user cleared.
 */
let teardownEpoch = 0;

/** Per-session buffer epoch, bumped when a tab's buffer is dismissed or cleared. */
const bufferEpochs = new Map<string, number>();

function bufferEpochOf(sessionId: string): number {
  return bufferEpochs.get(sessionId) ?? 0;
}

/** Invalidates an in-flight history fetch for one tab. */
function invalidateBuffer(sessionId: string): void {
  bufferEpochs.set(sessionId, bufferEpochOf(sessionId) + 1);
}

const busy = computed(() => pending.value > 0);

/** Running first, then the most recently started, so the newest tab is visible. */
const ordered = computed<SessionInfo[]>(() =>
  [...sessions.value].sort((left, right) => {
    const leftLive = sessionIsLive(left) ? 1 : 0;
    const rightLive = sessionIsLive(right) ? 1 : 0;
    if (leftLive !== rightLive) {
      return rightLive - leftLive;
    }
    return right.startedAt.localeCompare(left.startedAt);
  })
);

const activeSession = computed<SessionInfo | null>(
  () => sessions.value.find((session) => session.sessionId === activeSessionId.value) ?? null
);

/** A stopping session still owns a process, so it counts as live here too. */
const runningCount = computed(
  () => sessions.value.filter((session) => sessionIsLive(session)).length
);

/** Runs one action, counting it as pending and normalising a failure. */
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

function upsert(info: SessionInfo): void {
  const index = sessions.value.findIndex((session) => session.sessionId === info.sessionId);
  if (index === -1) {
    sessions.value = [...sessions.value, info];
    return;
  }

  const next = [...sessions.value];
  next[index] = info;
  sessions.value = next;
}

function linesFor(sessionId: string): SessionLogEntry[] {
  return logs.value[sessionId] ?? [];
}

/**
 * Inserts one line by `sequence`, keeping the buffer ordered.
 *
 * Two arrival paths meet here: live `session:log` events, and the history
 * `session_logs` returns. The rule itself lives in `domain/log-filter.ts`, so
 * the drawer can merge the same way for a tab it built from a snapshot.
 *
 * Returns `true` when a new line was inserted, `false` when an existing one was
 * replaced, so the caller can count a line exactly once.
 */
function retain(entry: SessionLogEntry): boolean {
  const merged = insertLine(linesFor(entry.sessionId), entry, MAX_LINES_PER_SESSION);

  logs.value = { ...logs.value, [entry.sessionId]: merged.lines };
  return merged.inserted;
}

/** `session:updated` — a session appeared, changed state, or exited. */
export function applySessionUpdated(event: SessionUpdatedEvent): void {
  const { seq: _seq, at, ...info } = event;
  upsert(info);

  if (activeSessionId.value === null) {
    activeSessionId.value = info.sessionId;
  }

  if (info.state === "failed" && info.error !== undefined && info.error.trim() !== "") {
    void classifyFailure(info.sessionId, info.error, at);
  }
}

/**
 * Asks the classifier what one failure line means.
 *
 * Frida reports most failures as free text on stderr, and the generic
 * `SessionInfo.error` ("The Frida CLI exited with code N") matches no rule, so
 * both the session's error and its stderr/error lines are classified here. A
 * classifier that cannot answer costs nothing: the line stays in the stream and
 * no bar is shown.
 *
 * Two guards keep a slow answer honest: a teardown drops it, and an answer for
 * an older line never replaces a newer diagnosis.
 */
async function classifyFailure(sessionId: string, message: string, at: string): Promise<void> {
  const teardown = teardownEpoch;

  try {
    const found = await diagnosticsClassify({ source: `session:${sessionId}`, message });
    if (found === null || teardown !== teardownEpoch) {
      return;
    }

    const current = sessionFindingRef.value;
    if (current !== null && at < current.at) {
      return;
    }

    sessionFindingRef.value = { finding: found, at };
  } catch {
    // Classification is advisory; a failure here must not disturb the session.
  }
}

/** `session:log` — one stdout, stderr, or system line from a session. */
export function appendSessionLog(event: SessionLogEvent): void {
  const previous = linesFor(event.sessionId);
  const last = previous[previous.length - 1];

  const inserted = retain({
    sessionId: event.sessionId,
    sequence: event.sequence ?? (last?.sequence ?? 0) + 1,
    timestamp: event.at,
    stream: event.stream,
    level: event.level,
    message: event.message
  });

  if (!inserted) {
    // A repeated sequence is a re-delivery (or history merged over a live
    // line); the count must not grow for a line already shown.
    return;
  }

  const session = sessions.value.find((entry) => entry.sessionId === event.sessionId);
  if (session !== undefined) {
    upsert({ ...session, logCount: session.logCount + 1 });
  }

  // A stderr or error line is where Frida puts the signature the classifier
  // knows; `SessionInfo.error` is only the CLI's exit sentence.
  if ((event.level === "error" || event.stream === "stderr") && event.message.trim() !== "") {
    void classifyFailure(event.sessionId, event.message, event.at);
  }
}

/** Reloads every session after a reconnect; history is authoritative. */
export async function refreshSessions(): Promise<SessionInfo[]> {
  const list = await track(sessionList);
  if (list === null) {
    return sessions.value;
  }

  sessions.value = list;
  if (activeSessionId.value === null && list.length > 0) {
    activeSessionId.value = list[0]?.sessionId ?? null;
  }

  // A reconnect can have emitted lines the tab never saw, so history is
  // re-read for the tab on screen; the sequence merge makes that fetch
  // idempotent instead of duplicated.
  hydratedSessions.clear();

  const active = activeSessionId.value;
  if (active !== null) {
    await selectSession(active);
  }

  return list;
}

/** Injects one script and makes the new session the active tab. */
export async function startSession(request: SessionStartRequest): Promise<SessionInfo | null> {
  const info = await track(() => sessionStart(request));
  if (info === null) {
    return null;
  }

  upsert(info);
  activeSessionId.value = info.sessionId;
  hydratedSessions.add(info.sessionId);

  // A line can reach the store while the invoke is still in flight, so the
  // buffer is initialised only when this session has none yet.
  if (!(info.sessionId in logs.value)) {
    logs.value = { ...logs.value, [info.sessionId]: [] };
  }

  return info;
}

/** Stops one session. Stopping an exited session is a no-op the backend allows. */
export async function stopSession(sessionId: string): Promise<SessionInfo | null> {
  const info = await track(() => sessionStop({ sessionId }));
  if (info !== null) {
    upsert(info);
  }

  return info;
}

/** Re-injects the same target and script; the engine mints a new session id. */
export async function restartSession(sessionId: string): Promise<SessionInfo | null> {
  const info = await track(() => sessionRestart({ sessionId }));
  if (info !== null) {
    upsert(info);
    activeSessionId.value = info.sessionId;
    // A restarted session starts empty on the backend as well.
    hydratedSessions.add(info.sessionId);
  }

  return info;
}

/** Fetches retained history for one session and merges it by `sequence`. */
async function hydrate(sessionId: string, afterSeq: number | null): Promise<boolean> {
  const teardown = teardownEpoch;
  const buffer = bufferEpochOf(sessionId);

  const history = await track(() => sessionLogs({ sessionId, afterSeq }));
  if (history === null) {
    return false;
  }

  if (teardown !== teardownEpoch || buffer !== bufferEpochOf(sessionId)) {
    // The tab was torn down, dismissed, or cleared while the fetch was in
    // flight; writing now would resurrect a buffer the user removed.
    return false;
  }

  // History is folded over the lines already shown, so the retained entry wins a
  // duplicate sequence (docs/ARCHITECTURE.md §6.4) and nothing is shown twice.
  logs.value = {
    ...logs.value,
    [sessionId]: mergeSessionLines(history, linesFor(sessionId), MAX_LINES_PER_SESSION)
  };

  return true;
}

/** Fetches retained history for one session, merging by `sequence`. */
export async function loadSessionLogs(
  sessionId: string,
  afterSeq: number | null = null
): Promise<SessionLogEntry[]> {
  await hydrate(sessionId, afterSeq);
  return linesFor(sessionId);
}

/**
 * Selects the visible tab and hydrates its history once.
 *
 * Selecting a tab is where `session_logs` and the live stream meet: the fetch
 * fills what was emitted before the tab was opened, and the sequence merge keeps
 * a line that arrived live in the meantime from being shown twice.
 */
export async function selectSession(sessionId: string | null): Promise<void> {
  activeSessionId.value = sessionId;

  if (sessionId === null || hydratedSessions.has(sessionId)) {
    return;
  }

  if (await hydrate(sessionId, null)) {
    hydratedSessions.add(sessionId);
  }
}

/**
 * Drops a finished tab and its buffer.
 *
 * A live session is left alone: the process still owns the tab, and hiding it
 * would strand a running script with no Stop button. Returns whether the tab was
 * removed, so the caller can report a refused removal.
 */
export function dismissSession(sessionId: string): boolean {
  const session = sessions.value.find((entry) => entry.sessionId === sessionId);
  if (session === undefined) {
    return false;
  }

  if (sessionIsLive(session)) {
    return false;
  }

  sessions.value = sessions.value.filter((entry) => entry.sessionId !== sessionId);
  const { [sessionId]: _dropped, ...rest } = logs.value;
  logs.value = rest;
  hydratedSessions.delete(sessionId);
  invalidateBuffer(sessionId);

  if (activeSessionId.value === sessionId) {
    activeSessionId.value = ordered.value[0]?.sessionId ?? null;
  }

  return true;
}

/** Empties one tab's buffer, keeping the session itself. */
export function clearSessionLogs(sessionId: string): void {
  invalidateBuffer(sessionId);
  logs.value = { ...logs.value, [sessionId]: [] };
}

/** Selects the visible tab; `null` shows the system log only. */
export function setActiveSession(sessionId: string | null): void {
  activeSessionId.value = sessionId;
}

/** Drops local session state, for a device switch or a teardown. */
export function clearSessions(): void {
  sessions.value = [];
  logs.value = {};
  activeSessionId.value = null;
  lastError.value = null;
  hydratedSessions.clear();
  bufferEpochs.clear();
  teardownEpoch += 1;
  sessionFindingRef.value = null;
}

export const sessionListState = computed(() => ordered.value);
export const sessionActiveId = computed(() => activeSessionId.value);
export const sessionActive = activeSession;
export const sessionRunningCount = runningCount;
export const sessionBusy = busy;
export const sessionError = computed(() => lastError.value);
export const sessionLogsFor = linesFor;
export const sessionFinding = computed(() => sessionFindingRef.value);
