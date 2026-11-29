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
 * Rendering a line belongs to the terminal components.
 */

import { computed, ref } from "vue";

import {
  sessionList,
  sessionLogs,
  sessionRestart,
  sessionStart,
  sessionStop
} from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  SessionInfo,
  SessionLogEntry,
  SessionLogEvent,
  SessionStartRequest,
  SessionUpdatedEvent
} from "../ipc/types";

/** Rendering retains 1,000 lines per tab; the backend keeps 2,000. */
export const MAX_LINES_PER_SESSION = 1000;

const sessions = ref<SessionInfo[]>([]);
const logs = ref<Record<string, SessionLogEntry[]>>({});
const activeSessionId = ref<string | null>(null);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

const busy = computed(() => pending.value > 0);

/** Running first, then the most recently started, so the newest tab is visible. */
const ordered = computed<SessionInfo[]>(() =>
  [...sessions.value].sort((left, right) => {
    const leftLive = left.state === "running" || left.state === "starting" ? 1 : 0;
    const rightLive = right.state === "running" || right.state === "starting" ? 1 : 0;
    if (leftLive !== rightLive) {
      return rightLive - leftLive;
    }
    return right.startedAt.localeCompare(left.startedAt);
  })
);

const activeSession = computed<SessionInfo | null>(
  () => sessions.value.find((session) => session.sessionId === activeSessionId.value) ?? null
);

const runningCount = computed(
  () => sessions.value.filter((session) => session.state === "running").length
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
 * `session_logs` returns. A line already retained at that sequence is replaced
 * rather than duplicated, and a line that arrives late is inserted where its
 * sequence belongs — never appended out of order (docs/ARCHITECTURE.md §6.4).
 *
 * Returns `true` when a new line was inserted, `false` when an existing one was
 * replaced, so the caller can count a line exactly once.
 */
function retain(entry: SessionLogEntry): boolean {
  const current = linesFor(entry.sessionId);
  const at = current.findIndex((line) => line.sequence === entry.sequence);
  const inserted = at === -1;

  const merged = inserted
    ? insertBySequence(current, entry)
    : current.map((line, index) => (index === at ? entry : line));

  const trimmed =
    merged.length > MAX_LINES_PER_SESSION
      ? merged.slice(merged.length - MAX_LINES_PER_SESSION)
      : merged;

  logs.value = { ...logs.value, [entry.sessionId]: trimmed };
  return inserted;
}

/** Ordered insert by `sequence`, with the append path kept allocation-light. */
function insertBySequence(
  lines: readonly SessionLogEntry[],
  entry: SessionLogEntry
): SessionLogEntry[] {
  const last = lines[lines.length - 1];
  if (last === undefined || last.sequence < entry.sequence) {
    return [...lines, entry];
  }

  const after = lines.findIndex((line) => line.sequence > entry.sequence);
  const at = after === -1 ? lines.length : after;

  return [...lines.slice(0, at), entry, ...lines.slice(at)];
}

/** `session:updated` — a session appeared, changed state, or exited. */
export function applySessionUpdated(event: SessionUpdatedEvent): void {
  const { seq: _seq, at: _at, ...info } = event;
  upsert(info);

  if (activeSessionId.value === null) {
    activeSessionId.value = info.sessionId;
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

/** Re-injects the same target and script, keeping the tab and its history. */
export async function restartSession(sessionId: string): Promise<SessionInfo | null> {
  const info = await track(() => sessionRestart({ sessionId }));
  if (info !== null) {
    upsert(info);
    activeSessionId.value = info.sessionId;
  }

  return info;
}

/** Fetches retained history for one session, merging by `sequence`. */
export async function loadSessionLogs(
  sessionId: string,
  afterSeq: number | null = null
): Promise<SessionLogEntry[]> {
  const history = await track(() => sessionLogs({ sessionId, afterSeq }));
  if (history === null) {
    return linesFor(sessionId);
  }

  for (const entry of history) {
    retain(entry);
  }

  return linesFor(sessionId);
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
}

export const sessionListState = computed(() => ordered.value);
export const sessionActiveId = computed(() => activeSessionId.value);
export const sessionActive = activeSession;
export const sessionRunningCount = runningCount;
export const sessionBusy = busy;
export const sessionError = computed(() => lastError.value);
export const sessionLogsFor = linesFor;
