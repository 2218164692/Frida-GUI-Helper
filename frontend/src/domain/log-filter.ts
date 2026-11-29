/**
 * Terminal view model: filtering, sequence merging, capping, and copy text.
 *
 * The terminal drawer shows two kinds of line — retained session history merged
 * with live `session:log` events, and the application log from `app:log` — and
 * both are rendered through the same rules. Those rules are pure, so they are
 * testable without a webview: no Vue import, no `@tauri-apps/api` import, only
 * the DTO types both sides already share.
 *
 * Three invariants are contracts, not taste:
 *
 * - **One line per sequence.** History and live events describe the same lines
 *   (docs/ARCHITECTURE.md §6.4), so a merge is by `sequence`, never by arrival.
 * - **The view is bounded.** At most `MAX_VIEW_LINES` lines are retained for
 *   rendering, dropped from the oldest end, so a chatty script cannot grow the
 *   DOM without limit while the backend ring keeps 2,000 per session.
 * - **An empty filter shows everything.** A filter with no level and no keyword
 *   is "no restriction", which is what makes the default state cheap.
 */

import type { LogLevel, LogStream, SessionLogEntry } from "../ipc/types";

/** Lines rendered per tab; the backend keeps 2,000 per session. */
export const MAX_VIEW_LINES = 1000;

/** Every level, in severity order as the filter bar renders them. */
export const LOG_LEVELS: readonly LogLevel[] = ["debug", "info", "warn", "error"];

/** Every stream, in the order a tab reports them. */
export const LOG_STREAMS: readonly LogStream[] = ["stdout", "stderr", "system"];

/** What a filter must know about a line; satisfied by both line kinds. */
export interface FilterableLine {
  level: LogLevel;
  stream: LogStream;
  message: string;
  /** Application lines carry a producer tag; session lines do not. */
  source?: string;
}

/** One line as the terminal renders and copies it. */
export interface ViewLine extends FilterableLine {
  /** Stable identity: `sessionId:sequence`, or the workbench line id. */
  id: string;
  /** RFC 3339, when the producer supplied one. */
  timestamp?: string;
}

/**
 * The visible subset of a tab.
 *
 * `levels` and `streams` are *selected* sets: empty means "every one", so the
 * default filter is the cheapest thing to evaluate and the easiest to reset.
 */
export interface LogFilter {
  levels: readonly LogLevel[];
  streams: readonly LogStream[];
  keyword: string;
}

/** The default filter: no level, stream, or keyword restriction. */
export const DEFAULT_LOG_FILTER: LogFilter = { levels: [], streams: [], keyword: "" };

/** True when the filter would hide anything. */
export function isFilterActive(filter: LogFilter): boolean {
  return filter.levels.length > 0 || filter.streams.length > 0 || filter.keyword.trim() !== "";
}

/**
 * Adds or removes one level.
 *
 * Switching the last selected level off returns to the unrestricted filter, not
 * to an empty tab: the bar's chips therefore always describe what is shown.
 */
export function toggleLevel(filter: LogFilter, level: LogLevel): LogFilter {
  const levels = filter.levels.includes(level)
    ? filter.levels.filter((entry) => entry !== level)
    : [...filter.levels, level];

  return { ...filter, levels };
}

/** Adds or removes one stream, with the same "last one off means all" rule. */
export function toggleStream(filter: LogFilter, stream: LogStream): LogFilter {
  const streams = filter.streams.includes(stream)
    ? filter.streams.filter((entry) => entry !== stream)
    : [...filter.streams, stream];

  return { ...filter, streams };
}

/** Replaces the keyword; matching is case-insensitive. */
export function withKeyword(filter: LogFilter, keyword: string): LogFilter {
  return { ...filter, keyword };
}

/** Case-insensitive match over the message and, when present, the source. */
function matchesKeyword(line: FilterableLine, keyword: string): boolean {
  const needle = keyword.trim().toLowerCase();
  if (needle === "") {
    return true;
  }

  if (line.message.toLowerCase().includes(needle)) {
    return true;
  }

  return line.source !== undefined && line.source.toLowerCase().includes(needle);
}

/** True when one line survives the filter. */
export function matchesFilter(line: FilterableLine, filter: LogFilter): boolean {
  if (filter.levels.length > 0 && !filter.levels.includes(line.level)) {
    return false;
  }

  if (filter.streams.length > 0 && !filter.streams.includes(line.stream)) {
    return false;
  }

  return matchesKeyword(line, filter.keyword);
}

/** Every line that survives the filter, in order. */
export function filterLines<T extends FilterableLine>(
  lines: readonly T[],
  filter: LogFilter
): T[] {
  if (!isFilterActive(filter)) {
    return [...lines];
  }

  return lines.filter((line) => matchesFilter(line, filter));
}

/** Keeps the newest `cap` lines; the oldest end is what the user loses. */
export function capLines<T>(lines: readonly T[], cap: number = MAX_VIEW_LINES): T[] {
  if (cap <= 0) {
    return [];
  }

  return lines.length > cap ? lines.slice(lines.length - cap) : [...lines];
}

/** Cap, then filter — the view never filters more lines than it retains. */
export function viewLines<T extends FilterableLine>(
  lines: readonly T[],
  filter: LogFilter,
  cap: number = MAX_VIEW_LINES
): T[] {
  return filterLines(capLines(lines, cap), filter);
}

/**
 * Inserts or replaces one line by `sequence`, keeping the buffer ordered and
 * bounded.
 *
 * `inserted` is `false` when a line already held that sequence was replaced, so
 * a caller counting lines counts each one exactly once — a re-delivered event or
 * a history fetch over live lines must not inflate the count.
 */
export function insertLine<T extends { sequence: number }>(
  lines: readonly T[],
  entry: T,
  cap: number = MAX_VIEW_LINES
): { lines: T[]; inserted: boolean } {
  const at = lines.findIndex((line) => line.sequence === entry.sequence);
  const merged =
    at === -1
      ? insertSorted(lines, entry)
      : lines.map((line, index) => (index === at ? entry : line));

  return { lines: capLines(merged, cap), inserted: at === -1 };
}

/** Ordered insert with the append path kept allocation-light. */
function insertSorted<T extends { sequence: number }>(
  lines: readonly T[],
  entry: T
): T[] {
  const last = lines[lines.length - 1];
  if (last === undefined || last.sequence < entry.sequence) {
    return [...lines, entry];
  }

  const after = lines.findIndex((line) => line.sequence > entry.sequence);
  const at = after === -1 ? lines.length : after;

  return [...lines.slice(0, at), entry, ...lines.slice(at)];
}

/**
 * Merges one session's retained history with the live events already shown.
 *
 * A sequence is one line: the history entry replaces the live copy of the same
 * sequence, because `session_logs` returns the canonical retained line. One
 * `Map` deduplicates both inputs, one sort orders them, and one cap bounds the
 * result — so merging a 2,000-line backend history is O(N log N), not a
 * sequence of array copies.
 */
export function mergeSessionLines(
  history: readonly SessionLogEntry[],
  live: readonly SessionLogEntry[],
  cap: number = MAX_VIEW_LINES
): SessionLogEntry[] {
  const bySequence = new Map<number, SessionLogEntry>();

  for (const entry of live) {
    bySequence.set(entry.sequence, entry);
  }

  // History last, so the retained entry wins a duplicate sequence.
  for (const entry of history) {
    bySequence.set(entry.sequence, entry);
  }

  const merged = [...bySequence.values()].sort((left, right) => left.sequence - right.sequence);

  return capLines(merged, cap);
}

/**
 * `HH:MM:SS.mmm` from an RFC 3339 stamp, or `""` when it cannot be read.
 *
 * Sliced rather than parsed so the terminal never formats in the local zone, and
 * a copy taken from two machines describes the same instant.
 */
export function formatClock(timestamp: string | undefined): string {
  if (timestamp === undefined) {
    return "";
  }

  const match = /T(\d{2}:\d{2}:\d{2})(?:\.(\d+))?/.exec(timestamp);
  if (match === null) {
    return "";
  }

  const fraction = (match[2] ?? "").padEnd(3, "0").slice(0, 3);

  return `${match[1]}.${fraction}`;
}

/**
 * One line as plain text: `12:00:00.000  INFO  stdout  message`.
 *
 * Aligned columns survive a paste into an issue or a chat window, and nothing
 * decorative (badges, colour, markup) leaks into the clipboard. A message keeps
 * its own newlines.
 */
export function formatLineForCopy(line: ViewLine): string {
  const clock = formatClock(line.timestamp);
  // Padded columns keep the level and the stream aligned under a clock that is
  // only present on some rows; `trimEnd` only drops the stream's padding.
  const columns = `${line.level.toUpperCase().padEnd(5)} ${line.stream.padEnd(6)}`.trimEnd();
  const head = clock === "" ? columns : `${clock}  ${columns}`;

  return `${head}  ${line.message}`;
}

/** Every visible line as plain text, one line per row. */
export function formatLinesForCopy(lines: readonly ViewLine[]): string {
  return lines.map(formatLineForCopy).join("\n");
}
