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
  /** The script line an uncaught exception came from, when Frida reported one. */
  lineNumber?: number;
  /** Binary data carried beside the payload, base64, when the line has any. */
  dataBase64?: string;
  /** What produced the line: `log`, `send`, `error`, `meta`, or `detached`. */
  eventType?: string;
}

/**
 * The visible subset of a tab.
 *
 * `levels` and `streams` are *selected* sets: empty means "every one", so the
 * default filter is the cheapest thing to evaluate and the easiest to reset.
 * `useRegex` and `exclude` are opt-in: an absent or `false` flag keeps the plain
 * case-insensitive substring match, and an empty `exclude` hides nothing.
 */
export interface LogFilter {
  readonly levels: readonly LogLevel[];
  readonly streams: readonly LogStream[];
  readonly keyword: string;
  /** Treat `keyword` and `exclude` as regular expressions, matched case-insensitively. */
  readonly useRegex?: boolean;
  /** Pattern that hides a matching line; empty means nothing is excluded. */
  readonly exclude?: string;
}

/** The default filter: no level, stream, keyword, regex, or exclude restriction. */
export const DEFAULT_LOG_FILTER: LogFilter = {
  levels: [],
  streams: [],
  keyword: "",
  useRegex: false,
  exclude: ""
};

/** True when the filter would hide anything. */
export function isFilterActive(filter: LogFilter): boolean {
  return (
    filter.levels.length > 0 ||
    filter.streams.length > 0 ||
    filter.keyword.trim() !== "" ||
    (filter.exclude ?? "").trim() !== ""
  );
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

/** Replaces the keyword; matching is case-insensitive, or a regex when asked. */
export function withKeyword(filter: LogFilter, keyword: string): LogFilter {
  return { ...filter, keyword };
}

/** Turns the regular-expression matcher on or off, keeping every other axis. */
export function withUseRegex(filter: LogFilter, useRegex: boolean): LogFilter {
  return { ...filter, useRegex };
}

/** Replaces the exclusion pattern; an empty string hides nothing. */
export function withExclude(filter: LogFilter, exclude: string): LogFilter {
  return { ...filter, exclude };
}

/** One predicate over the text a line exposes to a filter. */
type TextMatcher = (text: string) => boolean;

/**
 * The predicate a pattern asks for, or `null` when there is no restriction.
 *
 * A blank pattern is no restriction, and an invalid regular expression is also
 * none: the bar already shows the pattern error, and a filter that threw — or
 * that hid every line — would make the error impossible to see. One compile per
 * pattern, so a 1,000-line view does not compile 1,000 regexes.
 */
function matcherFor(pattern: string, useRegex: boolean): TextMatcher | null {
  const trimmed = pattern.trim();
  if (trimmed === "") {
    return null;
  }

  if (useRegex !== true) {
    const needle = trimmed.toLowerCase();
    return (text) => text.toLowerCase().includes(needle);
  }

  let compiled: RegExp;
  try {
    compiled = new RegExp(trimmed, "i");
  } catch {
    return null;
  }

  return (text) => compiled.test(text);
}

/** The pattern errors the bar badges, or `null` when both patterns compile. */
export function filterPatternError(
  filter: LogFilter
): { keyword?: string; exclude?: string } | null {
  if (filter.useRegex !== true) {
    return null;
  }

  const errors: { keyword?: string; exclude?: string } = {};

  for (const [field, pattern] of [
    ["keyword", filter.keyword],
    ["exclude", filter.exclude ?? ""]
  ] as const) {
    const trimmed = pattern.trim();
    if (trimmed === "") {
      continue;
    }

    try {
      new RegExp(trimmed);
    } catch (error) {
      errors[field] = error instanceof Error ? error.message : "invalid regular expression";
    }
  }

  return errors.keyword === undefined && errors.exclude === undefined ? null : errors;
}

/** True when either pattern matches the message or, when present, the source. */
function matchesEither(line: FilterableLine, matcher: TextMatcher | null): boolean {
  if (matcher === null) {
    return false;
  }

  if (matcher(line.message)) {
    return true;
  }

  return line.source !== undefined && matcher(line.source);
}

/** True when one line survives the filter. */
export function matchesFilter(line: FilterableLine, filter: LogFilter): boolean {
  return matchesWith(
    line,
    filter,
    matcherFor(filter.keyword, filter.useRegex === true),
    matcherFor(filter.exclude ?? "", filter.useRegex === true)
  );
}

/** The level, stream, keyword, and exclusion rules, with the matchers prebuilt. */
function matchesWith(
  line: FilterableLine,
  filter: LogFilter,
  include: TextMatcher | null,
  exclude: TextMatcher | null
): boolean {
  if (filter.levels.length > 0 && !filter.levels.includes(line.level)) {
    return false;
  }

  if (filter.streams.length > 0 && !filter.streams.includes(line.stream)) {
    return false;
  }

  if (include !== null && !matchesEither(line, include)) {
    return false;
  }

  return !matchesEither(line, exclude);
}

/** Every line that survives the filter, in order. */
export function filterLines<T extends FilterableLine>(
  lines: readonly T[],
  filter: LogFilter
): T[] {
  if (!isFilterActive(filter)) {
    return [...lines];
  }

  const useRegex = filter.useRegex === true;
  const include = matcherFor(filter.keyword, useRegex);
  const exclude = matcherFor(filter.exclude ?? "", useRegex);

  return lines.filter((line) => matchesWith(line, filter, include, exclude));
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

/** Bytes rendered per hexdump row; the classic 16-byte split. */
const HEXDUMP_ROW_BYTES = 16;

/** The render budget one payload gets unless a caller asks for another. */
export const HEXDUMP_MAX_BYTES = 4096;

/** The hex column width of a full 16-byte row, trailing separator included. */
const HEXDUMP_HEX_WIDTH = 50;

/**
 * Decodes base64 with `atob`, which exists in every browser and in Node 20+.
 *
 * Returns `null` for anything that is not base64, so a malformed `dataBase64`
 * field renders as "nothing to show" instead of throwing inside a render.
 */
function decodeBase64(base64: string): Uint8Array | null {
  const trimmed = base64.trim();
  if (trimmed === "" || typeof atob !== "function") {
    return null;
  }

  try {
    const binary = atob(trimmed);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index) & 0xff;
    }
    return bytes;
  } catch {
    return null;
  }
}

/** One row: `00000000  48 65 6c 6c 6f 20 57 6f  72 6c 64 21   |Hello World!|`. */
function hexdumpRow(bytes: Uint8Array, offset: number): string {
  const slice = bytes.subarray(offset, offset + HEXDUMP_ROW_BYTES);
  let hex = "";
  let ascii = "";

  for (let index = 0; index < HEXDUMP_ROW_BYTES; index += 1) {
    if (index === HEXDUMP_ROW_BYTES / 2) {
      hex += " ";
    }

    const byte = index < slice.length ? (slice[index] as number) : null;
    if (byte === null) {
      hex += "   ";
      continue;
    }

    hex += `${byte.toString(16).padStart(2, "0")} `;
    ascii += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".";
  }

  return `${offset.toString(16).padStart(8, "0")}  ${hex.padEnd(HEXDUMP_HEX_WIDTH)}|${ascii}|`;
}

/**
 * Renders base64 bytes as classic 16-byte hexdump rows.
 *
 * `totalBytes` is the whole decoded length, so a truncated render still says how
 * much data the line carries; `truncated` is true exactly then. Invalid base64 is
 * not an error state: the caller gets no rows.
 */
export function formatHexdump(
  base64: string,
  maxBytes = HEXDUMP_MAX_BYTES
): { rows: string[]; totalBytes: number; truncated: boolean } {
  const bytes = decodeBase64(base64);
  if (bytes === null) {
    return { rows: [], totalBytes: 0, truncated: false };
  }

  const limit = Number.isFinite(maxBytes) ? Math.max(0, Math.floor(maxBytes)) : 0;
  const shown = bytes.subarray(0, limit);
  const rows: string[] = [];

  for (let offset = 0; offset < shown.length; offset += HEXDUMP_ROW_BYTES) {
    rows.push(hexdumpRow(shown, offset));
  }

  return { rows, totalBytes: bytes.length, truncated: shown.length < bytes.length };
}

/**
 * The 1-based script line a Frida, V8, or QuickJS error string names.
 *
 * The three shapes those runtimes use are `line 42`, `script.js:42`, and
 * `script.js:42:10`. A zero or negative number is not a line anyone can jump to,
 * so it keeps searching and then answers `null`.
 */
export function extractErrorLineNumber(message: string): number | null {
  if (message === "") {
    return null;
  }

  const patterns: readonly RegExp[] = [/\bline\s+(\d+)\b/i, /:(\d+):\d+/, /:(\d+)\b/];

  for (const pattern of patterns) {
    const match = pattern.exec(message);
    if (match === null) {
      continue;
    }

    const parsed = Number.parseInt(match[1] ?? "", 10);
    if (Number.isInteger(parsed) && parsed > 0) {
      return parsed;
    }
  }

  return null;
}
