/**
 * Terminal view rules: level/stream/keyword filtering, the sequence merge
 * between history and live events, the 1,000-line cap, and copy text.
 *
 * Pure functions tested directly — no Vue, no IPC, no DOM.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  DEFAULT_LOG_FILTER,
  MAX_VIEW_LINES,
  capLines,
  extractErrorLineNumber,
  filterLines,
  filterPatternError,
  formatClock,
  formatHexdump,
  formatLineForCopy,
  formatLinesForCopy,
  insertLine,
  isFilterActive,
  matchesFilter,
  mergeSessionLines,
  toggleLevel,
  toggleStream,
  viewLines,
  withExclude,
  withKeyword,
  withUseRegex,
  type ViewLine
} from "./log-filter.ts";
import type { SessionLogEntry } from "../ipc/types.ts";

function line(
  message: string,
  level: ViewLine["level"] = "info",
  stream: ViewLine["stream"] = "stdout",
  source?: string
): ViewLine {
  return { id: message, level, stream, message, ...(source === undefined ? {} : { source }) };
}

function entry(sequence: number, message = `line ${sequence}`): SessionLogEntry {
  return {
    sessionId: "s1",
    sequence,
    timestamp: "2025-01-01T12:00:00.000Z",
    stream: "stdout",
    level: "info",
    message
  };
}

describe("filter state", () => {
  it("treats an empty filter as no restriction", () => {
    assert.equal(isFilterActive(DEFAULT_LOG_FILTER), false);
    assert.equal(isFilterActive({ levels: ["error"], streams: [], keyword: "" }), true);
    assert.equal(isFilterActive({ levels: [], streams: [], keyword: "  " }), false);
  });

  it("toggles levels and returns to the unrestricted filter when the last goes", () => {
    const one = toggleLevel(DEFAULT_LOG_FILTER, "error");
    assert.deepEqual(one.levels, ["error"]);

    const two = toggleLevel(one, "warn");
    assert.deepEqual(two.levels, ["error", "warn"]);

    assert.deepEqual(toggleLevel(two, "error").levels, ["warn"]);
    assert.deepEqual(toggleLevel(toggleLevel(two, "error"), "warn").levels, []);
  });

  it("toggles streams the same way", () => {
    const one = toggleStream(DEFAULT_LOG_FILTER, "stderr");
    assert.deepEqual(one.streams, ["stderr"]);
    assert.deepEqual(toggleStream(one, "stderr").streams, []);
  });

  it("keeps the other axes when one changes", () => {
    const filtered = withKeyword(toggleLevel(DEFAULT_LOG_FILTER, "info"), "dex");

    assert.deepEqual(filtered, {
      levels: ["info"],
      streams: [],
      keyword: "dex",
      useRegex: false,
      exclude: ""
    });
  });

  it("carries the regex flag and the exclusion pattern without dropping the rest", () => {
    const filtered = withExclude(withUseRegex(withKeyword(DEFAULT_LOG_FILTER, "dex"), true), "ok");

    assert.equal(filtered.useRegex, true);
    assert.equal(filtered.exclude, "ok");
    assert.equal(filtered.keyword, "dex");
    assert.equal(filtered.levels.length, 0);
  });

  it("treats a non-empty exclusion as an active filter", () => {
    assert.equal(isFilterActive(withExclude(DEFAULT_LOG_FILTER, "noise")), true);
    assert.equal(isFilterActive(withExclude(DEFAULT_LOG_FILTER, "   ")), false);
  });
});

describe("matching", () => {
  const lines = [
    line("injected script", "info", "system", "run"),
    line("ClassNotFoundError: com.example", "error", "stderr", "frida"),
    line("warn: slow upload", "warn", "stdout")
  ];

  it("shows everything for the default filter", () => {
    assert.deepEqual(filterLines(lines, DEFAULT_LOG_FILTER), lines);
  });

  it("filters by level", () => {
    const filter = toggleLevel(DEFAULT_LOG_FILTER, "error");

    assert.deepEqual(
      filterLines(lines, filter).map((row) => row.message),
      ["ClassNotFoundError: com.example"]
    );
  });

  it("filters by stream", () => {
    const filter = toggleStream(DEFAULT_LOG_FILTER, "system");

    assert.deepEqual(
      filterLines(lines, filter).map((row) => row.message),
      ["injected script"]
    );
  });

  it("matches the keyword case-insensitively in the message and the source", () => {
    assert.deepEqual(
      filterLines(lines, withKeyword(DEFAULT_LOG_FILTER, "CLASSNOTFOUND")).map((row) => row.level),
      ["error"]
    );
    assert.deepEqual(
      filterLines(lines, withKeyword(DEFAULT_LOG_FILTER, "frida")).map((row) => row.message),
      ["ClassNotFoundError: com.example"]
    );
  });

  it("combines level and keyword with AND", () => {
    const filter = withKeyword(toggleLevel(DEFAULT_LOG_FILTER, "warn"), "slow");

    assert.deepEqual(
      filterLines(lines, filter).map((row) => row.message),
      ["warn: slow upload"]
    );
    assert.equal(matchesFilter(lines[0] as ViewLine, filter), false);
  });

  it("never mutates the input", () => {
    const before = [...lines];
    filterLines(lines, { levels: ["error"], streams: [], keyword: "x" });

    assert.deepEqual(lines, before);
  });
});

describe("retention cap", () => {
  it("keeps the newest lines and drops the oldest", () => {
    const lines = Array.from({ length: MAX_VIEW_LINES + 3 }, (_, index) => index);

    const capped = capLines(lines);

    assert.equal(capped.length, MAX_VIEW_LINES);
    assert.equal(capped[0], 3);
    assert.equal(capped[capped.length - 1], MAX_VIEW_LINES + 2);
  });

  it("caps before filtering, so the view never holds more than the cap", () => {
    const rows = Array.from({ length: MAX_VIEW_LINES + 10 }, (_, index) =>
      line(`row ${index}`, index === 0 ? "error" : "info")
    );

    const view = viewLines(rows, toggleLevel(DEFAULT_LOG_FILTER, "error"));

    // The only error line is the oldest, so the cap dropped it before filtering.
    assert.equal(view.length, 0);
  });

  it("returns an empty view for a non-positive cap", () => {
    assert.deepEqual(capLines([1, 2, 3], 0), []);
  });
});

describe("sequence merge", () => {
  it("inserts a late line by sequence, not by arrival", () => {
    let lines: SessionLogEntry[] = [];
    for (const sequence of [5, 2, 9]) {
      lines = insertLine(lines, entry(sequence)).lines;
    }

    assert.deepEqual(
      lines.map((row) => row.sequence),
      [2, 5, 9]
    );
  });

  it("reports a replacement as not inserted", () => {
    const first = insertLine([], entry(1, "first"));
    const second = insertLine(first.lines, entry(1, "again"));

    assert.equal(first.inserted, true);
    assert.equal(second.inserted, false);
    assert.equal(second.lines.length, 1);
    assert.equal(second.lines[0]?.message, "again");
  });

  it("merges history over live lines without duplicating or reordering", () => {
    const live = [entry(3), entry(5)];
    const history = [entry(1), entry(2), entry(3), entry(4)];

    const merged = mergeSessionLines(history, live);

    assert.deepEqual(
      merged.map((row) => row.sequence),
      [1, 2, 3, 4, 5]
    );
  });

  it("lets the retained history entry win a duplicate sequence", () => {
    const merged = mergeSessionLines([entry(1, "history")], [entry(1, "live")]);

    assert.equal(merged.length, 1);
    assert.equal(merged[0]?.message, "history");
  });

  it("merges an out-of-order history in one pass, ordered by sequence", () => {
    const history = Array.from({ length: 100 }, (_, index) =>
      entry(100 - index, `history ${100 - index}`)
    );
    const live = [entry(101), entry(50, "live 50")];

    const merged = mergeSessionLines(history, live);

    assert.equal(merged.length, 101);
    assert.deepEqual(
      merged.map((row) => row.sequence),
      Array.from({ length: 101 }, (_, index) => index + 1)
    );
    // The history entry, not the live copy, is what the tab shows.
    assert.equal(merged[49]?.message, "history 50");
  });

  it("caps a merged buffer to the newest lines", () => {
    const history = Array.from({ length: MAX_VIEW_LINES }, (_, index) => entry(index + 1));
    const merged = mergeSessionLines(history, [entry(MAX_VIEW_LINES + 1)]);

    assert.equal(merged.length, MAX_VIEW_LINES);
    assert.equal(merged[0]?.sequence, 2);
    assert.equal(merged[merged.length - 1]?.sequence, MAX_VIEW_LINES + 1);
  });
});

describe("copy text", () => {
  it("reads the clock from an RFC 3339 stamp, defaulting the fraction", () => {
    assert.equal(formatClock("2025-01-01T12:34:56.789Z"), "12:34:56.789");
    assert.equal(formatClock("2025-01-01T12:34:56Z"), "12:34:56.000");
    assert.equal(formatClock(undefined), "");
    assert.equal(formatClock("not a timestamp"), "");
  });

  it("formats one line with aligned columns and no markup", () => {
    const row: ViewLine = {
      id: "s1:1",
      timestamp: "2025-01-01T12:00:00.000Z",
      level: "warn",
      stream: "stderr",
      message: "gadget required"
    };

    assert.equal(formatLineForCopy(row), "12:00:00.000  WARN  stderr  gadget required");
  });

  it("omits the clock column when the line has no timestamp", () => {
    const row: ViewLine = { id: "a", level: "error", stream: "system", message: "boom" };

    assert.equal(formatLineForCopy(row), "ERROR system  boom");
  });

  it("joins the visible rows one per line and keeps a multi-line message", () => {
    const rows: ViewLine[] = [
      { id: "1", level: "info", stream: "stdout", message: "one" },
      { id: "2", level: "error", stream: "stderr", message: "two\nthree" }
    ];

    assert.equal(formatLinesForCopy(rows), "INFO  stdout  one\nERROR stderr  two\nthree");
  });

  it("is empty for no rows", () => {
    assert.equal(formatLinesForCopy([]), "");
  });
});

describe("regular-expression filtering", () => {
  const rows = [
    line("Java.perform -> com.example.MainActivity", "info", "stdout"),
    line("TypeError: undefined is not a function", "error", "stderr"),
    line("hook installed on 4242", "info", "system", "bridge")
  ];

  it("matches a pattern against the message and the source", () => {
    const filter = withUseRegex(withKeyword(DEFAULT_LOG_FILTER, "^Java\."), true);

    assert.deepEqual(
      filterLines(rows, filter).map((row) => row.message),
      ["Java.perform -> com.example.MainActivity"]
    );
  });

  it("matches case-insensitively, like the substring mode", () => {
    const filter = withUseRegex(withKeyword(DEFAULT_LOG_FILTER, "typeerror"), true);

    assert.equal(filterLines(rows, filter).length, 1);
  });

  it("hides an excluded line but keeps everything else", () => {
    const filter = withExclude(DEFAULT_LOG_FILTER, "4242");

    assert.deepEqual(
      filterLines(rows, filter).map((row) => row.message),
      ["Java.perform -> com.example.MainActivity", "TypeError: undefined is not a function"]
    );
  });

  it("excludes by a pattern in regex mode", () => {
    const filter = withUseRegex(
      withExclude(withKeyword(DEFAULT_LOG_FILTER, "o"), "^hook"),
      true
    );

    assert.deepEqual(
      filterLines(rows, filter).map((row) => row.stream),
      ["stdout", "stderr"]
    );
  });

  it("never throws on an invalid pattern and keeps the view usable", () => {
    const filter = withUseRegex(withKeyword(DEFAULT_LOG_FILTER, "["), true);

    assert.doesNotThrow(() => filterLines(rows, filter));
    assert.equal(filterLines(rows, filter).length, rows.length);

    const bounded = withUseRegex(withKeyword(DEFAULT_LOG_FILTER, "("), true);
    assert.equal(filterPatternError(bounded)?.keyword !== undefined, true);
  });

  it("reports each invalid pattern separately and nothing for valid ones", () => {
    assert.equal(filterPatternError(DEFAULT_LOG_FILTER), null);
    assert.equal(
      filterPatternError(withUseRegex(withKeyword(DEFAULT_LOG_FILTER, "^Java"), true)),
      null
    );

    const both = withUseRegex(
      withExclude(withKeyword(DEFAULT_LOG_FILTER, "["), "a("),
      true
    );
    const errors = filterPatternError(both);

    assert.notEqual(errors?.keyword, undefined);
    assert.notEqual(errors?.exclude, undefined);
  });

  it("ignores pattern errors while the regex toggle is off", () => {
    assert.equal(filterPatternError(withExclude(withKeyword(DEFAULT_LOG_FILTER, "["), "(")), null);
  });
});

describe("hexdump", () => {
  /** Node-free base64: the same subset a browser tab would hand this helper. */
  function toBase64(bytes: Uint8Array): string {
    return btoa(String.fromCharCode(...bytes));
  }

  /** `Hello World!` — 12 printable ASCII bytes. */
  const HELLO = "SGVsbG8gV29ybGQh";

  it("renders classic 16-byte rows with a printable ASCII column", () => {
    const dump = formatHexdump(HELLO);

    assert.equal(dump.totalBytes, 12);
    assert.equal(dump.truncated, false);
    assert.equal(dump.rows.length, 1);
    assert.equal(
      dump.rows[0],
      "00000000  48 65 6c 6c 6f 20 57 6f  72 6c 64 21              |Hello World!|"
    );
  });

  it("splits more than 16 bytes across rows and marks control bytes", () => {
    // Bytes 00 01 ... 1f: all control characters, so the ASCII column is dots.
    const bytes = Uint8Array.from({ length: 20 }, (_, index) => index);
    const dump = formatHexdump(toBase64(bytes));

    assert.equal(dump.totalBytes, 20);
    assert.equal(dump.rows.length, 2);
    assert.match(dump.rows[0] ?? "", /^\w{8} {2}00 01 02 03 04 05 06 07 {2}08 09 0a 0b 0c 0d 0e 0f/);
    assert.ok((dump.rows[0] ?? "").endsWith("|................|"));
    assert.ok((dump.rows[1] ?? "").startsWith("00000010  "));
    assert.ok((dump.rows[1] ?? "").endsWith("|....|"));
  });

  it("bounds the render and reports the whole size", () => {
    const bytes = Uint8Array.from({ length: 64 }, (_, index) => index);
    const dump = formatHexdump(toBase64(bytes), 32);

    assert.equal(dump.totalBytes, 64);
    assert.equal(dump.truncated, true);
    assert.equal(dump.rows.length, 2);
  });

  it("answers empty rows for invalid base64 instead of throwing", () => {
    assert.deepEqual(formatHexdump("not base64!!"), {
      rows: [],
      totalBytes: 0,
      truncated: false
    });
    assert.deepEqual(formatHexdump("   "), { rows: [], totalBytes: 0, truncated: false });
  });
});

describe("error line extraction", () => {
  it("reads the line from the shapes Frida, V8, and QuickJS use", () => {
    assert.equal(extractErrorLineNumber("Error: boom at line 42"), 42);
    assert.equal(extractErrorLineNumber("ReferenceError (line 7)"), 7);
    assert.equal(extractErrorLineNumber("script.js:42"), 42);
    assert.equal(extractErrorLineNumber("script.js:42:10"), 42);
    assert.equal(extractErrorLineNumber(":42:"), 42);
    assert.equal(extractErrorLineNumber("TypeError: x is not a function\n    at script.js:12"), 12);
  });

  it("ignores a zero, a negative, or a message with no line at all", () => {
    assert.equal(extractErrorLineNumber("line 0"), null);
    assert.equal(extractErrorLineNumber("no line number here"), null);
    assert.equal(extractErrorLineNumber(""), null);
    assert.equal(extractErrorLineNumber("port 27042 is busy"), null);
  });
});
