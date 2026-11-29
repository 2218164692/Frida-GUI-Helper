/**
 * Session store behaviour, tested through its public actions only.
 *
 * The transport is mocked at the `ipc/client` seam so the store's own rules —
 * ordering by `sequence`, merging history with live events, and counting a line
 * once — are exercised without a device or a webview.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type {
  SessionInfo,
  SessionLogEntry,
  SessionLogEvent,
  SessionUpdatedEvent
} from "../ipc/types.ts";

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  sessionList: async (): Promise<SessionInfo[]> => [],
  sessionLogs: async (_request: { sessionId: string; afterSeq?: number | null }): Promise<
    SessionLogEntry[]
  > => [],
  sessionStart: async (_request: unknown): Promise<SessionInfo> => {
    throw new Error("sessionStart was not stubbed");
  },
  sessionStop: async (_request: { sessionId: string }): Promise<SessionInfo> => {
    throw new Error("sessionStop was not stubbed");
  },
  sessionRestart: async (_request: { sessionId: string }): Promise<SessionInfo> => {
    throw new Error("sessionRestart was not stubbed");
  }
};

mock.module("../ipc/client.ts", {
  namedExports: {
    sessionList: () => transport.sessionList(),
    sessionLogs: (request: { sessionId: string; afterSeq?: number | null }) =>
      transport.sessionLogs(request),
    sessionStart: (request: unknown) => transport.sessionStart(request),
    sessionStop: (request: { sessionId: string }) => transport.sessionStop(request),
    sessionRestart: (request: { sessionId: string }) => transport.sessionRestart(request)
  }
});

const store = await import("./sessions.ts");

const AT = "2025-01-01T00:00:00.000Z";

function info(sessionId: string, logCount = 0): SessionInfo {
  return {
    sessionId,
    serial: "SERIAL",
    mode: "attach",
    targetKind: "package",
    target: "com.example.target",
    scriptName: "s.js",
    state: "running",
    startedAt: AT,
    durationMs: 0,
    logCount
  };
}

function updated(sessionId: string, logCount = 0): SessionUpdatedEvent {
  return { ...info(sessionId, logCount), seq: 1, at: AT };
}

function line(sessionId: string, sequence: number, message = `line ${sequence}`): SessionLogEvent {
  return {
    sessionId,
    seq: 100 + sequence,
    at: AT,
    sequence,
    stream: "stdout",
    level: "info",
    message
  };
}

function entry(sessionId: string, sequence: number): SessionLogEntry {
  return {
    sessionId,
    sequence,
    timestamp: AT,
    stream: "stdout",
    level: "info",
    message: `history ${sequence}`
  };
}

function sequencesOf(sessionId: string): number[] {
  return store.sessionLogsFor(sessionId).map((item) => item.sequence);
}

function logCountOf(sessionId: string): number {
  return store.sessionListState.value.find((item) => item.sessionId === sessionId)?.logCount ?? -1;
}

beforeEach(() => {
  store.clearSessions();
  transport.sessionList = async () => [];
  transport.sessionLogs = async () => [];
});

describe("session log ordering", () => {
  it("inserts a late line by its session sequence, not by arrival", () => {
    store.applySessionUpdated(updated("s1"));

    store.appendSessionLog(line("s1", 5));
    store.appendSessionLog(line("s1", 2));
    store.appendSessionLog(line("s1", 9));

    assert.deepEqual(sequencesOf("s1"), [2, 5, 9]);
  });

  it("keeps a monotonic stream in arrival order", () => {
    store.applySessionUpdated(updated("s1"));

    for (const sequence of [1, 2, 3]) {
      store.appendSessionLog(line("s1", sequence));
    }

    assert.deepEqual(sequencesOf("s1"), [1, 2, 3]);
  });

  it("replaces a line that arrives twice at the same sequence", () => {
    store.applySessionUpdated(updated("s1"));

    store.appendSessionLog(line("s1", 4, "first"));
    store.appendSessionLog(line("s1", 4, "again"));

    const lines = store.sessionLogsFor("s1");

    assert.equal(lines.length, 1);
    assert.equal(lines[0]?.message, "again");
  });

  it("merges history with live lines without duplicating or reordering", () => {
    store.applySessionUpdated(updated("s1"));

    // The live event for line 3 arrives before the history fetch returns.
    store.appendSessionLog(line("s1", 3));
    transport.sessionLogs = async () => [entry("s1", 1), entry("s1", 2), entry("s1", 3), entry("s1", 4)];

    return store.loadSessionLogs("s1").then(() => {
      assert.deepEqual(sequencesOf("s1"), [1, 2, 3, 4]);
    });
  });

  it("trims the oldest lines once the buffer is full", () => {
    store.applySessionUpdated(updated("s1"));

    for (let sequence = 1; sequence <= store.MAX_LINES_PER_SESSION + 3; sequence += 1) {
      store.appendSessionLog(line("s1", sequence));
    }

    const sequences = sequencesOf("s1");

    assert.equal(sequences.length, store.MAX_LINES_PER_SESSION);
    assert.equal(sequences[0], 4);
    assert.equal(sequences[sequences.length - 1], store.MAX_LINES_PER_SESSION + 3);
  });
});

describe("session log accounting", () => {
  it("counts a line once even when it is replaced at the same sequence", () => {
    store.applySessionUpdated(updated("s1"));

    store.appendSessionLog(line("s1", 1));
    store.appendSessionLog(line("s1", 1));

    assert.equal(logCountOf("s1"), 1);
  });

  it("counts each newly inserted line", () => {
    store.applySessionUpdated(updated("s1"));

    store.appendSessionLog(line("s1", 1));
    store.appendSessionLog(line("s1", 2));

    assert.equal(logCountOf("s1"), 2);
  });
});

describe("starting a session", () => {
  it("keeps lines that arrived before startSession resolved", async () => {
    let release: ((value: SessionInfo) => void) | null = null;
    transport.sessionStart = () =>
      new Promise<SessionInfo>((resolve) => {
        release = resolve;
      });

    const pending = store.startSession({
      serial: "SERIAL",
      mode: "attach",
      targetKind: "package",
      target: "com.example.target",
      scriptSource: "1"
    });

    // The session id is known to the backend immediately, so its first line can
    // reach the store before the invoking promise settles.
    store.applySessionUpdated(updated("s1"));
    store.appendSessionLog(line("s1", 7));

    assert.notEqual(release, null);
    (release as unknown as (value: SessionInfo) => void)(info("s1"));

    const started = await pending;

    assert.equal(started?.sessionId, "s1");
    assert.deepEqual(sequencesOf("s1"), [7]);
  });
});
