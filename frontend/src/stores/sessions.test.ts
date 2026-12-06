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
  DiagnosticFinding,
  LogExportOutcome,
  SessionInfo,
  SessionLogEntry,
  SessionLogEvent,
  SessionRestartRequest,
  SessionUpdatedEvent
} from "../ipc/types.ts";

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  sessionList: async (): Promise<SessionInfo[]> => [],
  sessionLogs: async (_request: { sessionId: string; afterSeq?: number | null }): Promise<
    SessionLogEntry[]
  > => [],
  classify: async (_request: { message: string; source?: string }): Promise<DiagnosticFinding | null> =>
    null,
  sessionStart: async (_request: unknown): Promise<SessionInfo> => {
    throw new Error("sessionStart was not stubbed");
  },
  sessionStop: async (_request: { sessionId: string }): Promise<SessionInfo> => {
    throw new Error("sessionStop was not stubbed");
  },
  sessionRestart: async (_request: SessionRestartRequest): Promise<SessionInfo> => {
    throw new Error("sessionRestart was not stubbed");
  },
  restarts: [] as SessionRestartRequest[],
  rpc: async (_request: { method: string; args?: unknown[] }): Promise<unknown> => {
    throw new Error("sessionCallRpc was not stubbed");
  },
  evalCode: async (_request: { code: string }): Promise<unknown> => {
    throw new Error("sessionEval was not stubbed");
  },
  exports: async (_request: { sessionId: string }): Promise<string[]> => [],
  exportLogs: async (_request: {
    sessionId: string;
    destination?: string;
  }): Promise<LogExportOutcome> => {
    throw new Error("sessionExportLogs was not stubbed");
  }
};

mock.module("../ipc/client.ts", {
  namedExports: {
    sessionList: () => transport.sessionList(),
    sessionLogs: (request: { sessionId: string; afterSeq?: number | null }) =>
      transport.sessionLogs(request),
    sessionStart: (request: unknown) => transport.sessionStart(request),
    sessionStop: (request: { sessionId: string }) => transport.sessionStop(request),
    sessionRestart: (request: SessionRestartRequest) => {
      transport.restarts.push(request);
      return transport.sessionRestart(request);
    },
    sessionCallRpc: (request: { method: string; args?: unknown[] }) => transport.rpc(request),
    sessionEval: (request: { code: string }) => transport.evalCode(request),
    sessionRpcExports: (request: { sessionId: string }) => transport.exports(request),
    sessionExportLogs: (request: { sessionId: string; destination?: string }) =>
      transport.exportLogs(request),
    diagnosticsClassify: (request: { message: string; source?: string }) =>
      transport.classify(request)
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

const FINDING: DiagnosticFinding = {
  code: "spawn-timeout",
  title: "Spawn timed out",
  reason: "The target did not report a pid in time.",
  action: "Attach to the running process instead.",
  recovery: { kind: "attach_instead", label: "Attach instead", target: null },
  recoverable: true
};

/** Lets the microtask queue and any pending `setTimeout(0)` callbacks run. */
function tick(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let settle: ((value: T) => void) | null = null;
  const promise = new Promise<T>((resolve) => {
    settle = resolve;
  });

  return { promise, resolve: (value: T) => (settle as unknown as (v: T) => void)(value) };
}

const OTHER_FINDING: DiagnosticFinding = {
  code: "script-error",
  title: "The script threw",
  reason: "A Java exception escaped the injected script.",
  action: "Fix the script and inject again.",
  recovery: { kind: "review_script", label: "Review script", target: null },
  recoverable: true
};

/** A stderr line, the shape Frida reports a failure signature on. */
function stderrLine(
  sequence: number,
  message: string,
  at = AT,
  level: SessionLogEvent["level"] = "error"
): SessionLogEvent {
  return { ...line("s1", sequence, message), at, level, stream: "stderr" };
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
  transport.classify = async () => null;
  transport.restarts = [];
  transport.exports = async () => [];
  transport.sessionRestart = async (request) => info(`restarted-${request.sessionId}`);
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

describe("tab selection", () => {
  it("hydrates a tab's history once, without duplicating a live line", async () => {
    store.applySessionUpdated(updated("s1"));
    store.appendSessionLog(line("s1", 2));

    let fetches = 0;
    transport.sessionLogs = async () => {
      fetches += 1;
      return [entry("s1", 1), entry("s1", 2), entry("s1", 3)];
    };

    await store.selectSession("s1");

    assert.deepEqual(sequencesOf("s1"), [1, 2, 3]);
    assert.equal(store.sessionActiveId.value, "s1");

    // Selecting the same tab again must not refetch, because a fetch is a
    // round trip and the live stream already covers new lines.
    await store.selectSession("s1");
    assert.equal(fetches, 1);
  });

  it("leaves a tab unhydrated when the history fetch failed, so it retries", async () => {
    store.applySessionUpdated(updated("s1"));

    let fetches = 0;
    transport.sessionLogs = async () => {
      fetches += 1;
      if (fetches === 1) {
        throw new Error("the engine is not answering");
      }
      return [entry("s1", 1)];
    };

    await store.selectSession("s1");
    assert.deepEqual(sequencesOf("s1"), []);

    await store.selectSession("s1");
    assert.equal(fetches, 2);
    assert.deepEqual(sequencesOf("s1"), [1]);
  });

  it("selects the system tab with a null id", async () => {
    store.applySessionUpdated(updated("s1"));

    await store.selectSession(null);

    assert.equal(store.sessionActiveId.value, null);
  });
});

describe("tab lifecycle actions", () => {
  it("refuses to remove a live session, and says so", () => {
    store.applySessionUpdated(updated("s1"));

    assert.equal(store.dismissSession("s1"), false);
    assert.equal(store.sessionListState.value.length, 1);
  });

  it("removes a finished tab, its buffer, and moves the selection on", () => {
    store.applySessionUpdated(updated("s1"));
    store.applySessionUpdated({ ...updated("s2"), state: "exited", exitReason: "completed" });
    store.appendSessionLog(line("s2", 1));

    assert.equal(store.dismissSession("s2"), true);

    assert.deepEqual(
      store.sessionListState.value.map((item) => item.sessionId),
      ["s1"]
    );
    assert.deepEqual(store.sessionLogsFor("s2"), []);
    assert.notEqual(store.sessionActiveId.value, "s2");
  });

  it("removing an unknown tab is a no-op", () => {
    assert.equal(store.dismissSession("ghost"), false);
  });

  it("clears one tab's lines without touching the others", () => {
    store.applySessionUpdated(updated("s1"));
    store.applySessionUpdated(updated("s2"));
    store.appendSessionLog(line("s1", 1));
    store.appendSessionLog(line("s2", 1));

    store.clearSessionLogs("s1");

    assert.deepEqual(store.sessionLogsFor("s1"), []);
    assert.equal(store.sessionLogsFor("s2").length, 1);
    assert.equal(store.sessionListState.value.length, 2);
  });
});

describe("failure classification", () => {
  it("keeps the finding a failed session classified to", async () => {
    transport.classify = async () => FINDING;

    store.applySessionUpdated({
      ...updated("s1"),
      state: "failed",
      error: "Failed to spawn: timeout"
    });

    await tick();

    assert.equal(store.sessionFinding.value?.finding.code, "spawn-timeout");
    assert.equal(store.sessionFinding.value?.at, AT);
  });

  it("shows no bar when the classifier has no answer", async () => {
    store.applySessionUpdated({ ...updated("s1"), state: "failed", error: "unknown boom" });

    await tick();

    assert.equal(store.sessionFinding.value, null);
  });

  it("survives a classifier that throws", async () => {
    transport.classify = async () => {
      throw new Error("classifier unavailable");
    };

    store.applySessionUpdated({ ...updated("s1"), state: "failed", error: "boom" });

    await tick();

    assert.equal(store.sessionFinding.value, null);
    assert.equal(store.sessionError.value, null);
  });

  it("forgets the finding on a teardown", () => {
    store.clearSessions();

    assert.equal(store.sessionFinding.value, null);
  });

  it("classifies an error line, which is where the signature actually arrives", async () => {
    transport.classify = async () => FINDING;

    store.appendSessionLog({ ...line("s1", 1, "Error: cannot attach"), level: "error", stream: "stdout" });

    await tick();

    assert.equal(store.sessionFinding.value?.finding.code, "spawn-timeout");
  });

  it("classifies a stderr line", async () => {
    let seen: string | null = null;
    transport.classify = async (request) => {
      seen = request.message;
      return FINDING;
    };

    store.appendSessionLog(stderrLine(1, "Failed to spawn: timeout"));

    await tick();

    assert.equal(seen, "Failed to spawn: timeout");
    assert.equal(store.sessionFinding.value?.at, AT);
  });

  it("skips a blank line and a plain stdout line", async () => {
    let calls = 0;
    transport.classify = async () => {
      calls += 1;
      return FINDING;
    };

    store.appendSessionLog(stderrLine(1, "   "));
    store.appendSessionLog(line("s1", 2, "ordinary output"));

    await tick();

    assert.equal(calls, 0);
    assert.equal(store.sessionFinding.value, null);
  });

  it("ignores a re-delivered line, so the classifier is asked once", async () => {
    let calls = 0;
    transport.classify = async () => {
      calls += 1;
      return FINDING;
    };

    store.appendSessionLog(stderrLine(1, "port already in use"));
    store.appendSessionLog(stderrLine(1, "port already in use"));

    await tick();

    assert.equal(calls, 1);
  });

  it("keeps the newer diagnosis when its answer resolves first", async () => {
    const newer = deferred<DiagnosticFinding | null>();
    const older = deferred<DiagnosticFinding | null>();
    const answers = [newer.promise, older.promise];
    let call = 0;
    transport.classify = () => answers[call++] ?? Promise.resolve(null);

    store.appendSessionLog(stderrLine(2, "newer failure", "2025-01-01T00:00:05.000Z"));
    store.appendSessionLog(stderrLine(1, "older failure", "2025-01-01T00:00:01.000Z"));

    newer.resolve(FINDING);
    await tick();
    older.resolve(OTHER_FINDING);
    await tick();

    assert.equal(store.sessionFinding.value?.at, "2025-01-01T00:00:05.000Z");
    assert.equal(store.sessionFinding.value?.finding.code, "spawn-timeout");
  });

  it("lets a newer diagnosis replace an older one that resolved first", async () => {
    const older = deferred<DiagnosticFinding | null>();
    const newer = deferred<DiagnosticFinding | null>();
    const answers = [older.promise, newer.promise];
    let call = 0;
    transport.classify = () => answers[call++] ?? Promise.resolve(null);

    store.appendSessionLog(stderrLine(1, "older failure", "2025-01-01T00:00:01.000Z"));
    store.appendSessionLog(stderrLine(2, "newer failure", "2025-01-01T00:00:05.000Z"));

    older.resolve(OTHER_FINDING);
    await tick();
    newer.resolve(FINDING);
    await tick();

    assert.equal(store.sessionFinding.value?.finding.code, "spawn-timeout");
  });

  it("drops an answer that resolves after a teardown", async () => {
    const answer = deferred<DiagnosticFinding | null>();
    transport.classify = () => answer.promise;

    store.appendSessionLog(stderrLine(1, "late failure"));
    store.clearSessions();
    answer.resolve(FINDING);
    await tick();

    assert.equal(store.sessionFinding.value, null);
  });
});

describe("history races", () => {
  it("drops history that arrives after the tab was dismissed", async () => {
    store.applySessionUpdated({ ...updated("s1"), state: "exited", exitReason: "completed" });
    const answer = deferred<SessionLogEntry[]>();
    transport.sessionLogs = () => answer.promise;

    const selecting = store.selectSession("s1");
    assert.equal(store.dismissSession("s1"), true);
    answer.resolve([entry("s1", 1)]);
    await selecting;

    assert.deepEqual(store.sessionLogsFor("s1"), []);
    assert.equal(
      store.sessionListState.value.some((item) => item.sessionId === "s1"),
      false
    );
  });

  it("drops history that arrives after the buffer was cleared, and refetches", async () => {
    store.applySessionUpdated(updated("s1"));
    const answer = deferred<SessionLogEntry[]>();
    transport.sessionLogs = () => answer.promise;

    const selecting = store.selectSession("s1");
    store.clearSessionLogs("s1");
    answer.resolve([entry("s1", 1)]);
    await selecting;

    assert.deepEqual(store.sessionLogsFor("s1"), []);

    let refetches = 0;
    transport.sessionLogs = async () => {
      refetches += 1;
      return [entry("s1", 1)];
    };
    await store.selectSession("s1");

    assert.equal(refetches, 1);
    assert.deepEqual(sequencesOf("s1"), [1]);
  });

  it("drops history that arrives after a teardown", async () => {
    store.applySessionUpdated(updated("s1"));
    const answer = deferred<SessionLogEntry[]>();
    transport.sessionLogs = () => answer.promise;

    const selecting = store.selectSession("s1");
    store.clearSessions();
    answer.resolve([entry("s1", 1)]);
    await selecting;

    assert.deepEqual(store.sessionLogsFor("s1"), []);
  });
});

describe("reconnect", () => {
  it("re-reads the history of the tab on screen", async () => {
    transport.sessionList = async () => [info("s1"), info("s2")];
    let fetches = 0;
    transport.sessionLogs = async (request) => {
      fetches += 1;
      return [entry(request.sessionId, 1)];
    };

    await store.refreshSessions();

    assert.equal(store.sessionActiveId.value, "s1");
    assert.equal(fetches, 1);
    assert.deepEqual(sequencesOf("s1"), [1]);
  });

  it("does nothing when the list cannot be read", async () => {
    store.applySessionUpdated(updated("s1"));
    transport.sessionList = async () => {
      throw new Error("ipc transport is down");
    };

    await store.refreshSessions();

    assert.deepEqual(
      store.sessionListState.value.map((item) => item.sessionId),
      ["s1"]
    );
    assert.notEqual(store.sessionError.value, null);
  });
});

describe("structured line detail", () => {
  it("keeps the event type, the base64 payload, and the script line", () => {
    store.applySessionUpdated(updated("s1"));

    store.appendSessionLog({
      ...line("s1", 1, "TypeError: boom"),
      level: "error",
      eventType: "error",
      dataBase64: "SGVsbG8=",
      lineNumber: 42
    });

    const [stored] = store.sessionLogsFor("s1");

    assert.equal(stored?.eventType, "error");
    assert.equal(stored?.dataBase64, "SGVsbG8=");
    assert.equal(stored?.lineNumber, 42);
  });

  it("omits the fields a plain line does not carry", () => {
    store.applySessionUpdated(updated("s1"));
    store.appendSessionLog(line("s1", 1));

    const [stored] = store.sessionLogsFor("s1");

    assert.equal("eventType" in (stored ?? {}), false);
    assert.equal("dataBase64" in (stored ?? {}), false);
    assert.equal("lineNumber" in (stored ?? {}), false);
  });
});

describe("restart overrides", () => {
  it("keeps the bare call unchanged", async () => {
    store.applySessionUpdated(updated("s1"));

    const restarted = await store.restartSession("s1");

    assert.deepEqual(transport.restarts, [{ sessionId: "s1" }]);
    assert.equal(restarted?.sessionId, "restarted-s1");
    assert.equal(store.sessionActiveId.value, "restarted-s1");
  });

  it("forwards the current document, values, and flags", async () => {
    store.applySessionUpdated(updated("s1"));

    await store.restartSession("s1", {
      scriptSource: "console.log(2);",
      scriptName: "again.js",
      values: { targetClass: "com.example.B" },
      extraArgs: ["--runtime=v8"]
    });

    assert.deepEqual(transport.restarts, [
      {
        sessionId: "s1",
        scriptSource: "console.log(2);",
        scriptName: "again.js",
        values: { targetClass: "com.example.B" },
        extraArgs: ["--runtime=v8"]
      }
    ]);
  });
});

describe("live script console", () => {
  it("answers an rpc call with its value", async () => {
    transport.rpc = async (request) => ({ echoed: request.method, args: request.args });

    const outcome = await store.callSessionRpc("s1", "ping", [1, "two"]);

    assert.deepEqual(outcome, {
      ok: true,
      value: { echoed: "ping", args: [1, "two"] }
    });
  });

  it("reports a thrown export as a value, not as a session failure", async () => {
    transport.rpc = async () => {
      throw Object.assign(new Error("the export threw"), {
        code: "internal",
        detail: null,
        recovery: null,
        retryable: false
      });
    };

    const outcome = await store.callSessionRpc("s1", "boom");

    assert.equal(outcome.ok, false);
    assert.match(outcome.ok === false ? outcome.error : "", /the export threw/);
    assert.equal(store.sessionError.value, null);
  });

  it("evaluates code and reports a failure the same way", async () => {
    transport.evalCode = async (request) => request.code.length;
    assert.deepEqual(await store.evalSessionCode("s1", "1 + 1"), { ok: true, value: 5 });

    transport.evalCode = async () => {
      throw new Error("ReferenceError: nope is not defined");
    };
    const failed = await store.evalSessionCode("s1", "nope");

    assert.equal(failed.ok, false);
    assert.match(failed.ok === false ? failed.error : "", /nope is not defined/);
  });

  it("lists the exports, and records the error when the bridge cannot answer", async () => {
    transport.exports = async () => ["ping", "version"];
    assert.deepEqual(await store.fetchSessionRpcExports("s1"), ["ping", "version"]);

    transport.exports = async () => {
      throw new Error("this session runs on the CLI runner");
    };
    assert.deepEqual(await store.fetchSessionRpcExports("s1"), []);
    assert.match(store.sessionError.value?.message ?? "", /CLI runner/);
  });
});

describe("log export", () => {
  it("reports the written file through the terminal's note sink", async () => {
    const notes: string[] = [];
    store.setSessionNoteSink((message) => notes.push(message));
    transport.exportLogs = async () => ({ path: "D:/logs/s1.log", lines: 12, bytes: 345 });

    const outcome = await store.exportSessionLogs("s1", " D:/logs/s1.log ");

    assert.deepEqual(outcome, { path: "D:/logs/s1.log", lines: 12, bytes: 345 });
    assert.match(notes.join("\n"), /12 line\(s\)/);
    assert.match(notes.join("\n"), /345 B/);
    assert.match(notes.join("\n"), /D:\/logs\/s1\.log/);
    store.setSessionNoteSink(null);
  });

  it("lets the backend pick the file when no destination was typed", async () => {
    const seen: { destination?: string }[] = [];
    transport.exportLogs = async (request) => {
      seen.push(request);
      return { path: "<AppData>/logs/s1.log", lines: 1, bytes: 10 };
    };

    await store.exportSessionLogs("s1", "   ");

    assert.deepEqual(seen, [{ sessionId: "s1" }]);
  });

  it("records a failed export and answers null", async () => {
    const notes: string[] = [];
    store.setSessionNoteSink((message) => notes.push(message));
    transport.exportLogs = async () => {
      throw new Error("the destination is not writable");
    };

    assert.equal(await store.exportSessionLogs("s1", "D:/logs/s1.log"), null);
    assert.match(notes.join("\n"), /not writable/);
    store.setSessionNoteSink(null);
  });
});
