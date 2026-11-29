/**
 * Session tab labels: duration, state, and outcome sentences.
 *
 * Pure functions, tested directly — the drawer renders whatever these return.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  formatDuration,
  sessionIsFinished,
  sessionIsLive,
  sessionOutcome,
  sessionStateLabel,
  sessionTitle
} from "./session-summary.ts";
import type { SessionInfo } from "../ipc/types.ts";

function session(overrides: Partial<SessionInfo> = {}): SessionInfo {
  return {
    sessionId: "s1",
    serial: "SERIAL",
    mode: "attach",
    targetKind: "package",
    target: "com.example.target",
    scriptName: "hook.js",
    state: "running",
    startedAt: "2025-01-01T00:00:00.000Z",
    durationMs: 0,
    logCount: 0,
    ...overrides
  };
}

describe("durations", () => {
  it("reports milliseconds, seconds, and minutes without a locale", () => {
    assert.equal(formatDuration(0), "0ms");
    assert.equal(formatDuration(-5), "0ms");
    assert.equal(formatDuration(Number.NaN), "0ms");
    assert.equal(formatDuration(420), "420ms");
    assert.equal(formatDuration(1234), "1.2s");
    assert.equal(formatDuration(23_400), "23s");
    assert.equal(formatDuration(127_000), "2m 07s");
  });
});

describe("session state", () => {
  it("labels every state", () => {
    assert.equal(sessionStateLabel("starting"), "starting");
    assert.equal(sessionStateLabel("running"), "running");
    assert.equal(sessionStateLabel("stopping"), "stopping");
    assert.equal(sessionStateLabel("exited"), "exited");
    assert.equal(sessionStateLabel("failed"), "failed");
  });

  it("counts a stopping session as live and an exited one as finished", () => {
    assert.equal(sessionIsLive(session({ state: "stopping" })), true);
    assert.equal(sessionIsLive(session({ state: "exited" })), false);
    assert.equal(sessionIsFinished(session({ state: "failed" })), true);
    assert.equal(sessionIsFinished(session({ state: "running" })), false);
  });
});

describe("outcome sentence", () => {
  it("reports the state while a session is live", () => {
    assert.equal(sessionOutcome(session()), "running");
    assert.equal(sessionOutcome(session({ state: "starting" })), "starting");
  });

  it("reports the exit code and duration once it ended", () => {
    const ended = session({
      state: "exited",
      exitCode: 0,
      exitReason: "completed",
      durationMs: 1234
    });

    assert.equal(sessionOutcome(ended), "exit 0 · 1.2s");
  });

  it("falls back to the exit reason when there is no code", () => {
    const stopped = session({ state: "exited", exitReason: "stopped", durationMs: 420 });

    assert.equal(sessionOutcome(stopped), "stopped · 420ms");
  });

  it("uses the state word when neither code nor reason is known", () => {
    assert.equal(sessionOutcome(session({ state: "failed", durationMs: 2000 })), "failed · 2.0s");
  });

  it("names the target, mode, and script in the tooltip", () => {
    assert.equal(sessionTitle(session()), "attach package com.example.target · hook.js");
  });
});
