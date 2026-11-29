/**
 * Choosing the diagnosis the recovery bar shows: newest wins, one source or two.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { newestFinding, type TimedFinding } from "./finding.ts";
import type { DiagnosticFinding } from "../ipc/types.ts";

function finding(code: DiagnosticFinding["code"], title: string): DiagnosticFinding {
  return {
    code,
    title,
    reason: "because",
    action: "do this",
    recovery: { kind: "retry", label: "Retry", target: null },
    recoverable: true
  };
}

function timed(code: DiagnosticFinding["code"], at: string | null): TimedFinding {
  return { finding: finding(code, code), at };
}

describe("newest finding", () => {
  it("is null when neither source has one", () => {
    assert.equal(newestFinding([null, null]), null);
    assert.equal(newestFinding([]), null);
  });

  it("returns the only source that has one", () => {
    assert.equal(newestFinding([null, timed("spawn-timeout", "2025-01-01T00:00:02.000Z")])?.code, "spawn-timeout");
    assert.equal(newestFinding([timed("port-busy", null), null])?.code, "port-busy");
  });

  it("prefers the later stamp", () => {
    const older = timed("port-busy", "2025-01-01T00:00:01.000Z");
    const newer = timed("script-error", "2025-01-01T00:00:05.000Z");

    assert.equal(newestFinding([older, newer])?.code, "script-error");
    assert.equal(newestFinding([newer, older])?.code, "script-error");
  });

  it("treats an unstamped finding as older than a stamped one", () => {
    const unstamped = timed("port-busy", null);
    const stamped = timed("gadget-required", "2025-01-01T00:00:00.000Z");

    assert.equal(newestFinding([unstamped, stamped])?.code, "gadget-required");
  });

  it("keeps the first candidate on an exact tie", () => {
    const first = timed("port-busy", "2025-01-01T00:00:00.000Z");
    const second = timed("script-error", "2025-01-01T00:00:00.000Z");

    assert.equal(newestFinding([first, second])?.code, "port-busy");
  });
});
