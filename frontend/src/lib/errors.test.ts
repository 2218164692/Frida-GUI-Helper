/**
 * Unit tests for the failure edge: guards, normalisation, and recovery dispatch.
 *
 * Run with `npm --prefix frontend test` (Node 22 native type stripping plus the
 * built-in test runner), so the frontend test suite needs no bundler, no jsdom,
 * and no mocking library.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  MAX_DETAIL_CHARS,
  dispatchRecoveryAction,
  isAppError,
  normalizeError,
  recoveryHandlerKey,
  type RecoveryHandlers
} from "./errors.ts";
import type { AppError, RecoveryAction, RecoveryKind } from "../ipc/types.ts";

const ENVELOPE: AppError = {
  code: "server_not_running",
  message: "frida-server is not running on the device",
  detail: "adb shell pidof frida-server → (empty)",
  recovery: { kind: "start_server", label: "Start frida-server", target: "SERIAL" },
  retryable: true
};

const ALL_KINDS: readonly RecoveryKind[] = [
  "retry",
  "redetect",
  "start_server",
  "fetch_server",
  "attach_instead",
  "open_settings",
  "reset_override",
  "run_preflight",
  "review_script"
];

function actionOf(kind: RecoveryKind): RecoveryAction {
  return { kind, label: kind, target: null };
}

describe("RecoveryHandlers", () => {
  it("accepts exactly the nine handler slots and nothing else", () => {
    // Every documented slot, spelled the way the terminal registers it.
    const handlers: RecoveryHandlers = {
      retry: () => {},
      redetect: () => {},
      startServer: () => {},
      fetchServer: () => {},
      attachInstead: () => {},
      openSettings: () => {},
      resetOverride: () => {},
      runPreflight: () => {},
      reviewScript: () => {}
    };

    assert.deepEqual(Object.keys(handlers).sort(), [
      "attachInstead",
      "fetchServer",
      "openSettings",
      "redetect",
      "resetOverride",
      "retry",
      "reviewScript",
      "runPreflight",
      "startServer"
    ]);
  });

  it("rejects a misspelled handler key at compile time", () => {
    // @ts-expect-error — an open index signature would silently accept this and
    // the recovery click would become `unhandled` at runtime instead of failing
    // the build. The directive is the regression lock for that widening.
    const misspelled: RecoveryHandlers = { getServer: () => {} };

    assert.equal(Object.keys(misspelled).length, 1);
  });
});

describe("isAppError", () => {
  it("accepts a complete envelope", () => {
    assert.equal(isAppError(ENVELOPE), true);
  });

  it("accepts a missing-value envelope (detail and recovery are null, not absent)", () => {
    assert.equal(
      isAppError({ ...ENVELOPE, detail: null, recovery: null, code: "cancelled" }),
      true
    );
  });

  it("rejects non-objects and arrays", () => {
    for (const value of [null, undefined, "boom", 42, true, [], () => {}, new Error("x")]) {
      assert.equal(isAppError(value), false, `accepted ${String(value)}`);
    }
  });

  it("rejects an envelope with an omitted null field", () => {
    const { detail: _detail, ...withoutDetail } = ENVELOPE;
    assert.equal(isAppError(withoutDetail), false);
  });

  it("rejects a code that is not snake_case", () => {
    assert.equal(isAppError({ ...ENVELOPE, code: "ServerNotRunning" }), false);
    assert.equal(isAppError({ ...ENVELOPE, code: "" }), false);
  });

  it("rejects an unknown recovery kind", () => {
    assert.equal(
      isAppError({ ...ENVELOPE, recovery: { kind: "pray", label: "pray", target: null } }),
      false
    );
  });

  it("rejects a recovery action whose target is not a string or null", () => {
    assert.equal(
      isAppError({
        ...ENVELOPE,
        recovery: { kind: "retry", label: "Retry", target: 7 }
      }),
      false
    );
  });
});

describe("normalizeError", () => {
  it("returns a real envelope untouched", () => {
    assert.equal(normalizeError(ENVELOPE), ENVELOPE);
  });

  it("parses an envelope that arrived serialised as a string", () => {
    assert.deepEqual(normalizeError(JSON.stringify(ENVELOPE)), ENVELOPE);
  });

  it("keeps a plain message as internal", () => {
    const error = normalizeError("Command session_start not found");

    assert.equal(error.code, "internal");
    assert.equal(error.message, "Command session_start not found");
    assert.equal(error.detail, null);
    assert.equal(error.recovery, null);
    assert.equal(error.retryable, false);
  });

  it("treats a json string that is not an envelope as a message", () => {
    const error = normalizeError('{"code":"internal"}');

    assert.equal(error.code, "internal");
    assert.equal(error.message, '{"code":"internal"}');
  });

  it("keeps an Error's stack in detail", () => {
    const stack = new Error("transport closed");
    const error = normalizeError(stack);

    assert.equal(error.code, "internal");
    assert.equal(error.message, "transport closed");
    assert.equal(typeof error.detail, "string");
    assert.match(error.detail ?? "", /transport closed/);
  });

  it("names an Error with a blank message by its class", () => {
    class BridgeError extends Error {}

    assert.equal(normalizeError(new BridgeError()).message, "Error");
  });

  it("keeps a partially-shaped rejection's message", () => {
    const error = normalizeError({ message: "host vanished", extra: 1 });

    assert.equal(error.code, "internal");
    assert.equal(error.message, "host vanished");
  });

  it("falls back for values with no useful text", () => {
    for (const value of [undefined, null, 42, true, Symbol("x")]) {
      const error = normalizeError(value);
      assert.equal(error.code, "internal");
      assert.equal(error.retryable, false);
      assert.equal(error.message.length > 0, true);
    }
  });

  it("caps detail at 4 KiB on a character boundary", () => {
    const long = "a".repeat(MAX_DETAIL_CHARS * 2);
    const error = normalizeError(new Error(long));

    assert.equal(error.detail === null, false);
    assert.equal((error.detail ?? "").length <= MAX_DETAIL_CHARS + 1, true);
    assert.equal((error.detail ?? "").endsWith("…"), true);
  });

  it("never leaves a dangling surrogate after truncation", () => {
    const detail = `${"a".repeat(MAX_DETAIL_CHARS - 1)}😀tail`;
    const error = normalizeError(new Error(detail));
    const produced = error.detail ?? "";

    assert.equal(produced.endsWith("\ud83d"), false);
  });
});

describe("recoveryHandlerKey", () => {
  it("returns the literal handler slot, not a widened string", () => {
    // A compile-time lock: the declared type is the nine-slot union, so if it
    // widened to `string` this assignment would not type-check.
    type Slot =
      | "retry"
      | "redetect"
      | "startServer"
      | "fetchServer"
      | "attachInstead"
      | "openSettings"
      | "resetOverride"
      | "runPreflight"
      | "reviewScript";

    const slot: Slot = recoveryHandlerKey("start_server");

    assert.equal(slot, "startServer");
  });

  it("maps every kind to a distinct handler slot", () => {
    const keys = ALL_KINDS.map(recoveryHandlerKey);

    assert.equal(new Set(keys).size, ALL_KINDS.length);
    assert.deepEqual(keys, [
      "retry",
      "redetect",
      "startServer",
      "fetchServer",
      "attachInstead",
      "openSettings",
      "resetOverride",
      "runPreflight",
      "reviewScript"
    ]);
  });
});

describe("dispatchRecoveryAction", () => {
  it("runs the handler the kind names and passes the action through", async () => {
    const seen: RecoveryAction[] = [];
    const handlers: RecoveryHandlers = {
      startServer: (action) => {
        seen.push(action);
      }
    };

    const outcome = await dispatchRecoveryAction(actionOf("start_server"), handlers);

    assert.deepEqual(outcome, { status: "handled", kind: "start_server", label: "start_server" });
    assert.equal(seen.length, 1);
    assert.equal(seen[0]?.kind, "start_server");
  });

  it("awaits an asynchronous handler", async () => {
    let settled = false;
    const handlers: RecoveryHandlers = {
      runPreflight: async () => {
        await new Promise((resolve) => setTimeout(resolve, 1));
        settled = true;
      }
    };

    const outcome = await dispatchRecoveryAction(actionOf("run_preflight"), handlers);

    assert.equal(outcome.status, "handled");
    assert.equal(settled, true);
  });

  it("reports a missing handler instead of faking success", async () => {
    const outcome = await dispatchRecoveryAction(actionOf("fetch_server"), {});

    assert.equal(outcome.status, "unhandled");
    if (outcome.status === "unhandled") {
      assert.equal(outcome.kind, "fetch_server");
      assert.match(outcome.reason, /fetchServer/);
    }
  });

  it("turns a throwing handler into a normalised failure", async () => {
    const handlers: RecoveryHandlers = {
      openSettings: () => {
        throw ENVELOPE;
      }
    };

    const outcome = await dispatchRecoveryAction(actionOf("open_settings"), handlers);

    assert.equal(outcome.status, "failed");
    if (outcome.status === "failed") {
      assert.equal(outcome.error, ENVELOPE);
    }
  });
});
