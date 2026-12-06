/**
 * The live-script console's grammar: call vs eval, argument lists, and history.
 *
 * Pure functions with no Vue and no IPC, so the two things a user can get wrong —
 * a malformed argument list and a history walk that loses the line being typed —
 * are pinned here instead of in a keyboard handler.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  formatReplValue,
  parseReplCommand,
  recallReplHistory
} from "./repl-input.ts";

describe("parseReplCommand", () => {
  it("reads rpc.<name>(...) in either mode", () => {
    assert.deepEqual(parseReplCommand("rpc.ping()", "eval"), {
      kind: "call",
      method: "ping",
      args: []
    });
    assert.deepEqual(parseReplCommand("rpc.ping(1, \"a\")", "eval"), {
      kind: "call",
      method: "ping",
      args: [1, "a"]
    });
    assert.deepEqual(parseReplCommand(" rpc.ping() ", "rpc"), {
      kind: "call",
      method: "ping",
      args: []
    });
  });

  it("passes an array written as one argument through as one argument", () => {
    assert.deepEqual(parseReplCommand("rpc.sum([1, 2])", "eval"), {
      kind: "call",
      method: "sum",
      args: [[1, 2]]
    });
  });

  it("reads the short form in RPC mode only", () => {
    assert.deepEqual(parseReplCommand("ping [1, 2]", "rpc"), {
      kind: "call",
      method: "ping",
      args: [1, 2]
    });
    assert.deepEqual(parseReplCommand("ping", "rpc"), { kind: "call", method: "ping", args: [] });

    // The same text is a JavaScript expression in Eval mode, not a call.
    assert.deepEqual(parseReplCommand("ping [1, 2]", "eval"), {
      kind: "eval",
      code: "ping [1, 2]"
    });
  });

  it("evaluates everything else", () => {
    assert.deepEqual(parseReplCommand("Java.available", "eval"), {
      kind: "eval",
      code: "Java.available"
    });
    assert.deepEqual(parseReplCommand("1 + 1", "eval"), { kind: "eval", code: "1 + 1" });
  });

  it("rejects a malformed argument list and an empty line", () => {
    assert.deepEqual(parseReplCommand("rpc.ping(1,)", "eval"), { kind: "invalid" });
    assert.deepEqual(parseReplCommand("ping [1,", "rpc"), { kind: "invalid" });
    assert.deepEqual(parseReplCommand("ping (1)", "rpc"), { kind: "invalid" });
    assert.deepEqual(parseReplCommand("", "eval"), { kind: "invalid" });
    assert.deepEqual(parseReplCommand("   ", "rpc"), { kind: "invalid" });
  });
});

describe("formatReplValue", () => {
  it("prints a string verbatim and the rest as indented JSON", () => {
    assert.equal(formatReplValue("already text"), "already text");
    assert.equal(formatReplValue({ a: 1 }), '{\n  "a": 1\n}');
    assert.equal(formatReplValue([1, 2]), "[\n  1,\n  2\n]");
    assert.equal(formatReplValue(null), "null");
    assert.equal(formatReplValue(undefined), "undefined");
    assert.equal(formatReplValue(42), "42");
  });

  it("survives a value JSON cannot serialise", () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    assert.equal(typeof formatReplValue(circular), "string");
  });
});

describe("recallReplHistory", () => {
  const history = ["first", "second", "third"];

  it("enters at the newest line and walks back", () => {
    assert.deepEqual(recallReplHistory(history, null, -1), { input: "third", cursor: 2 });
    assert.deepEqual(recallReplHistory(history, 2, -1), { input: "second", cursor: 1 });
    assert.deepEqual(recallReplHistory(history, 0, -1), { input: "first", cursor: 0 });
  });

  it("walks forward and returns to an empty prompt past the newest line", () => {
    assert.deepEqual(recallReplHistory(history, 1, 1), { input: "third", cursor: 2 });
    assert.deepEqual(recallReplHistory(history, 2, 1), { input: "", cursor: null });
  });

  it("changes nothing for an empty history or a forward press while typing", () => {
    assert.equal(recallReplHistory([], null, -1), null);
    assert.equal(recallReplHistory(history, null, 1), null);
  });
});
