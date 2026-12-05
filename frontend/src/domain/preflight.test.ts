/**
 * Pre-flight presentation: the seven rows always appear in `CheckId::ALL`
 * order, and the header badge never reports a state the report cannot support.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  PREFLIGHT_CHECK_ORDER,
  preflightBadge,
  preflightContextKey,
  preflightPassCount,
  preflightRows
} from "./preflight.ts";
import type { CheckStatus, PreflightCheck, PreflightCheckId, PreflightReport } from "../ipc/types.ts";

function check(
  id: PreflightCheckId,
  status: CheckStatus,
  message = `${id} ${status}`,
  action: string | null = null
): PreflightCheck {
  return { id, label: `Label ${id}`, status, message, action };
}

function report(
  checks: PreflightCheck[],
  overrides: Partial<PreflightReport> = {}
): PreflightReport {
  return {
    ready: false,
    deviceSerial: "SERIAL",
    abi: "arm64-v8a",
    cliVersion: "17.2.17",
    serverVersion: null,
    serverPath: null,
    targetAvailable: true,
    checkedAt: "2025-01-01T00:00:00.000Z",
    checks,
    ...overrides
  };
}

describe("pre-flight rows", () => {
  it("renders every check in CheckId::ALL order even when the report is shuffled", () => {
    const shuffled = [...PREFLIGHT_CHECK_ORDER]
      .reverse()
      .map((id) => check(id, "pass"));

    const rows = preflightRows(report(shuffled));

    assert.deepEqual(
      rows.map((row) => row.id),
      [...PREFLIGHT_CHECK_ORDER]
    );
    assert.equal(rows.length, 7);
  });

  it("keeps a row for a check the report omitted, marked as not reported", () => {
    const rows = preflightRows(report([check("device", "pass")]));
    const abi = rows.find((row) => row.id === "abi");

    assert.ok(abi);
    assert.equal(abi.check, null);
    assert.equal(abi.label, "Device ABI");
    assert.equal(rows.length, 7);
  });

  it("uses the report's own label and keeps the check payload", () => {
    const rows = preflightRows(report([check("root", "fail")]));
    const root = rows.find((row) => row.id === "root");

    assert.equal(root?.label, "Label root");
    assert.equal(root?.check?.status, "fail");
  });

  it("counts passes and survives an absent report", () => {
    assert.equal(preflightRows(null).length, 7);
    assert.ok(preflightRows(null).every((row) => row.check === null));
    assert.equal(preflightPassCount(null), 0);
    assert.equal(
      preflightPassCount(report([check("device", "pass"), check("root", "fail")])),
      1
    );
  });
});

describe("pre-flight context key", () => {
  const base = { serial: "A", mode: "attach" as const, target: { kind: "pid" as const, value: "1" } };

  it("is stable for equivalent requests, including absent optionals", () => {
    assert.equal(preflightContextKey(base), preflightContextKey({ ...base }));
    assert.equal(
      preflightContextKey({ serial: "A" }),
      preflightContextKey({ serial: "A", mode: null, target: null, serverPath: null })
    );
    assert.equal(
      preflightContextKey({ serial: "A", target: { kind: "pid", value: " 1 " } }),
      preflightContextKey({ serial: "A", target: { kind: "pid", value: "1" } })
    );
  });

  it("changes with the device, mode, target kind, target value, and server path", () => {
    const key = preflightContextKey(base);

    assert.notEqual(key, preflightContextKey({ ...base, serial: "B" }));
    assert.notEqual(key, preflightContextKey({ ...base, mode: "spawn" }));
    assert.notEqual(key, preflightContextKey({ ...base, target: { kind: "name", value: "1" } }));
    assert.notEqual(key, preflightContextKey({ ...base, target: { kind: "pid", value: "2" } }));
    assert.notEqual(key, preflightContextKey({ ...base, serverPath: "/tmp/server" }));
  });

  it("separates a gadget from a server on the same endpoint, and one platform from another", () => {
    const remote = { serial: "", remoteHost: "127.0.0.1:27042" };

    assert.notEqual(
      preflightContextKey(remote),
      preflightContextKey({ ...remote, isGadget: true })
    );
    assert.notEqual(
      preflightContextKey({ ...remote, platform: "android" }),
      preflightContextKey({ ...remote, platform: "ios" })
    );
    // An absent flag and a null platform are the defaults, not a third state.
    assert.equal(
      preflightContextKey(remote),
      preflightContextKey({ ...remote, isGadget: false, platform: null })
    );
  });
});

describe("pre-flight badge", () => {
  it("is idle before the first run", () => {
    const badge = preflightBadge(null, false);
    assert.equal(badge.state, "idle");
    assert.match(badge.label, /not run/);
  });

  it("shows the running state over a stale report", () => {
    const badge = preflightBadge(report([check("device", "pass")]), true);
    assert.equal(badge.state, "running");
  });

  it("is ready only when the report is ready and nothing failed", () => {
    const all = PREFLIGHT_CHECK_ORDER.map((id) => check(id, "pass"));
    const badge = preflightBadge(report(all, { ready: true }), false);

    assert.equal(badge.state, "ready");
    assert.match(badge.label, /7\/7/);
  });

  it("names the failing checks, singular and plural", () => {
    const one = preflightBadge(report([check("server", "fail")]), false);
    assert.equal(one.state, "failing");
    assert.match(one.label, /^1 check failing$/);
    assert.match(one.detail, /Label server/);

    const two = preflightBadge(
      report([check("server", "fail"), check("target", "fail")]),
      false
    );
    assert.match(two.label, /^2 checks failing$/);
  });

  it("reports an incomplete report instead of implying success", () => {
    const badge = preflightBadge(report([], { ready: false }), false);
    assert.equal(badge.state, "failing");
    assert.match(badge.label, /incomplete/);
  });
});
