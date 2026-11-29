/**
 * Target filtering: case-insensitive matching across the fields a row shows,
 * with a hard cap so one render never paints an unbounded list.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { TARGET_LIST_LIMIT, filterApps, filterProcesses } from "./target-filter.ts";
import type { AppEntry, ProcessInfo } from "../ipc/types.ts";

function process(pid: number, name: string, packageName: string | null = null): ProcessInfo {
  return { pid, user: "u0_a1", name, package: packageName };
}

function app(packageName: string, name: string): AppEntry {
  return { package: packageName, path: null, name, system: false };
}

describe("process filter", () => {
  const processes = [
    process(1, "com.example.target", "com.example.target"),
    process(2, "system_server"),
    process(4242, "com.example.demo", "com.example.demo")
  ];

  it("returns everything, in order, for an empty query", () => {
    const result = filterProcesses(processes, "   ");
    assert.deepEqual(
      result.rows.map((entry) => entry.pid),
      [1, 2, 4242]
    );
    assert.equal(result.total, 3);
    assert.equal(result.truncated, false);
  });

  it("matches name, package, user, and pid case-insensitively", () => {
    assert.deepEqual(
      filterProcesses(processes, "EXAMPLE").rows.map((entry) => entry.pid),
      [1, 4242]
    );
    assert.deepEqual(
      filterProcesses(processes, "4242").rows.map((entry) => entry.pid),
      [4242]
    );
    assert.deepEqual(
      filterProcesses(processes, "u0_a").rows.map((entry) => entry.pid),
      [1, 2, 4242]
    );
  });

  it("caps the rows and reports the real total", () => {
    const many = Array.from({ length: TARGET_LIST_LIMIT + 25 }, (_, index) =>
      process(index + 1, `process-${index + 1}`)
    );

    const result = filterProcesses(many, "process-");

    assert.equal(result.rows.length, TARGET_LIST_LIMIT);
    assert.equal(result.total, TARGET_LIST_LIMIT + 25);
    assert.equal(result.truncated, true);
  });
});

describe("app filter", () => {
  const apps = [app("com.example.target", "Example Target"), app("com.example.demo", "Demo")];

  it("matches name and package", () => {
    assert.deepEqual(
      filterApps(apps, "demo").rows.map((entry) => entry.package),
      ["com.example.demo"]
    );
    assert.deepEqual(
      filterApps(apps, "TARGET").rows.map((entry) => entry.package),
      ["com.example.target"]
    );
  });

  it("is empty when nothing matches", () => {
    const result = filterApps(apps, "nope");
    assert.equal(result.rows.length, 0);
    assert.equal(result.total, 0);
    assert.equal(result.truncated, false);
  });
});
