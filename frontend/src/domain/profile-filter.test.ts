/**
 * Profile filtering: the menu's search box narrows the saved configurations by
 * the fields a row shows, case-insensitively, and keeps the list order.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { filterProfiles } from "./profile-filter.ts";
import type { Profile } from "../ipc/types.ts";

function profile(id: string, overrides: Partial<Profile> = {}): Profile {
  return {
    id,
    name: `Profile ${id}`,
    deviceSerial: "SERIAL",
    packageName: "com.example.target",
    target: "com.example.target",
    mode: "attach",
    targetKind: "package",
    scriptName: "hook.js",
    scriptSource: "",
    scriptID: "",
    variables: {},
    serverPath: "",
    createdAt: "2025-01-01T00:00:00.000Z",
    updatedAt: "2025-01-01T00:00:00.000Z",
    lastRunAt: "",
    ...overrides
  };
}

const profiles = [
  profile("ssl", {
    name: "SSL pinning",
    target: "com.bank.app",
    mode: "spawn",
    scriptName: "ssl.js"
  }),
  profile("trace", { name: "Native trace", target: "com.example.target", scriptName: "trace.js" })
];

describe("profile filter", () => {
  it("keeps every profile, in order, for an empty query", () => {
    assert.deepEqual(
      filterProfiles(profiles, "   ").map((entry) => entry.id),
      ["ssl", "trace"]
    );
  });

  it("matches the name, the target, the mode, and the script", () => {
    assert.deepEqual(
      filterProfiles(profiles, "PINNING").map((entry) => entry.id),
      ["ssl"]
    );
    assert.deepEqual(
      filterProfiles(profiles, "bank").map((entry) => entry.id),
      ["ssl"]
    );
    assert.deepEqual(
      filterProfiles(profiles, "spawn").map((entry) => entry.id),
      ["ssl"]
    );
    assert.deepEqual(
      filterProfiles(profiles, "trace.js").map((entry) => entry.id),
      ["trace"]
    );
  });

  it("returns nothing for a query no profile carries", () => {
    assert.deepEqual(filterProfiles(profiles, "flutter"), []);
  });
});
