/**
 * Workspace store, cold start and the Settings dialog: a save made before the
 * first read must not be lost, and must not be written over a file the store has
 * not read yet.
 *
 * Its own file because Node gives each test module its own process: the
 * "no document yet" state has to be real, not simulated after a hydration.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { Settings } from "../ipc/types.ts";

function document(overrides: Partial<Settings> = {}): Settings {
  return {
    toolchain: {},
    managedDir: "",
    mirrorBaseUrl: "https://mirror.example/frida",
    proxyUrl: "",
    theme: "dark",
    terminalHeight: 216,
    autoPreflightBeforeInject: false,
    ...overrides
  };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  get: async (): Promise<Settings> => document(),
  save: async (request: Settings): Promise<Settings> => request,
  saves: [] as Settings[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    settingsGet: () => transport.get(),
    settingsSave: (request: Settings) => {
      transport.saves.push(request);
      return transport.save(request);
    },
    // The workspace store hydrates the pre-flight gate, whose client imports must
    // resolve through the same mock.
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    }
  }
});

const store = await import("./workspace.ts");

beforeEach(() => {
  transport.get = async () => document();
  transport.save = async (request) => request;
  transport.saves = [];
});

describe("saving before the first read", () => {
  // Order matters, and the read failure goes first: this file has one module
  // instance, so whoever hydrates first is hydrated for the rest of the file.
  it("writes nothing when the read fails, and reports the unread document", async () => {
    transport.get = async () => {
      throw new Error("settings.json is corrupt");
    };

    const outcome = await store.updateSettings({ managedDir: "/managed" });

    assert.equal(outcome.status, "failed");
    assert.equal(transport.saves.length, 0);
    assert.equal(store.workspaceHydrated.value, false);
  });

  it("waits for the document, then writes the edit once", async () => {
    assert.equal(store.workspaceHydrated.value, false);

    const outcome = await store.updateSettings({
      mirrorBaseUrl: "https://mirror.example/other",
      proxyUrl: "http://127.0.0.1:7890"
    });

    assert.equal(outcome.status, "saved");
    assert.equal(store.workspaceHydrated.value, true);
    assert.equal(transport.saves.length, 1);
    assert.equal(transport.saves[0]?.mirrorBaseUrl, "https://mirror.example/other");
    assert.equal(transport.saves[0]?.proxyUrl, "http://127.0.0.1:7890");
  });
});
