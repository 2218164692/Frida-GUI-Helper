/**
 * Workspace store, hydrated: a slow write must not roll a newer local edit back.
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
    theme: "light",
    terminalHeight: 200,
    autoPreflightBeforeInject: false,
    ...overrides
  };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  save: async (request: Settings): Promise<Settings> => request,
  saves: [] as Settings[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    settingsGet: async () => document(),
    settingsSave: (request: Settings) => {
      transport.saves.push(request);
      return transport.save(request);
    },
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    }
  }
});

const store = await import("./workspace.ts");

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve: ((value: T) => void) | null = null;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });

  return {
    promise,
    resolve: (value: T) => (resolve as unknown as (value: T) => void)(value)
  };
}

beforeEach(async () => {
  await store.loadSettings();
  await store.flushSettings();
  transport.saves = [];
  transport.save = async (request) => request;
});

describe("terminal height", () => {
  it("clamps to the range the Rust storage accepts", () => {
    assert.equal(store.MIN_TERMINAL_HEIGHT, 120);
    assert.equal(store.setTerminalHeight(10), 120);
    assert.equal(store.setTerminalHeight(5000), 800);
  });

  it("keeps a mid-drag height that an older save resolves with", async () => {
    const first = deferred<Settings>();
    let calls = 0;
    transport.save = (request) => {
      calls += 1;
      // The first write is slow; every later one answers immediately.
      return calls === 1 ? first.promise : Promise.resolve(request);
    };

    store.setThemeMode("dark");
    void store.flushSettings();
    await Promise.resolve();

    // The user drags the drawer while the first write is still in flight.
    store.setTerminalHeight(300);

    // That write now settles, carrying the height it snapshotted.
    first.resolve(document({ theme: "dark", terminalHeight: 200 }));
    await store.flushSettings();

    assert.equal(transport.saves.length, 2);
    assert.equal(store.workspaceTerminalHeight.value, 300);
    assert.equal(store.workspaceSettings.value?.terminalHeight, 300);
    assert.equal(transport.saves[transport.saves.length - 1]?.terminalHeight, 300);
  });

  it("writes once when the same edit is flushed twice", async () => {
    store.setTerminalHeight(260);

    await store.flushSettings();
    await store.flushSettings();

    assert.equal(transport.saves.length, 1);
  });

  it("adopts the document the backend normalised", async () => {
    transport.save = async (request) => ({ ...request, mirrorBaseUrl: "https://normalised" });

    await store.saveToolchainSettings({ adbOverride: "/opt/adb2" });

    assert.equal(store.workspaceSettings.value?.toolchain.adbOverride, "/opt/adb2");
    assert.equal(store.workspaceSettings.value?.mirrorBaseUrl, "https://normalised");
  });
});
