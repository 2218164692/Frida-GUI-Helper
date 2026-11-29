/**
 * Workspace store, cold start: nothing may be written before a document exists.
 *
 * This file touches the store module before anything hydrates it, which is why it
 * is separate from `workspace.persistence.test.ts` — Node gives each test file its
 * own process, so the "never hydrated" state is real rather than simulated.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { Settings } from "../ipc/types.ts";

function document(overrides: Partial<Settings> = {}): Settings {
  return {
    toolchain: { adbOverride: "/opt/adb" },
    managedDir: "/managed",
    mirrorBaseUrl: "https://mirror.example/frida",
    proxyUrl: "http://127.0.0.1:7890",
    theme: "light",
    terminalHeight: 200,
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
    // The workspace store loads the pre-flight store, whose client imports must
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
const { preflightAutoBeforeInject } = await import("./preflight.ts");
const { themeMode } = await import("./theme.ts");

beforeEach(() => {
  transport.get = async () => document();
  transport.saves = [];
});

describe("cold start", () => {
  it("stays read-only when the read fails", async () => {
    transport.get = async () => {
      throw new Error("settings.json is corrupt");
    };

    assert.equal(await store.loadSettings(), null);
    assert.equal(store.workspaceHydrated.value, false);

    // The user still gets their click; the unreadable file is not overwritten.
    store.setThemeMode("dark");
    await store.flushSettings();

    assert.equal(transport.saves.length, 0);
    assert.equal(store.workspaceError.value?.code, "internal");
  });

  it("never writes the fallback document before a successful read", async () => {
    store.setAutoPreflight(true);
    await store.flushSettings();

    assert.equal(transport.saves.length, 0, "persisted before hydration");

    await store.loadSettings();
    await store.flushSettings();

    assert.equal(transport.saves.length, 1);
    assert.equal(transport.saves[0]?.autoPreflightBeforeInject, true);
    assert.equal(transport.saves[0]?.mirrorBaseUrl, "https://mirror.example/frida");
  });

  it("applies the stored document to the stores that render it", async () => {
    await store.loadSettings();

    assert.equal(store.workspaceHydrated.value, true);
    assert.equal(store.workspaceTerminalHeight.value, 200);
    assert.equal(themeMode.value, "light");
    assert.equal(preflightAutoBeforeInject.value, false);
  });
});
