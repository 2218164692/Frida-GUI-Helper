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
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    }
  }
});

const store = await import("./workspace.ts");
const { themeMode } = await import("./theme.ts");
const { preflightAutoBeforeInject } = await import("./preflight.ts");

const REFUSED = {
  code: "download_failed",
  message: "the proxy URL cannot build an HTTP client",
  detail: null,
  recovery: null,
  retryable: false
} as const;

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
  transport.get = async () => document();
  transport.saves = [];
  transport.save = async (request) => request;
});

describe("terminal height", () => {
  it("clamps to the range the Rust storage accepts", () => {
    assert.equal(store.MIN_TERMINAL_HEIGHT, 160);
    assert.equal(store.setTerminalHeight(10), 160);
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

    const outcome = await store.updateSettings({ managedDir: "/asked" });

    assert.equal(outcome.status, "saved");
    assert.equal(store.workspaceSettings.value?.managedDir, "/asked");
    assert.equal(store.workspaceSettings.value?.mirrorBaseUrl, "https://normalised");
  });
});

/* -------------------------------------------------------------------------- */
/* The override the toolchain store persists itself                           */
/* -------------------------------------------------------------------------- */

describe("syncToolOverride", () => {
  it("adopts a pin the backend already wrote, without a write of its own", async () => {
    store.syncToolOverride("adb", "  /opt/android/adb  ");

    assert.equal(store.workspaceSettings.value?.toolchain.adbOverride, "/opt/android/adb");

    await store.flushSettings();

    assert.deepEqual(transport.saves, [], "the pin is not rewritten as a settings edit");
  });

  it("deletes the field when the pin is cleared", () => {
    store.syncToolOverride("frida", "/opt/frida/bin/frida");
    store.syncToolOverride("frida", null);

    const toolchain = store.workspaceSettings.value?.toolchain ?? {};
    assert.equal("fridaOverride" in toolchain, false);
  });

  it("ignores frida-ps, which the backend refuses", () => {
    store.syncToolOverride("frida_ps", "/opt/frida-ps");

    assert.deepEqual(store.workspaceSettings.value?.toolchain, {});
  });

  it("keeps the other tool's pin when one changes", () => {
    store.syncToolOverride("adb", "/opt/android/adb");
    store.syncToolOverride("frida", "/opt/frida/bin/frida");
    store.syncToolOverride("adb", null);

    assert.deepEqual(store.workspaceSettings.value?.toolchain, {
      fridaOverride: "/opt/frida/bin/frida"
    });
  });
});

/* -------------------------------------------------------------------------- */
/* The Settings dialog document                                               */
/* -------------------------------------------------------------------------- */

describe("updateSettings", () => {
  it("refuses a proxy that is not an absolute URL without writing anything", async () => {
    const outcome = await store.updateSettings({ proxyUrl: "127.0.0.1:7890" });

    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.status === "rejected" && outcome.error.code, "params_invalid");
    assert.deepEqual(transport.saves, []);
    assert.equal(store.workspaceSettings.value?.proxyUrl, "");
  });

  it("refuses a mirror that is not HTTP(S)", async () => {
    const outcome = await store.updateSettings({ mirrorBaseUrl: "file:///tmp/frida" });

    assert.equal(outcome.status, "rejected");
    assert.deepEqual(transport.saves, []);
  });

  it("refuses a theme outside the three the shell supports", async () => {
    const outcome = await store.updateSettings({
      theme: "solarized" as unknown as Settings["theme"]
    });

    assert.equal(outcome.status, "rejected");
    assert.deepEqual(transport.saves, []);
  });

  it("writes one trimmed document and applies theme and the pre-inject gate", async () => {
    const outcome = await store.updateSettings({
      managedDir: "  D:/frida-managed  ",
      mirrorBaseUrl: " https://mirror.example/frida ",
      proxyUrl: " http://127.0.0.1:7890 ",
      theme: "dark",
      autoPreflightBeforeInject: true
    });

    assert.equal(outcome.status, "saved");
    assert.equal(transport.saves.length, 1);

    const sent = transport.saves[0];
    assert.equal(sent?.managedDir, "D:/frida-managed");
    assert.equal(sent?.mirrorBaseUrl, "https://mirror.example/frida");
    assert.equal(sent?.proxyUrl, "http://127.0.0.1:7890");
    assert.equal(sent?.theme, "dark");

    assert.equal(themeMode.value, "dark");
    assert.equal(preflightAutoBeforeInject.value, true);
  });

  it("treats an empty proxy as unset rather than invalid", async () => {
    const outcome = await store.updateSettings({ proxyUrl: "   " });

    assert.equal(outcome.status, "saved");
    assert.equal(transport.saves[0]?.proxyUrl, "");
  });

  it("keeps the persisted document when the backend refuses the value", async () => {
    transport.save = async () => {
      throw REFUSED;
    };

    const outcome = await store.updateSettings({ proxyUrl: "http://unusable:1" });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.status === "failed" && outcome.error.code, "download_failed");
    // The write was attempted exactly once, and the rollback is what is shown.
    assert.equal(transport.saves.length, 1);
    assert.equal(store.workspaceSettings.value?.proxyUrl, "");
    assert.equal(store.workspaceError.value?.code, "download_failed");
  });

  it("applies a theme the backend accepted and keeps the answer", async () => {
    transport.save = async (request) => ({ ...request, managedDir: "/normalised" });

    const outcome = await store.updateSettings({ theme: "light", managedDir: "/asked" });

    assert.equal(outcome.status, "saved");
    assert.equal(outcome.status === "saved" && outcome.settings.managedDir, "/normalised");
    assert.equal(store.workspaceSettings.value?.managedDir, "/normalised");
    assert.equal(themeMode.value, "light");
  });
});
