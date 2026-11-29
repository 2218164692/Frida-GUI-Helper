/**
 * One piece of state, two writers: the tool override lives in `settings.json` and
 * is written by `toolchain_set_override`, while every other preference is written
 * by `settings_save`. This suite pins the rule that keeps the two from erasing
 * each other.
 *
 * The bug it was written for: pinning `adb` updated the file on the Rust side but
 * left `stores/workspace.ts` holding the previous `Settings` document, so the next
 * unrelated save (a theme click, a drawer drag) sent the stale document back and
 * wiped the pin. A store test is the right seam because the loss is only visible
 * across the two stores.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { AppError, Settings, ToolchainSnapshot } from "../ipc/types.ts";

const AT = "2025-01-01T00:00:00.000Z";

/** Mirrors the backend: only `adb` and `frida` can be pinned. */
const REFUSED: AppError = {
  code: "params_invalid",
  message: "Only adb and frida can be overridden",
  detail: null,
  recovery: null,
  retryable: false
};

function document(overrides: Partial<Settings> = {}): Settings {
  return {
    toolchain: {},
    managedDir: "",
    mirrorBaseUrl: "",
    proxyUrl: "",
    theme: "dark",
    terminalHeight: 216,
    autoPreflightBeforeInject: false,
    ...overrides
  };
}

function snapshot(): ToolchainSnapshot {
  return {
    tools: [
      {
        tool: "adb",
        binding: { tool: "adb", path: "/opt/android/adb", version: "35.0.2", source: "custom" },
        error: null,
        attempts: []
      },
      { tool: "frida", binding: null, error: null, attempts: [] },
      { tool: "frida_ps", binding: null, error: null, attempts: [] }
    ],
    managedEnabled: false,
    managedDir: null,
    capturedAt: AT
  };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  get: async (): Promise<Settings> => document(),
  save: async (request: Settings): Promise<Settings> => request,
  override: async (_request: { tool: string; path?: string | null }): Promise<ToolchainSnapshot> =>
    snapshot(),
  saves: [] as Settings[],
  overrides: [] as { tool: string; path?: string | null }[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    settingsGet: () => transport.get(),
    settingsSave: (request: Settings) => {
      transport.saves.push(request);
      return transport.save(request);
    },
    // The workspace store hydrates the pre-flight gate; these must resolve for the
    // module link, and neither is called here.
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    },
    // The toolchain store's four commands.
    toolchainSnapshot: async () => snapshot(),
    toolchainSetOverride: (request: { tool: string; path?: string | null }) => {
      transport.overrides.push(request);
      return transport.override(request);
    },
    toolchainPrepare: async () => {
      throw new Error("not stubbed");
    },
    serverEnsure: async () => {
      throw new Error("not stubbed");
    }
  }
});

const workspace = await import("./workspace.ts");
const toolchain = await import("./toolchain.ts");

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let settle: ((value: T) => void) | null = null;
  const promise = new Promise<T>((resolve) => {
    settle = resolve;
  });

  return { promise, resolve: (value: T) => (settle as unknown as (v: T) => void)(value) };
}

/** Lets queued microtasks and timers run, so a write really is in flight. */
function settle(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

beforeEach(async () => {
  transport.get = async () => document();
  transport.save = async (request) => request;
  transport.override = async (request) => {
    if (request.tool !== "adb" && request.tool !== "frida") {
      throw REFUSED;
    }

    return snapshot();
  };
  transport.saves = [];
  transport.overrides = [];

  await workspace.loadSettings();
  await workspace.flushSettings();
  transport.saves = [];
});

describe("a pin survives the next settings write", () => {
  it("keeps the override in the document the next save sends", async () => {
    await toolchain.setToolOverride("adb", "/opt/android/adb");

    // The pin has its own command; it must not look like a settings edit.
    assert.equal(transport.saves.length, 0);

    workspace.setThemeMode("dark");
    await workspace.flushSettings();

    assert.equal(transport.saves.length, 1);
    const sent = transport.saves[0];
    assert.ok(sent !== undefined);
    assert.equal(sent.toolchain.adbOverride, "/opt/android/adb");
  });

  it("keeps the override when a settings dialog save follows the pin", async () => {
    await toolchain.setToolOverride("frida", "/opt/frida/bin/frida");

    const outcome = await workspace.updateSettings({
      managedDir: "D:/frida-managed",
      theme: "light"
    });

    assert.equal(outcome.status, "saved");
    const sent = transport.saves.at(-1);
    assert.ok(sent !== undefined);
    assert.equal(sent.toolchain.fridaOverride, "/opt/frida/bin/frida");
    assert.equal(sent.managedDir, "D:/frida-managed");
  });

  it("keeps a reset cleared instead of resurrecting the old path", async () => {
    await toolchain.setToolOverride("frida", "/opt/frida/bin/frida");
    workspace.setThemeMode("light");
    await workspace.flushSettings();

    // The pin reached the document before the reset can remove it.
    assert.equal(transport.saves.at(-1)?.toolchain.fridaOverride, "/opt/frida/bin/frida");

    await toolchain.setToolOverride("frida", null);
    workspace.setThemeMode("dark");
    await workspace.flushSettings();

    const sent = transport.saves.at(-1);
    assert.equal(sent?.toolchain.fridaOverride, undefined);
    assert.equal(workspace.workspaceSettings.value?.toolchain.fridaOverride, undefined);
  });

  it("leaves the document alone for a tool the backend refuses", async () => {
    await toolchain.setToolOverride("frida_ps", "/opt/frida-ps");

    assert.equal(toolchain.toolchainError.value?.code, "params_invalid");
    assert.deepEqual(workspace.workspaceSettings.value?.toolchain, {});

    workspace.setThemeMode("dark");
    await workspace.flushSettings();

    assert.deepEqual(transport.saves.at(-1)?.toolchain, {});
  });

  it("repairs the file when the pin lands while a save is in flight", async () => {
    const first = deferred<Settings>();
    let calls = 0;
    transport.save = (request) => {
      calls += 1;
      // The first write is slow and still carries the pre-pin document.
      return calls === 1 ? first.promise : Promise.resolve(request);
    };

    workspace.setThemeMode("dark");
    void workspace.flushSettings();
    await settle();

    // The pin arrives while that stale write is still open.
    await toolchain.setToolOverride("adb", "/opt/android/adb");

    // Its answer is older than the pin, so it must not be adopted.
    first.resolve(document({ theme: "dark", toolchain: {} }));
    await workspace.flushSettings();

    assert.equal(workspace.workspaceSettings.value?.toolchain.adbOverride, "/opt/android/adb");
    assert.equal(
      transport.saves.at(-1)?.toolchain.adbOverride,
      "/opt/android/adb",
      "the corrective write must carry the pin"
    );
  });
});
