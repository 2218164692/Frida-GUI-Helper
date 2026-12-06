/**
 * Workspace store: the logging block a session's output is also written to.
 *
 * The block is normalised on read and clamped on write, so an older document, a
 * hand-edited file, and a typed cap all reach the backend in the one shape
 * `storage::LoggingSettings::normalize` accepts.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { LoggingSettings, Settings } from "../ipc/types.ts";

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
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    }
  }
});

const store = await import("./workspace.ts");

const REFUSED = {
  code: "storage_io",
  message: "the log directory cannot be created",
  detail: null,
  recovery: null,
  retryable: false
};

beforeEach(async () => {
  transport.get = async () => document();
  transport.save = async (request) => request;
  transport.saves = [];
  await store.loadSettings();
  await store.flushSettings();
});

describe("the saved logging block", () => {
  it("defaults to off with no directory and a 50 MB cap", () => {
    assert.deepEqual(store.workspaceLogging.value, {
      mode: "off",
      customDir: "",
      maxFileMb: 50
    });
  });

  it("adopts a saved block and trims its directory", () => {
    store.applySettings(
      document({
        logging: { mode: "custom_dir", customDir: "  D:/frida/logs  ", maxFileMb: 20 }
      })
    );

    assert.deepEqual(store.workspaceLogging.value, {
      mode: "custom_dir",
      customDir: "D:/frida/logs",
      maxFileMb: 20
    });
  });

  it("normalises an unknown mode and an out-of-range cap", () => {
    store.applySettings(
      document({
        logging: {
          mode: "somewhere_else" as unknown as LoggingSettings["mode"],
          customDir: "",
          maxFileMb: 5000
        }
      })
    );

    assert.deepEqual(store.workspaceLogging.value, {
      mode: "off",
      customDir: "",
      maxFileMb: 500
    });
  });
});

describe("updateLoggingSettings", () => {
  it("saves the block, clamped and trimmed, and answers true", async () => {
    const saved = await store.updateLoggingSettings({
      mode: "custom_dir",
      customDir: "  D:/frida/logs  ",
      maxFileMb: 0
    });

    assert.equal(saved, true);
    assert.deepEqual(transport.saves.at(-1)?.logging, {
      mode: "custom_dir",
      customDir: "D:/frida/logs",
      maxFileMb: 1
    });
    assert.deepEqual(store.workspaceLogging.value, {
      mode: "custom_dir",
      customDir: "D:/frida/logs",
      maxFileMb: 1
    });
  });

  it("clamps an over-large cap instead of refusing the save", async () => {
    await store.updateLoggingSettings({ mode: "app_dir", customDir: "", maxFileMb: 900 });

    assert.equal(transport.saves.at(-1)?.logging?.maxFileMb, 500);
  });

  it("answers false and re-reads the persisted block when the backend refuses", async () => {
    const persisted: Settings = document({
      logging: { mode: "off", customDir: "", maxFileMb: 50 }
    });

    transport.save = async () => {
      throw REFUSED;
    };
    transport.get = async () => persisted;

    const saved = await store.updateLoggingSettings({
      mode: "custom_dir",
      customDir: "D:/nowhere",
      maxFileMb: 10
    });

    assert.equal(saved, false);
    assert.deepEqual(store.workspaceLogging.value, {
      mode: "off",
      customDir: "",
      maxFileMb: 50
    });
  });
});
