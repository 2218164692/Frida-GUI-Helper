/**
 * MCP store behaviour: the one status it keeps, the three actions that replace
 * it, and the save path that persists without starting.
 *
 * The transport, the settings document, and the terminal are mocked at the seam;
 * the rules under test are the store's — what it keeps when a call fails, what it
 * forwards when a save names one field, and when a running listener restarts.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type {
  AppError,
  McpSettings,
  McpStartRequest,
  McpStatus,
  Settings
} from "../ipc/types.ts";

const REFUSED: AppError = {
  code: "storage_io",
  message: "settings.json is not writable",
  detail: null,
  recovery: null,
  retryable: false
};

function status(overrides: Partial<McpStatus> = {}): McpStatus {
  return {
    running: false,
    host: "127.0.0.1",
    port: 27045,
    endpointUrl: "http://127.0.0.1:27045/mcp",
    requireAuth: true,
    authToken: "0123456789abcdef0123456789abcdef",
    totalCalls: 0,
    lastTool: null,
    lastCallAt: null,
    lastError: null,
    toolCount: 32,
    ...overrides
  };
}

const STOPPED = status();
const RUNNING = status({ running: true });
const MOVED = status({
  running: true,
  port: 31000,
  endpointUrl: "http://127.0.0.1:31000/mcp"
});

const MCP_BLOCK: McpSettings = {
  enabled: true,
  port: 27045,
  requireAuth: true,
  authToken: STOPPED.authToken
};

function document(mcp: McpSettings): Settings {
  return {
    toolchain: {},
    managedDir: "",
    mirrorBaseUrl: "https://github.com/frida/frida/releases",
    proxyUrl: "",
    theme: "dark",
    terminalHeight: 216,
    autoPreflightBeforeInject: false,
    mcp
  };
}

type Outcome =
  | { status: "saved"; settings: Settings }
  | { status: "rejected"; error: AppError }
  | { status: "failed"; error: AppError };

const transport = {
  status: async (): Promise<McpStatus> => STOPPED,
  start: async (_request?: McpStartRequest): Promise<McpStatus> => RUNNING,
  stop: async (): Promise<McpStatus> => STOPPED,
  rotate: async (): Promise<McpStatus> => status({ authToken: "f".repeat(32) }),
  save: async (_patch: { mcp?: Partial<McpSettings> }): Promise<Outcome> => ({
    status: "saved",
    settings: document(MCP_BLOCK)
  }),
  statusCalls: 0,
  starts: [] as (McpStartRequest | undefined)[],
  stops: 0,
  rotations: 0,
  patches: [] as { mcp?: Partial<McpSettings> }[],
  notes: [] as { message: string; level: string }[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    mcpStatus: () => {
      transport.statusCalls += 1;
      return transport.status();
    },
    mcpStart: (request?: McpStartRequest) => {
      transport.starts.push(request);
      return transport.start(request);
    },
    mcpStop: () => {
      transport.stops += 1;
      return transport.stop();
    },
    mcpRotateToken: () => {
      transport.rotations += 1;
      return transport.rotate();
    }
  }
});

mock.module("./workbench.ts", {
  namedExports: {
    recordNote: (message: string, level = "info") => {
      transport.notes.push({ message, level });
    }
  }
});

mock.module("./workspace.ts", {
  namedExports: {
    updateSettings: (patch: { mcp?: Partial<McpSettings> }) => {
      transport.patches.push(patch);
      return transport.save(patch);
    }
  }
});

const store = await import("./mcp.ts");

beforeEach(() => {
  transport.status = async () => STOPPED;
  transport.start = async () => RUNNING;
  transport.stop = async () => STOPPED;
  transport.rotate = async () => status({ authToken: "f".repeat(32) });
  transport.save = async () => ({ status: "saved", settings: document(MCP_BLOCK) });
  transport.statusCalls = 0;
  transport.starts = [];
  transport.stops = 0;
  transport.rotations = 0;
  transport.patches = [];
  transport.notes = [];
});

describe("refreshMcpStatus", () => {
  it("adopts the answer and clears a previous failure", async () => {
    transport.status = async () => RUNNING;

    const answer = await store.refreshMcpStatus();

    assert.equal(answer?.running, true);
    assert.equal(store.mcpStatusState.value?.running, true);
    assert.equal(store.mcpRunning.value, true);
    assert.equal(store.mcpError.value, null);
    assert.deepEqual(transport.notes, []);
  });

  it("keeps the last known status when the call fails, and reports it", async () => {
    await store.refreshMcpStatus();
    transport.status = async () => {
      throw REFUSED;
    };

    const answer = await store.refreshMcpStatus();

    assert.equal(answer, null);
    assert.equal(store.mcpStatusState.value?.port, 27045, "the last truth is kept");
    assert.equal(store.mcpError.value?.code, "storage_io");
    assert.equal(transport.notes.length, 1);
    assert.equal(transport.notes[0]?.level, "error");
  });
});

describe("start, stop, and rotation", () => {
  it("forwards the request a start overrides and adopts the new status", async () => {
    await store.startMcpServer({ port: 31000, enabled: true });

    assert.deepEqual(transport.starts, [{ port: 31000, enabled: true }]);
    assert.equal(store.mcpRunning.value, true);
    assert.ok(transport.notes.some((note) => note.message.includes("listening")));
  });

  it("starts on the stored settings when no request is given", async () => {
    await store.startMcpServer();

    assert.deepEqual(transport.starts, [undefined]);
  });

  it("stops the listener and adopts the stopped status", async () => {
    await store.startMcpServer();
    await store.stopMcpServer();

    assert.equal(transport.stops, 1);
    assert.equal(store.mcpRunning.value, false);
    assert.ok(transport.notes.some((note) => note.message === "mcp server stopped"));
  });

  it("rotates the token and adopts the returned status", async () => {
    const answer = await store.rotateMcpToken();

    assert.equal(transport.rotations, 1);
    assert.equal(answer?.authToken, "f".repeat(32));
    assert.equal(store.mcpStatusState.value?.authToken, "f".repeat(32));
    assert.ok(transport.notes.some((note) => note.message.includes("rotated")));
  });

  it("reports a failed action without replacing the status", async () => {
    await store.refreshMcpStatus();
    transport.start = async () => {
      throw REFUSED;
    };

    assert.equal(await store.startMcpServer(), null);
    assert.equal(store.mcpStatusState.value?.running, false);
    assert.equal(store.mcpError.value?.message, REFUSED.message);
  });
});

describe("busy state", () => {
  it("is true only while a call is in flight", async () => {
    let release = (): void => {};
    transport.status = () =>
      new Promise<McpStatus>((resolve) => {
        release = () => resolve(STOPPED);
      });

    const pending = store.refreshMcpStatus();
    assert.equal(store.mcpBusy.value, true);

    release();
    await pending;
    assert.equal(store.mcpBusy.value, false);
  });
});

describe("saveMcpSettings", () => {
  it("persists only the fields the caller named", async () => {
    await store.saveMcpSettings({ enabled: false });

    assert.deepEqual(transport.patches, [{ mcp: { enabled: false } }]);
  });

  it("does not start a stopped listener", async () => {
    await store.refreshMcpStatus();

    const outcome = await store.saveMcpSettings({ port: 31000 });

    assert.equal(outcome.status, "saved");
    assert.deepEqual(transport.starts, []);
    assert.equal(transport.statusCalls, 2, "it re-reads instead of starting");
  });

  it("restarts a running listener when the port moved", async () => {
    transport.status = async () => RUNNING;
    await store.refreshMcpStatus();
    transport.save = async () => ({
      status: "saved",
      settings: document({ ...MCP_BLOCK, port: 31000 })
    });

    await store.saveMcpSettings({ port: 31000 });

    assert.deepEqual(transport.starts, [undefined]);
  });

  it("applies an auth change without restarting the listener", async () => {
    transport.status = async () => RUNNING;
    await store.refreshMcpStatus();
    transport.save = async () => ({
      status: "saved",
      settings: document({ ...MCP_BLOCK, requireAuth: false })
    });

    await store.saveMcpSettings({ requireAuth: false });

    assert.deepEqual(transport.starts, []);
    assert.equal(transport.statusCalls, 2);
  });

  it("reports a refused save and calls no MCP command", async () => {
    transport.save = async () => ({ status: "rejected", error: REFUSED });

    const outcome = await store.saveMcpSettings({ port: 80 });

    assert.equal(outcome.status, "rejected");
    assert.equal(store.mcpError.value?.code, "storage_io");
    assert.deepEqual(transport.starts, []);
    assert.equal(transport.statusCalls, 0);
  });
});

describe("saveMcpAutoStart", () => {
  it("delegates to one merged settings save", async () => {
    transport.status = async () => RUNNING;
    await store.refreshMcpStatus();

    await store.saveMcpAutoStart(false);

    assert.deepEqual(transport.patches, [{ mcp: { enabled: false } }]);
    assert.deepEqual(transport.starts, [], "a port that did not move needs no restart");
  });
});
