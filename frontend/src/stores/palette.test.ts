/**
 * Palette store behaviour: the availability gate, the drawer reveal, the one
 * call the backend receives, and the navigation rows as store actions.
 *
 * `domain/command-catalog.ts` is tested on its own; this suite crosses the store
 * seam, so the transport and the neighbouring stores are mocked.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";
import { ref } from "vue";

import type { OperationId, OperationOutput, OperationRequest } from "../ipc/types.ts";

const selected = ref<string | null>(null);

/** Whatever the store did to its neighbours, in order. */
const events: string[] = [];

/** Every operation the transport received. */
const operations: { id: OperationId; serial: string | null }[] = [];

/** Swapped per test so a rejection can be exercised. */
const transport = {
  run: async (request: OperationRequest): Promise<OperationOutput> => ({
    id: request.id,
    ok: true,
    summary: `${request.id} ran`,
    lines: []
  })
};

mock.module("./device.ts", {
  namedExports: { deviceSelectedSerial: selected }
});

mock.module("./sessions.ts", {
  namedExports: {
    setActiveSession: (sessionId: string | null) => {
      events.push(`session:${String(sessionId)}`);
    }
  }
});

mock.module("./workbench.ts", {
  namedExports: {
    recordNote: (message: string, level: string) => {
      events.push(`note:${level}:${message}`);
    },
    toggleTerminal: (force?: boolean) => {
      events.push(`terminal:${String(force)}`);
    },
    toggleSidebar: () => {
      events.push("sidebar");
    },
    clearWorkbenchLines: () => {
      events.push("clear");
    },
    openSaveProfile: () => {
      events.push("save-profile");
    },
    openPreflight: () => {
      events.push("preflight");
    },
    openSettings: (tab?: string) => {
      events.push(`settings:${tab ?? "general"}`);
    }
  }
});

mock.module("./codeshare.ts", {
  namedExports: {
    openCodeShare: (reference: string | null = null) => {
      events.push(`codeshare:${String(reference)}`);
      return Promise.resolve(null);
    }
  }
});

mock.module("./workspace.ts", {
  namedExports: {
    cycleThemeMode: () => {
      events.push("theme");
    }
  }
});

mock.module("./run.ts", {
  namedExports: {
    runLastProfile: () => {
      events.push("run-last-profile");
      return Promise.resolve({ status: "unavailable", reason: "no profile" });
    }
  }
});

mock.module("../ipc/client.ts", {
  namedExports: {
    diagnosticsRunOperation: (request: OperationRequest) => {
      operations.push({ id: request.id, serial: request.serial ?? null });
      events.push(`op:${request.id}`);
      return transport.run(request);
    }
  }
});

const store = await import("./palette.ts");
const { commandById } = await import("../domain/command-catalog.ts");

function command(id: string) {
  const row = commandById(id);
  assert.ok(row !== undefined, id);
  return row;
}

beforeEach(() => {
  selected.value = null;
  events.length = 0;
  operations.length = 0;
  transport.run = async (request) => ({
    id: request.id,
    ok: true,
    summary: `${request.id} ran`,
    lines: []
  });
});

describe("availability gate", () => {
  it("does nothing for a device-bound row while no device is selected", async () => {
    await store.executePaletteCommand(command("frida-logcat"));

    assert.deepEqual(operations, []);
    assert.deepEqual(events, []);
  });

  it("runs a device-free row with no serial", async () => {
    await store.executePaletteCommand(command("toolchain-report"));

    assert.deepEqual(operations, [{ id: "toolchain-report", serial: null }]);
  });

  it("skips a navigation row that captures a device", async () => {
    await store.executePaletteCommand(command("nav-run-preflight"));

    assert.deepEqual(events, []);
  });
});

describe("execution", () => {
  it("reveals the drawer on the System tab before the operation runs", async () => {
    selected.value = "emulator-5554";

    await store.executePaletteCommand(command("frida-apps"));

    // `diagnostics_run_operation` publishes its lines through the log ring, so
    // the System tab — not the session tab that happened to be active — has to
    // be showing before the call.
    assert.deepEqual(events, ["terminal:false", "session:null", "op:frida-apps"]);
    assert.deepEqual(operations, [{ id: "frida-apps", serial: "emulator-5554" }]);
    assert.equal(store.paletteRunningId.value, null);
  });

  it("reports a rejected call as a terminal line instead of throwing", async () => {
    selected.value = "emulator-5554";
    transport.run = async () => {
      throw { code: "transport", message: "socket closed", detail: null, recovery: null, retryable: true };
    };

    await assert.doesNotReject(store.executePaletteCommand(command("frida-server-pid")));

    assert.equal(store.paletteError.value?.code, "transport");
    assert.deepEqual(
      events.filter((event) => event.startsWith("note:error:")),
      ["note:error:frida-server-pid: socket closed"]
    );
    assert.ok(events.indexOf("session:null") < events.indexOf("op:frida-server-pid"));
    assert.equal(store.paletteRunningId.value, null);
  });

  it("clears the transport error once an operation answers", async () => {
    selected.value = "emulator-5554";
    transport.run = async () => {
      throw new Error("boom");
    };
    await store.executePaletteCommand(command("root-check"));
    assert.equal(store.paletteError.value?.code, "internal");

    transport.run = async (request) => ({ id: request.id, ok: true, summary: "ok", lines: [] });
    await store.executePaletteCommand(command("root-check"));

    assert.equal(store.paletteError.value, null);
  });
});

describe("navigation rows", () => {
  it("maps each action to its store call", async () => {
    await store.executePaletteCommand(command("nav-toggle-sidebar"));
    await store.executePaletteCommand(command("nav-toggle-terminal"));
    await store.executePaletteCommand(command("nav-cycle-theme"));
    await store.executePaletteCommand(command("nav-clear-terminal"));

    assert.deepEqual(events, ["sidebar", "terminal:undefined", "theme", "clear"]);
    assert.deepEqual(operations, []);
  });

  it("opens the two device dialogs once a device is selected", async () => {
    selected.value = "emulator-5554";

    await store.executePaletteCommand(command("nav-save-profile"));
    await store.executePaletteCommand(command("nav-run-preflight"));

    assert.deepEqual(events, ["save-profile", "preflight"]);
  });

  it("opens the CodeShare browser without a device", async () => {
    await store.executePaletteCommand(command("nav-open-codeshare"));

    assert.deepEqual(events, ["codeshare:null"]);
    assert.deepEqual(operations, []);
  });

  it("opens settings, the MCP panel, the bundle export, and About on their tabs", async () => {
    await store.executePaletteCommand(command("nav-open-settings"));
    await store.executePaletteCommand(command("nav-open-mcp"));
    await store.executePaletteCommand(command("nav-export-bundle"));
    await store.executePaletteCommand(command("nav-check-updates"));

    assert.deepEqual(events, [
      "settings:general",
      "settings:mcp",
      "settings:diagnostics",
      "settings:about"
    ]);
    assert.deepEqual(operations, []);
  });

  it("re-runs the last profile through the run store, with no device selected", async () => {
    // The profile carries its own device, so the row is not gated here; the run
    // store's pre-flight gate and terminal line are the ones that apply.
    await store.executePaletteCommand(command("nav-run-last-profile"));

    assert.deepEqual(events, ["run-last-profile"]);
    assert.deepEqual(operations, []);
    assert.equal(store.paletteRunningId.value, null);
  });
});
