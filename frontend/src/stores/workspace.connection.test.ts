/**
 * Workspace store, connection block: USB is the default, remote is one saved
 * setting, and an endpoint that cannot be a `host:port` never reaches the file.
 *
 * Its own file because the "no document yet" branch has to be real, which means a
 * fresh module (Node gives each test file its own process).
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

describe("connection without a document", () => {
  it("reads as USB before settings.json has been read", () => {
    assert.deepEqual(store.workspaceConnection.value, {
      mode: "usb",
      remoteHost: "",
      token: ""
    });
    assert.equal(store.isRemoteConnection.value, false);
    assert.equal(store.isGadgetConnection.value, false);
    assert.equal(store.remoteHostLabel.value, "");
  });
});

describe("connection hydration", () => {
  it("fills a document that has no connection block with the USB default", async () => {
    await store.loadSettings();

    assert.equal(store.workspaceConnection.value.mode, "usb");
    assert.equal(store.isRemoteConnection.value, false);
  });

  it("adopts a saved remote endpoint and marks it remote", async () => {
    transport.get = async () =>
      document({
        connection: { mode: "remote", remoteHost: " 127.0.0.1:7891 ", token: " s3cret " }
      });

    await store.loadSettings();

    assert.deepEqual(store.workspaceConnection.value, {
      mode: "remote",
      remoteHost: "127.0.0.1:7891",
      token: "s3cret"
    });
    assert.equal(store.isRemoteConnection.value, true);
    assert.equal(store.remoteHostLabel.value, "127.0.0.1:7891");
  });

  it("stays on USB when remote mode has no endpoint", async () => {
    transport.get = async () =>
      document({ connection: { mode: "remote", remoteHost: "   ", token: "s3cret" } });

    await store.loadSettings();

    assert.equal(store.workspaceConnection.value.mode, "remote");
    assert.equal(store.isRemoteConnection.value, false);
    assert.equal(store.remoteHostLabel.value, "");
  });
});

describe("updateSettings with a connection", () => {
  it("writes one trimmed block and reports it saved", async () => {
    await store.loadSettings();

    const outcome = await store.updateSettings({
      connection: { mode: "remote", remoteHost: " 10.0.0.5:27042 ", token: " token " }
    });

    assert.equal(outcome.status, "saved");
    const saved = transport.saves[transport.saves.length - 1];
    assert.deepEqual(saved?.connection, {
      mode: "remote",
      remoteHost: "10.0.0.5:27042",
      token: "token"
    });
    assert.equal(store.isRemoteConnection.value, true);
    assert.equal(store.remoteHostLabel.value, "10.0.0.5:27042");
  });

  it("uses the USB default when the document never carried a block", async () => {
    await store.loadSettings();

    await store.updateSettings({ theme: "light" });

    assert.deepEqual(transport.saves[transport.saves.length - 1]?.connection, {
      mode: "usb",
      remoteHost: "",
      token: ""
    });
  });

  it("refuses remote mode with no endpoint before anything is written", async () => {
    await store.loadSettings();
    const writes = transport.saves.length;

    const outcome = await store.updateSettings({
      connection: { mode: "remote", remoteHost: "   ", token: "" }
    });

    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.status === "rejected" ? outcome.error.code : "", "params_invalid");
    assert.equal(transport.saves.length, writes);
    assert.equal(store.isRemoteConnection.value, false);
  });

  it("refuses a host that cannot be one CLI argument", async () => {
    for (const remoteHost of ["host name", "host;id", "host\tport", "host`whoami`"]) {
      const outcome = await store.updateSettings({
        connection: { mode: "remote", remoteHost, token: "" }
      });

      assert.equal(outcome.status, "rejected", `accepted ${JSON.stringify(remoteHost)}`);
    }
  });

  it("keeps the saved address when switching back to USB", async () => {
    await store.loadSettings();
    await store.updateSettings({
      connection: { mode: "remote", remoteHost: "127.0.0.1:7891", token: "s3cret" }
    });

    await store.updateSettings({
      connection: { mode: "usb", remoteHost: "127.0.0.1:7891", token: "s3cret" }
    });

    assert.equal(store.isRemoteConnection.value, false);
    assert.equal(store.workspaceConnection.value.remoteHost, "127.0.0.1:7891");
    assert.equal(store.workspaceConnection.value.token, "s3cret");
  });

  it("refuses a mode outside the three the backend defines", async () => {
    const outcome = await store.updateSettings({
      connection: { mode: "wifi" as unknown as "usb", remoteHost: "", token: "" }
    });

    assert.equal(outcome.status, "rejected");
  });
});

describe("gadget connection", () => {
  it("treats a blank gadget host as the loopback endpoint it will use", async () => {
    transport.get = async () =>
      document({ connection: { mode: "gadget", remoteHost: "   ", token: "" } });

    await store.loadSettings();

    assert.equal(store.workspaceConnection.value.mode, "gadget");
    assert.equal(store.isGadgetConnection.value, true);
    assert.equal(store.isRemoteConnection.value, true);
    assert.equal(store.remoteHostLabel.value, store.DEFAULT_GADGET_HOST);
    assert.equal(store.DEFAULT_GADGET_HOST, "127.0.0.1:27042");
    assert.equal(store.DEFAULT_GADGET_TARGET, "Gadget");
  });

  it("saves gadget mode with a blank host instead of refusing it", async () => {
    await store.loadSettings();

    const outcome = await store.updateSettings({
      connection: { mode: "gadget", remoteHost: "  ", token: " tok " }
    });

    assert.equal(outcome.status, "saved");
    assert.deepEqual(transport.saves[transport.saves.length - 1]?.connection, {
      mode: "gadget",
      remoteHost: "",
      token: "tok"
    });
    assert.equal(store.isRemoteConnection.value, true);
    assert.equal(store.remoteHostLabel.value, "127.0.0.1:27042");
  });

  it("still validates a gadget host that was typed", async () => {
    await store.loadSettings();
    const writes = transport.saves.length;

    for (const remoteHost of ["host name", "host;id", "host`whoami`"]) {
      const outcome = await store.updateSettings({
        connection: { mode: "gadget", remoteHost, token: "" }
      });

      assert.equal(outcome.status, "rejected", `accepted ${JSON.stringify(remoteHost)}`);
    }

    assert.equal(transport.saves.length, writes);
  });

  it("labels a saved gadget endpoint and stops calling it a gadget on USB", async () => {
    await store.loadSettings();
    await store.updateSettings({
      connection: { mode: "gadget", remoteHost: "10.0.0.5:27042", token: "" }
    });

    assert.equal(store.isGadgetConnection.value, true);
    assert.equal(store.remoteHostLabel.value, "10.0.0.5:27042");

    await store.updateSettings({
      connection: { mode: "usb", remoteHost: "10.0.0.5:27042", token: "" }
    });

    assert.equal(store.isGadgetConnection.value, false);
    assert.equal(store.isRemoteConnection.value, false);
    assert.equal(store.remoteHostLabel.value, "");
  });

  it("keeps a remote endpoint distinct from a gadget one", async () => {
    await store.loadSettings();
    await store.updateSettings({
      connection: { mode: "remote", remoteHost: "127.0.0.1:7891", token: "" }
    });

    assert.equal(store.isGadgetConnection.value, false);
    assert.equal(store.remoteHostLabel.value, "127.0.0.1:7891");
  });
});
