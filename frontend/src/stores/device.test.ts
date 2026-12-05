/**
 * Device store behaviour: a response for a device the user has already left must
 * never land in the store, and a remote connection needs no USB device at all.
 *
 * Every action captures its selection before awaiting and discards the answer when
 * the selection moved on; in remote mode that selection is "no device", which is
 * why the comparison is keyed on `serial ?? ""`.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type {
  AppEntry,
  Device,
  DeviceAppsRequest,
  DeviceProcessesRequest,
  ProcessInfo,
  ServerStatus,
  ServerStatusRequest,
  Settings
} from "../ipc/types.ts";

function device(serial: string): Device {
  return {
    serial,
    state: "device",
    model: `Model ${serial}`,
    product: null,
    transportId: null,
    isAuthorized: true
  };
}

function serverStatus(serial: string): ServerStatus {
  return {
    state: "running",
    pid: "4242",
    path: "/data/local/tmp/frida-server",
    serverVersion: serial,
    cliVersion: serial,
    versionMatch: true,
    error: null
  };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  list: async (): Promise<Device[]> => [device("A"), device("B")],
  apps: async (_request: DeviceAppsRequest): Promise<AppEntry[]> => [],
  processes: async (_request: DeviceProcessesRequest): Promise<ProcessInfo[]> => [],
  status: async (_request: ServerStatusRequest): Promise<ServerStatus> => serverStatus(""),
  start: async (_request: { serial: string }): Promise<ServerStatus> => serverStatus(""),
  stop: async (_request: { serial: string }) => ({ wasRunning: true, detail: "" })
};

/**
 * A settings document with no `connection` block, so the USB default is what a
 * store that has read nothing yet must behave like.
 */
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

let served: Settings = document();

mock.module("../ipc/client.ts", {
  namedExports: {
    deviceList: () => transport.list(),
    deviceApps: (request: DeviceAppsRequest) => transport.apps(request),
    deviceProcesses: (request: DeviceProcessesRequest) => transport.processes(request),
    serverStatus: (request: ServerStatusRequest) => transport.status(request),
    serverStart: (request: { serial: string }) => transport.start(request),
    serverStop: (request: { serial: string }) => transport.stop(request),

    // The device store reads the saved connection to decide whether a request is
    // remote, so the workspace store (and the pre-flight gate it hydrates) loads
    // here too.
    settingsGet: async () => served,
    settingsSave: async (request: Settings) => request,
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    }
  }
});

const workspace = await import("./workspace.ts");
const store = await import("./device.ts");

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

const APP: AppEntry = {
  package: "com.example.stale",
  path: null,
  name: "Stale",
  system: false
};

const PROCESS: ProcessInfo = { pid: 1, user: null, name: "stale", package: null };

beforeEach(async () => {
  transport.list = async () => [device("A"), device("B")];
  served = document();
  workspace.applySettings(served);
  store.clearDevices();
  await store.refreshDevices();
  assert.equal(store.deviceSelectedSerial.value, "A");
});

describe("stale device responses", () => {
  it("drops an app list that arrives after the selection moved", async () => {
    const pending = deferred<AppEntry[]>();
    transport.apps = () => pending.promise;

    const refresh = store.refreshApps();
    store.selectDevice("B");
    pending.resolve([APP]);

    await refresh;

    assert.deepEqual(store.deviceAppsState.value, []);
  });

  it("drops a process list that arrives after the selection moved", async () => {
    const pending = deferred<ProcessInfo[]>();
    transport.processes = () => pending.promise;

    const refresh = store.refreshProcesses();
    store.selectDevice("B");
    pending.resolve([PROCESS]);

    await refresh;

    assert.deepEqual(store.deviceProcessesState.value, []);
  });

  it("drops a server status that arrives after the selection moved", async () => {
    const pending = deferred<ServerStatus>();
    transport.status = () => pending.promise;

    const refresh = store.refreshServerStatus();
    store.selectDevice("B");
    pending.resolve(serverStatus("stale"));

    await refresh;

    assert.equal(store.deviceServer.value, null);
  });

  it("drops a server start that arrives after the selection moved", async () => {
    const pending = deferred<ServerStatus>();
    transport.start = () => pending.promise;

    const start = store.startServer();
    store.selectDevice("B");
    pending.resolve(serverStatus("stale"));

    await start;

    assert.equal(store.deviceServer.value, null);
  });

  it("does not re-read the server for a stop that belonged to the old device", async () => {
    const pending = deferred<{ wasRunning: boolean; detail: string }>();
    transport.stop = () => pending.promise;

    let statusReads = 0;
    transport.status = async () => {
      statusReads += 1;
      return serverStatus("B");
    };

    const stop = store.stopServer();
    store.selectDevice("B");
    pending.resolve({ wasRunning: true, detail: "" });

    assert.equal(await stop, false);
    assert.equal(statusReads, 0);
  });
});

describe("remote connection", () => {
  const REMOTE = document({
    connection: { mode: "remote", remoteHost: "127.0.0.1:7891", token: "s3cret" }
  });

  it("lists processes from the endpoint with no device selected", async () => {
    workspace.applySettings(REMOTE);
    store.selectDevice(null);

    const requests: DeviceProcessesRequest[] = [];
    transport.processes = async (request) => {
      requests.push(request);
      return [PROCESS];
    };

    const list = await store.refreshProcesses();

    assert.deepEqual(list, [PROCESS]);
    assert.deepEqual(requests, [{ serial: "" }]);
    assert.deepEqual(store.deviceProcessesState.value, [PROCESS]);
  });

  it("reads the endpoint's server status with no device selected", async () => {
    workspace.applySettings(REMOTE);
    store.selectDevice(null);

    const requests: ServerStatusRequest[] = [];
    transport.status = async (request) => {
      requests.push(request);
      return serverStatus("17.2.17");
    };

    const status = await store.refreshServerStatus("/data/local/tmp/frida-server");

    assert.equal(status?.serverVersion, "17.2.17");
    assert.deepEqual(requests, [{ serial: "", remotePath: "/data/local/tmp/frida-server" }]);
    assert.equal(store.deviceServer.value?.state, "running");
  });

  it("stays inert in USB mode with no device selected", async () => {
    workspace.applySettings(document());
    store.selectDevice(null);

    let calls = 0;
    transport.processes = async () => {
      calls += 1;
      return [PROCESS];
    };
    transport.status = async () => {
      calls += 1;
      return serverStatus("17.2.17");
    };

    assert.deepEqual(await store.refreshProcesses(), []);
    assert.equal(await store.refreshServerStatus(), null);
    assert.equal(calls, 0);
  });

  it("treats a remote mode with a blank host as USB", async () => {
    workspace.applySettings(
      document({ connection: { mode: "remote", remoteHost: "   ", token: "" } })
    );
    store.selectDevice(null);

    assert.equal(workspace.isRemoteConnection.value, false);
    assert.deepEqual(await store.refreshProcesses(), []);
  });

  it("lists apps from the endpoint with no device selected", async () => {
    workspace.applySettings(REMOTE);
    store.selectDevice(null);

    const requests: DeviceAppsRequest[] = [];
    transport.apps = async (request) => {
      requests.push(request);
      return [APP];
    };

    const list = await store.refreshApps();

    assert.deepEqual(list, [APP]);
    assert.deepEqual(requests, [{ serial: "", includeSystem: false }]);
    assert.deepEqual(store.deviceAppsState.value, [APP]);
  });

  it("drops an app list that arrives after a remote selection became a device", async () => {
    workspace.applySettings(REMOTE);
    store.selectDevice(null);

    const pending = deferred<AppEntry[]>();
    transport.apps = () => pending.promise;

    const refresh = store.refreshApps();
    store.selectDevice("A");
    pending.resolve([APP]);

    await refresh;

    assert.deepEqual(store.deviceAppsState.value, []);
  });
});

describe("gadget connection", () => {
  const GADGET = document({
    connection: { mode: "gadget", remoteHost: "", token: "" }
  });

  it("lists apps for a saved gadget with no device", async () => {
    workspace.applySettings(GADGET);
    store.selectDevice(null);

    const requests: DeviceAppsRequest[] = [];
    transport.apps = async (request) => {
      requests.push(request);
      return [APP];
    };

    const list = await store.refreshApps(true);

    assert.deepEqual(list, [APP]);
    assert.deepEqual(requests, [{ serial: "", includeSystem: true }]);
    assert.equal(store.deviceAppsIncludeSystem.value, true);
  });

  it("still answers no device in USB mode without a serial", async () => {
    workspace.applySettings(document());
    store.selectDevice(null);

    let calls = 0;
    transport.apps = async () => {
      calls += 1;
      return [APP];
    };

    assert.deepEqual(await store.refreshApps(), []);
    assert.equal(calls, 0);
  });
});

describe("device platform", () => {
  it("marks a selected iOS device and forgets it on a switch", async () => {
    transport.list = async () => [
      device("A"),
      { ...device("B"), platform: "ios", osVersion: "iPhone OS 16.3.1" }
    ];
    await store.refreshDevices();

    assert.equal(store.deviceIsIos.value, false, "an absent platform is Android");

    store.selectDevice("B");
    assert.equal(store.deviceIsIos.value, true);

    store.selectDevice(null);
    assert.equal(store.deviceIsIos.value, false);
  });

  it("keeps remote server, process, and app state when refreshDevices returns empty", async () => {
    workspace.applySettings(
      document({ connection: { mode: "remote", remoteHost: "192.168.50.113", token: "" } })
    );
    store.selectDevice(null);
    transport.status = async () => serverStatus("17.31.0");
    transport.processes = async () => [{ pid: 348, user: null, name: "SpringBoard", package: null }];
    transport.apps = async () => [{ package: "com.google.gemini", path: null, name: "Gemini", system: false }];
    transport.list = async () => [];

    await store.refreshServerStatus();
    await store.refreshProcesses();
    await store.refreshApps();
    await store.refreshDevices();

    assert.equal(store.deviceServerRunning.value, true);
    assert.equal(store.deviceProcessesState.value.length, 1);
    assert.equal(store.deviceAppsState.value.length, 1);
  });
});
