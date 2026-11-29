/**
 * Device store behaviour: a response for a device the user has already left must
 * never land in the store. Every action captures its serial before awaiting and
 * discards the answer when the selection moved on.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { AppEntry, Device, ProcessInfo, ServerStatus } from "../ipc/types.ts";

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
  apps: async (_request: { serial: string }): Promise<AppEntry[]> => [],
  processes: async (_request: { serial: string }): Promise<ProcessInfo[]> => [],
  status: async (_request: { serial: string }): Promise<ServerStatus> => serverStatus(""),
  start: async (_request: { serial: string }): Promise<ServerStatus> => serverStatus(""),
  stop: async (_request: { serial: string }) => ({ wasRunning: true, detail: "" })
};

mock.module("../ipc/client.ts", {
  namedExports: {
    deviceList: () => transport.list(),
    deviceApps: (request: { serial: string }) => transport.apps(request),
    deviceProcesses: (request: { serial: string }) => transport.processes(request),
    serverStatus: (request: { serial: string }) => transport.status(request),
    serverStart: (request: { serial: string }) => transport.start(request),
    serverStop: (request: { serial: string }) => transport.stop(request)
  }
});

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
