/**
 * Workbench store behaviour: the window opens exactly one event subscription,
 * even when boot races a remount or a stop lands mid-subscribe.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { AppInfo } from "../ipc/types.ts";

const APP_INFO: AppInfo = {
  name: "Frida GUI Helper",
  version: "1.0.9",
  platform: "windows",
  arch: "x86_64",
  fridaTargetVersion: "17.2.17",
  toolchainMode: "system"
};

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  subscribeCalls: 0,
  unlistenCalls: 0,
  infoCalls: 0,
  subscribe: async (): Promise<() => void> => () => {}
};

// The mock is total for the module graph the store pulls in: `workbench` also
// loads the session store, whose client imports must resolve here too.
mock.module("../ipc/client.ts", {
  namedExports: {
    getAppInfo: async () => {
      transport.infoCalls += 1;
      return APP_INFO;
    },
    isPreviewMode: () => false,
    subscribeAppEvents: () => {
      transport.subscribeCalls += 1;
      return transport.subscribe();
    },
    sessionList: async () => [],
    sessionLogs: async () => [],
    sessionStart: async () => {
      throw new Error("not stubbed");
    },
    sessionStop: async () => {
      throw new Error("not stubbed");
    },
    diagnosticsClassify: async () => null,
    sessionRestart: async () => {
      throw new Error("not stubbed");
    }
  }
});

const workbench = await import("./workbench.ts");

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

beforeEach(() => {
  workbench.stopEventBridge();
  transport.subscribeCalls = 0;
  transport.unlistenCalls = 0;
  transport.infoCalls = 0;
  transport.subscribe = async () => () => {
    transport.unlistenCalls += 1;
  };
});

describe("the event bridge", () => {
  it("opens one subscription for concurrent callers", async () => {
    await Promise.all([workbench.startEventBridge(), workbench.startEventBridge()]);

    assert.equal(transport.subscribeCalls, 1);
  });

  it("does not open a second subscription after it is already running", async () => {
    await workbench.startEventBridge();
    await workbench.startEventBridge();

    assert.equal(transport.subscribeCalls, 1);
  });

  it("tears down a subscription that was still in flight when stopped", async () => {
    const pending = deferred<() => void>();
    transport.subscribe = () => pending.promise;

    const start = workbench.startEventBridge();
    workbench.stopEventBridge();
    pending.resolve(() => {
      transport.unlistenCalls += 1;
    });
    await start;

    assert.equal(transport.unlistenCalls, 1);
  });

  it("subscribes again after a teardown", async () => {
    await workbench.startEventBridge();
    workbench.stopEventBridge();
    await workbench.startEventBridge();

    assert.equal(transport.subscribeCalls, 2);
    assert.equal(transport.unlistenCalls, 1);
  });

  it("reads the shell identity once and records its transport origin", async () => {
    const handshake = await workbench.refreshAppInfo();

    assert.equal(handshake?.origin, "tauri");
    assert.equal(workbench.workbenchTransport.value, "tauri");
  });

  it("re-subscribes after an unmount, and keeps the handshake", async () => {
    await workbench.initWorkbench();
    const reads = transport.infoCalls;

    // `AppShell` teardown, then a hot-reload remount.
    workbench.stopEventBridge();
    await workbench.initWorkbench();

    assert.equal(transport.subscribeCalls, 2, "the bridge is live again");
    assert.equal(transport.infoCalls, reads, "the identity is not re-read");
  });
});
