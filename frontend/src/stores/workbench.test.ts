/**
 * Workbench store behaviour: the window opens exactly one event subscription,
 * even when boot races a remount or a stop lands mid-subscribe.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { AppInfo, Profile, RuntimeProgressEvent } from "../ipc/types.ts";

const APP_INFO: AppInfo = {
  name: "Frida GUI Helper",
  version: "1.0.9",
  platform: "windows",
  arch: "x86_64",
  fridaTargetVersion: "17.2.17",
  toolchainMode: "system"
};

const PROFILE: Profile = {
  id: "profile-1",
  name: "Last run",
  deviceSerial: "S1",
  packageName: "com.example.target",
  target: "com.example.target",
  mode: "attach",
  targetKind: "package",
  scriptName: "hook.js",
  scriptSource: "Java.perform(() => {});",
  scriptID: "",
  variables: {},
  serverPath: "",
  createdAt: "2025-01-01T00:00:00.000Z",
  updatedAt: "2025-01-01T00:00:00.000Z",
  lastRunAt: "2025-01-02T00:00:00.000Z"
};

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  subscribeCalls: 0,
  unlistenCalls: 0,
  infoCalls: 0,
  listCalls: 0,
  lastCalls: 0,
  list: async (): Promise<Profile[]> => [PROFILE],
  last: async (): Promise<Profile | null> => PROFILE,
  subscribe: async (): Promise<() => void> => () => {},
  handlers: null as { onProgress?: (event: RuntimeProgressEvent) => void } | null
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
    subscribeAppEvents: (handlers: { onProgress?: (event: RuntimeProgressEvent) => void }) => {
      transport.subscribeCalls += 1;
      transport.handlers = handlers;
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

    // The workbench folds `runtime:progress` through the toolchain store, so its
    // four commands must resolve here: a missing export fails the module link,
    // not just a call.
    toolchainSnapshot: async () => {
      throw new Error("not stubbed");
    },
    toolchainSetOverride: async () => {
      throw new Error("not stubbed");
    },
    toolchainPrepare: async () => {
      throw new Error("not stubbed");
    },
    serverEnsure: async () => {
      throw new Error("not stubbed");
    },

    // A successful pin is synced into the settings document, so the workspace
    // store (and the pre-flight gate it hydrates) loads here too.
    settingsGet: async () => ({
      toolchain: {},
      managedDir: "",
      mirrorBaseUrl: "",
      proxyUrl: "",
      theme: "dark",
      terminalHeight: 216,
      autoPreflightBeforeInject: false
    }),
    settingsSave: async (request: unknown) => request,
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    },
    sessionRestart: async () => {
      throw new Error("not stubbed");
    },
    // The session store links against the live-script console commands even when
    // a test never opens the REPL; a missing export is a link error, not a call.
    sessionCallRpc: async () => {
      throw new Error("not stubbed");
    },
    sessionEval: async () => {
      throw new Error("not stubbed");
    },
    sessionRpcExports: async () => [],
    sessionExportLogs: async () => {
      throw new Error("not stubbed");
    },

    // The workbench boots the profile store too, so its five commands must
    // resolve here; a missing export would fail the module link, not a call.
    profileList: () => {
      transport.listCalls += 1;
      return transport.list();
    },
    profileLast: () => {
      transport.lastCalls += 1;
      return transport.last();
    },
    profileSave: async () => {
      throw new Error("not stubbed");
    },
    profileDelete: async () => {
      throw new Error("not stubbed");
    },
    profileMarkRun: async () => {
      throw new Error("not stubbed");
    }
  }
});

const workbench = await import("./workbench.ts");
const profiles = await import("./profiles.ts");
const toolchain = await import("./toolchain.ts");

const AT = "2025-01-01T00:00:00.000Z";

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
  transport.listCalls = 0;
  transport.lastCalls = 0;
  transport.list = async () => [PROFILE];
  transport.last = async () => PROFILE;
  transport.subscribe = async () => () => {
    transport.unlistenCalls += 1;
  };
  transport.handlers = null;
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

  it("folds a runtime:progress event into the toolchain book", async () => {
    toolchain.clearRuntimeProgress();
    await workbench.startEventBridge();

    transport.handlers?.onProgress?.({
      seq: 1,
      at: AT,
      jobId: "job-1",
      phase: "download",
      stage: "fetching",
      downloadedBytes: 1024,
      totalBytes: 4096
    });

    // One event, two regions: the fold a Settings panel reads, and the line the
    // terminal shows.
    assert.equal(toolchain.toolchainLatestJob.value?.percent, 25);
    assert.ok(
      workbench.workbenchLines.value.some(
        (line) => line.source === "runtime" && line.level === "debug"
      )
    );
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

describe("launch hydration", () => {
  it("hydrates the profiles so a one-click repeat is ready at launch", async () => {
    await workbench.initWorkbench();

    assert.equal(transport.listCalls, 1, "profile_list ran at launch");
    assert.equal(transport.lastCalls, 1, "profile_last ran at launch");
    assert.equal(profiles.profileLastRun.value?.id, "profile-1");
    assert.equal(workbench.workbenchHandshake.value?.origin, "tauri");
  });

  it("still boots when the profile store is unreadable", async () => {
    transport.list = async () => {
      throw new Error("profiles.json is corrupt");
    };
    transport.last = async () => null;

    await assert.doesNotReject(workbench.initWorkbench());

    assert.equal(transport.listCalls, 1);
    assert.equal(transport.lastCalls, 0, "one failed read is enough to stop");
    assert.notEqual(workbench.workbenchHandshake.value, null, "the shell still has its identity");
    assert.equal(profiles.profileError.value?.code, "internal");
  });
});

describe("sidebar section toggle", () => {
  it("collapses an expanded section when clicked again and expands another", () => {
    workbench.selectSection("targets");
    assert.equal(workbench.workbenchSection.value, "targets");

    workbench.toggleSection("targets");
    assert.equal(workbench.workbenchSection.value, null);
    assert.equal(workbench.workbenchSectionLabel.value, "");

    workbench.toggleSection("scripts");
    assert.equal(workbench.workbenchSection.value, "scripts");
    assert.equal(workbench.workbenchSectionLabel.value, "Scripts");

    workbench.toggleSection("scripts");
    assert.equal(workbench.workbenchSection.value, null);
  });
});
