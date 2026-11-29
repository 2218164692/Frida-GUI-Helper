/**
 * Toolchain store behaviour: the snapshot every write adopts, the two explicit
 * install paths, and the progress book `runtime:progress` feeds.
 *
 * The transport is mocked at `ipc/client.ts`, so these tests pin what the store
 * *sends* and what it adopts from the answer — including the failure paths that
 * decide whether the sidebar strip and the Settings panel tell the truth.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type {
  AppError,
  RuntimeProgressEvent,
  ServerArtifact,
  ServerEnsureRequest,
  Settings,
  ToolchainPrepareRequest,
  ToolchainSnapshot
} from "../ipc/types.ts";

const AT = "2025-01-01T00:00:00.000Z";

const FAILURE: AppError = {
  code: "download_failed",
  message: "the mirror refused the request",
  detail: null,
  recovery: null,
  retryable: true
};

function snapshot(overrides: Partial<ToolchainSnapshot> = {}): ToolchainSnapshot {
  return {
    tools: [
      {
        tool: "adb",
        binding: { tool: "adb", path: "/opt/android/adb", version: "35.0.2", source: "path" },
        error: null,
        attempts: []
      },
      { tool: "frida", binding: null, error: FAILURE, attempts: [] },
      { tool: "frida_ps", binding: null, error: null, attempts: [] }
    ],
    managedEnabled: false,
    managedDir: null,
    capturedAt: AT,
    ...overrides
  };
}

const ARTIFACT: ServerArtifact = {
  path: "/cache/server/17.2.17/arm64-v8a/frida-server",
  version: "17.2.17",
  abi: "arm64-v8a",
  sha256: "ab".repeat(32),
  size: 33_554_432,
  source: "https://mirror.example/frida",
  fromCache: false
};

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  snapshot: async (): Promise<ToolchainSnapshot> => snapshot(),
  override: async (_request: { tool: string; path?: string | null }) =>
    snapshot({ managedEnabled: true, managedDir: "/managed" }),
  prepare: async (_request: ToolchainPrepareRequest) => snapshot({ managedEnabled: true }),
  ensure: async (_request: ServerEnsureRequest) => ARTIFACT,
  overrides: [] as { tool: string; path?: string | null }[],
  prepares: [] as ToolchainPrepareRequest[],
  ensures: [] as ServerEnsureRequest[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    toolchainSnapshot: () => {
      transport.overrides.push({ tool: "snapshot", path: null });
      return transport.snapshot();
    },
    toolchainSetOverride: (request: { tool: string; path?: string | null }) => {
      transport.overrides.push(request);
      return transport.override(request);
    },
    toolchainPrepare: (request: ToolchainPrepareRequest) => {
      transport.prepares.push(request);
      return transport.prepare(request);
    },
    serverEnsure: (request: ServerEnsureRequest) => {
      transport.ensures.push(request);
      return transport.ensure(request);
    },
    // The toolchain store now syncs a successful pin into the settings document,
    // so the workspace store loads here and its commands must resolve too.
    settingsGet: async () => ({
      toolchain: {},
      managedDir: "",
      mirrorBaseUrl: "",
      proxyUrl: "",
      theme: "dark" as const,
      terminalHeight: 216,
      autoPreflightBeforeInject: false
    }),
    settingsSave: async (request: Settings) => request,
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    }
  }
});

const store = await import("./toolchain.ts");

function progress(
  overrides: Partial<RuntimeProgressEvent> & { seq?: number } = {}
): RuntimeProgressEvent {
  return {
    seq: 1,
    at: AT,
    jobId: "job-1",
    phase: "download",
    stage: "fetching",
    downloadedBytes: 1024,
    totalBytes: 4096,
    ...overrides
  };
}

beforeEach(async () => {
  transport.snapshot = async () => snapshot();
  transport.override = async () => snapshot({ managedEnabled: true, managedDir: "/managed" });
  transport.prepare = async () => snapshot({ managedEnabled: true });
  transport.ensure = async () => ARTIFACT;
  transport.overrides = [];
  transport.prepares = [];
  transport.ensures = [];
  store.clearRuntimeProgress();
  store.clearServerArtifact();
  // A known snapshot before each test, so a failure path can prove it kept it.
  await store.refreshToolchain();
  transport.overrides = [];
});

/* -------------------------------------------------------------------------- */
/* The snapshot                                                               */
/* -------------------------------------------------------------------------- */

describe("the snapshot", () => {
  it("adopts what the probe answered and reads one tool out of it", async () => {
    const next = await store.refreshToolchain();

    assert.equal(next?.capturedAt, AT);
    assert.equal(store.toolVersion("adb"), "35.0.2");
    assert.equal(store.toolSource("adb"), "path");
    assert.equal(store.toolVersion("frida"), null);
    assert.equal(store.toolState("frida")?.error?.code, "download_failed");
    assert.equal(store.toolchainManagedEnabled.value, false);
  });

  it("normalises a rejection and keeps the last good snapshot", async () => {
    await store.refreshToolchain();
    transport.snapshot = async () => {
      throw new Error("ipc closed");
    };

    const kept = await store.refreshToolchain();

    assert.equal(kept?.capturedAt, AT);
    assert.equal(store.toolchainError.value?.code, "internal");
    assert.equal(store.toolVersion("adb"), "35.0.2");
  });

  it("reports busy while a probe is in flight", async () => {
    let settle: ((value: ToolchainSnapshot) => void) | null = null;
    transport.snapshot = () =>
      new Promise<ToolchainSnapshot>((resolve) => {
        settle = resolve;
      });

    const running = store.refreshToolchain();
    assert.equal(store.toolchainBusy.value, true);

    (settle as unknown as (value: ToolchainSnapshot) => void)(snapshot());
    await running;

    assert.equal(store.toolchainBusy.value, false);
  });
});

/* -------------------------------------------------------------------------- */
/* Overrides                                                                  */
/* -------------------------------------------------------------------------- */

describe("overrides", () => {
  it("pins a tool and adopts the whole snapshot back", async () => {
    const next = await store.setToolOverride("adb", " /opt/android/adb ");

    assert.deepEqual(transport.overrides, [{ tool: "adb", path: "/opt/android/adb" }]);
    assert.equal(next?.managedEnabled, true);
    assert.equal(store.toolchainState.value?.managedDir, "/managed");
  });

  it("resets an override by sending a null path", async () => {
    await store.setToolOverride("frida", null);

    assert.deepEqual(transport.overrides, [{ tool: "frida", path: null }]);
  });

  it("treats a blank path as a reset instead of pinning nothing", async () => {
    await store.setToolOverride("frida", "   ");

    assert.deepEqual(transport.overrides, [{ tool: "frida", path: null }]);
  });

  it("reports a rejected override and leaves the snapshot alone", async () => {
    transport.override = async () => {
      throw FAILURE;
    };

    assert.equal(await store.setToolOverride("adb", "/nope/adb"), null);
    assert.equal(store.toolchainError.value?.code, "download_failed");
    assert.equal(store.toolchainState.value?.capturedAt, AT);
    assert.equal(store.toolVersion("adb"), "35.0.2");
  });
});

/* -------------------------------------------------------------------------- */
/* Managed installs                                                           */
/* -------------------------------------------------------------------------- */

describe("preparing a managed tool", () => {
  it("sends the request unchanged and adopts the activated snapshot", async () => {
    const next = await store.prepareManagedTool({
      tool: "frida",
      version: "17.2.17",
      url: "https://mirror.example/frida",
      digest: "cd".repeat(32)
    });

    assert.deepEqual(transport.prepares, [
      {
        tool: "frida",
        version: "17.2.17",
        url: "https://mirror.example/frida",
        digest: "cd".repeat(32)
      }
    ]);
    assert.equal(next?.managedEnabled, true);
  });

  it("reports a failed prepare without adopting anything", async () => {
    transport.prepare = async () => {
      throw FAILURE;
    };

    assert.equal(await store.prepareManagedTool({ tool: "frida" }), null);
    assert.equal(store.toolchainError.value?.message, "the mirror refused the request");
    assert.equal(store.toolchainState.value?.managedEnabled, false);
  });
});

describe("ensuring a server artifact", () => {
  it("keeps the verified artifact the backend answered with", async () => {
    const next = await store.ensureServerArtifact({ abi: "arm64-v8a", version: "17.2.17" });

    assert.deepEqual(transport.ensures, [{ abi: "arm64-v8a", version: "17.2.17" }]);
    assert.equal(next?.fromCache, false);
    assert.equal(store.toolchainArtifact.value?.sha256, ARTIFACT.sha256);
  });

  it("keeps the previous artifact when a later ABI fails", async () => {
    await store.ensureServerArtifact({ abi: "arm64-v8a" });
    transport.ensure = async () => {
      throw FAILURE;
    };

    assert.equal(await store.ensureServerArtifact({ abi: "x86_64" }), null);
    assert.equal(store.toolchainArtifact.value?.abi, "arm64-v8a");
    assert.equal(store.toolchainError.value?.code, "download_failed");
  });
});

/* -------------------------------------------------------------------------- */
/* Progress                                                                   */
/* -------------------------------------------------------------------------- */

describe("runtime progress", () => {
  it("creates a job from the first event and moves it on the next", () => {
    store.recordRuntimeProgress(progress({ seq: 1, percent: 25 }));

    assert.equal(store.toolchainJobs.value.length, 1);
    assert.equal(store.toolchainLatestJob.value?.percent, 25);
    assert.equal(store.toolchainLatestJob.value?.status, "active");

    store.recordRuntimeProgress(
      progress({ seq: 2, phase: "verify", stage: "sha256", percent: 80 })
    );

    const job = store.toolchainLatestJob.value;
    assert.equal(job?.phase, "verify");
    assert.equal(job?.stage, "sha256");
    assert.equal(job?.percent, 80);
    assert.equal(job?.updates, 2);
  });

  it("keeps two concurrent jobs apart", () => {
    store.recordRuntimeProgress(progress({ jobId: "adb", seq: 1, percent: 10 }));
    store.recordRuntimeProgress(progress({ jobId: "server", seq: 2, percent: 70 }));

    assert.deepEqual(
      store.toolchainActiveJobs.value.map((job) => job.jobId),
      ["server", "adb"]
    );
  });

  it("marks a finished job done and stops animating it", () => {
    store.recordRuntimeProgress(progress({ seq: 1 }));
    store.recordRuntimeProgress(progress({ seq: 2, phase: "done", downloadedBytes: 4096 }));

    assert.equal(store.toolchainLatestJob.value?.status, "done");
    assert.equal(store.toolchainLatestJob.value?.percent, 100);
    assert.deepEqual(store.toolchainActiveJobs.value, []);
  });

  it("empties the book on request", () => {
    store.recordRuntimeProgress(progress());
    store.clearRuntimeProgress();

    assert.deepEqual(store.toolchainJobs.value, []);
    assert.equal(store.toolchainLatestJob.value, null);
  });
});
