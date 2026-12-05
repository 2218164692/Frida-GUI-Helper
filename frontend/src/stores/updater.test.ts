/**
 * Updater store: the check, the verified install, the allowlisted link, and the
 * one progress book it reads instead of subscribing again.
 *
 * The requests are the assertion here: `update_install` must carry exactly the
 * five fields the check the user saw reported, because that is what stops a
 * release published a minute later from swapping the installer.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type {
  AppError,
  RuntimeProgressEvent,
  Settings,
  UpdateCheckResult,
  UpdateInstallOutcome,
  UpdateInstallRequest
} from "../ipc/types.ts";

const RELEASE: UpdateCheckResult = {
  currentVersion: "2.0.0",
  latestVersion: "2.0.1",
  updateAvailable: true,
  releaseName: "Frida GUI Helper 2.0.1",
  releaseUrl: "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1",
  publishedAt: "2025-02-02T00:00:00Z",
  notes: "## Changes\n\n- remote connection\n",
  installerName: "frida-gui-helper_2.0.1_x64-setup.exe",
  installerUrl:
    "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/frida-gui-helper_2.0.1_x64-setup.exe",
  installerSize: 8_388_608,
  sha256SumsUrl:
    "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/SHA256SUMS"
};

const OUTCOME: UpdateInstallOutcome = {
  version: "2.0.1",
  installerPath: "C:/Users/example/AppData/Local/frida-gui-helper/updates/frida-gui-helper-setup.exe",
  sha256: "ab".repeat(32),
  launched: true,
  releaseUrl: RELEASE.releaseUrl
};

function refusal(code: AppError["code"], message: string): AppError {
  return { code, message, detail: null, recovery: null, retryable: false };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  check: async (): Promise<UpdateCheckResult> => RELEASE,
  checkCalls: 0,
  install: async (_request: UpdateInstallRequest): Promise<UpdateInstallOutcome> => OUTCOME,
  installs: [] as UpdateInstallRequest[],
  opened: [] as string[],
  openFails: null as AppError | null
};

/** A settings document the workspace store can hydrate from. */
const SETTINGS: Settings = {
  toolchain: {},
  managedDir: "",
  mirrorBaseUrl: "https://github.com/frida/frida/releases",
  proxyUrl: "",
  theme: "dark",
  terminalHeight: 216,
  autoPreflightBeforeInject: false,
  connection: { mode: "usb", remoteHost: "", token: "" }
};

mock.module("../ipc/client.ts", {
  namedExports: {
    updateCheck: async () => {
      transport.checkCalls += 1;
      return transport.check();
    },
    updateInstall: async (request: UpdateInstallRequest) => {
      transport.installs.push(request);
      return transport.install(request);
    },
    appOpenUrl: async (request: { url: string }) => {
      if (transport.openFails !== null) {
        throw transport.openFails;
      }
      transport.opened.push(request.url);

      return null;
    },

    // The progress book the About panel reads lives in the toolchain store, and
    // that store hydrates the settings document, so both module graphs resolve
    // here rather than only the three updater commands.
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
    settingsGet: async () => SETTINGS,
    settingsSave: async (request: Settings) => request,
    preflightRun: async () => {
      throw new Error("not stubbed");
    },
    preflightRepair: async () => {
      throw new Error("not stubbed");
    }
  }
});

const updater = await import("./updater.ts");
const toolchain = await import("./toolchain.ts");

function progress(
  overrides: Partial<RuntimeProgressEvent> = {}
): RuntimeProgressEvent {
  return {
    seq: 1,
    at: "2025-02-02T00:00:00.000Z",
    jobId: "app-update-1-1",
    phase: "download",
    stage: "frida-gui-helper_2.0.1_x64-setup.exe",
    downloadedBytes: 1024,
    totalBytes: 2048,
    ...overrides
  };
}

beforeEach(() => {
  transport.check = async () => RELEASE;
  transport.checkCalls = 0;
  transport.install = async () => OUTCOME;
  transport.installs = [];
  transport.opened = [];
  transport.openFails = null;

  updater.resetUpdaterState();
  toolchain.clearRuntimeProgress();
});

describe("checkForUpdates", () => {
  it("stores the release the feed reported", async () => {
    const result = await updater.checkForUpdates();

    assert.deepEqual(result, RELEASE);
    assert.deepEqual(updater.updaterCheckResult.value, RELEASE);
    assert.equal(updater.updaterChecking.value, false);
    assert.equal(updater.updaterError.value, null);
    assert.equal(transport.checkCalls, 1);
  });

  it("stores a refused check and answers null", async () => {
    const failure = refusal("download_failed", "the release feed is unreachable");
    transport.check = async () => {
      throw failure;
    };

    const result = await updater.checkForUpdates();

    assert.equal(result, null);
    assert.deepEqual(updater.updaterError.value, failure);
    assert.equal(updater.updaterCheckResult.value, null);
    assert.equal(updater.updaterChecking.value, false);
  });
});

describe("installUpdate", () => {
  it("sends exactly the fields the check reported", async () => {
    await updater.checkForUpdates();
    const outcome = await updater.installUpdate();

    assert.deepEqual(outcome, OUTCOME);
    assert.deepEqual(transport.installs, [
      {
        version: RELEASE.latestVersion,
        installerName: RELEASE.installerName,
        installerUrl: RELEASE.installerUrl,
        sha256SumsUrl: RELEASE.sha256SumsUrl,
        releaseUrl: RELEASE.releaseUrl
      }
    ]);
    assert.deepEqual(updater.updaterInstallOutcome.value, OUTCOME);
    assert.equal(updater.updaterInstalling.value, false);
  });

  it("refuses to install before a check has answered", async () => {
    const outcome = await updater.installUpdate();

    assert.equal(outcome, null);
    assert.equal(transport.installs.length, 0);
    assert.equal(updater.updaterError.value?.code, "internal");
  });

  it("keeps a digest refusal and installs nothing", async () => {
    await updater.checkForUpdates();
    const failure = refusal("checksum_mismatch", "SHA256SUMS has no entry for the installer");
    transport.install = async () => {
      throw failure;
    };

    const outcome = await updater.installUpdate();

    assert.equal(outcome, null);
    assert.deepEqual(updater.updaterError.value, failure);
    assert.equal(updater.updaterInstallOutcome.value, null);
  });

  it("drops a previous outcome when a fresh check runs", async () => {
    await updater.checkForUpdates();
    await updater.installUpdate();

    await updater.checkForUpdates();

    assert.equal(updater.updaterInstallOutcome.value, null);
  });
});

describe("openProjectUrl", () => {
  it("opens the address through the backend allowlist", async () => {
    const opened = await updater.openProjectUrl("https://linux.do/t/topic/1");

    assert.equal(opened, true);
    assert.deepEqual(transport.opened, ["https://linux.do/t/topic/1"]);
    assert.equal(updater.updaterError.value, null);
  });

  it("stores a refusal for an origin the product does not allow", async () => {
    const failure = refusal("params_invalid", "This address is not allowlisted");
    transport.openFails = failure;

    const opened = await updater.openProjectUrl("https://evil.example/phish");

    assert.equal(opened, false);
    assert.deepEqual(updater.updaterError.value, failure);
  });
});

describe("progress", () => {
  it("reads the installer job from the toolchain book instead of subscribing", () => {
    toolchain.recordRuntimeProgress(progress({ seq: 1 }));
    toolchain.recordRuntimeProgress(
      progress({ seq: 2, jobId: "app-update-1-1", phase: "verify", downloadedBytes: 2048 })
    );
    toolchain.recordRuntimeProgress(
      progress({ seq: 3, jobId: "server-9-1", stage: "frida-server" })
    );

    assert.equal(updater.updaterJobs.value.length, 1);
    assert.equal(updater.updaterJobs.value[0]?.jobId, "app-update-1-1");
    assert.equal(updater.updaterJobs.value[0]?.phase, "verify");
    assert.equal(updater.updaterJobs.value[0]?.percent, 100);
  });

  it("shows nothing when no installer job has been reported", () => {
    assert.deepEqual(updater.updaterJobs.value, []);
  });
});

describe("resetUpdaterState", () => {
  it("clears every fact so a reopened panel starts empty", async () => {
    await updater.checkForUpdates();
    await updater.installUpdate();

    updater.resetUpdaterState();

    assert.equal(updater.updaterCheckResult.value, null);
    assert.equal(updater.updaterInstallOutcome.value, null);
    assert.equal(updater.updaterError.value, null);
    assert.equal(updater.updaterChecking.value, false);
    assert.equal(updater.updaterInstalling.value, false);
  });
});
