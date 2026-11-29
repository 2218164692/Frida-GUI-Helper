/**
 * Recovery dispatch: what a click reports, and which diagnosis the bar shows.
 *
 * The collaborators are mocked at the store seam — `run`, `device`, `toolchain`,
 * `workbench`, `sessions` — because the rule under test *is* the translation
 * from a store outcome (`RunOutcome`, `deviceError`, `toolchainError`) into a
 * `RecoveryOutcome`. The dispatch mechanics stay real (`lib/errors.ts`), so an
 * unregistered kind is genuinely unhandled and a thrown `AppError` genuinely
 * fails, exactly as the workbench sees it.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";
import { ref } from "vue";

import type {
  AppError,
  DiagnosticFinding,
  RecoveryAction,
  RecoveryKind,
  ServerStatus,
  SessionInfo,
  SharedProject
} from "../ipc/types.ts";
import type { RunOutcome } from "./run.ts";

const AT = "2025-01-01T00:00:00.000Z";

/* -------------------------------------------------------------------------- */
/* State the mocked stores expose                                             */
/* -------------------------------------------------------------------------- */

const deviceSelectedSerial = ref<string | null>("S1");
const deviceError = ref<AppError | null>(null);
const toolchainError = ref<AppError | null>(null);
const runSessionLive = ref(false);
const workbenchFinding = ref<DiagnosticFinding | null>(null);
const workbenchFindingAt = ref<string | null>(null);
const sessionFinding = ref<{ finding: DiagnosticFinding; at: string } | null>(null);
/** What the mocked open reports; the store's own outcome type decides. */
type OpenOutcome =
  | { kind: "project"; project: SharedProject }
  | { kind: "browse"; search: null }
  | { kind: "failed"; error: AppError };

/* -------------------------------------------------------------------------- */
/* Mutable transport: each test swaps in the behaviour it needs               */
/* -------------------------------------------------------------------------- */

const transport = {
  inject: async (): Promise<RunOutcome> => {
    throw new Error("inject was not stubbed");
  },
  reinject: async (): Promise<RunOutcome> => {
    throw new Error("reinject was not stubbed");
  },
  refreshDevices: async (): Promise<unknown[]> => [],
  refreshToolchain: async (): Promise<null> => null,
  startServer: async (): Promise<ServerStatus | null> => null,
  setOverride: async (_request: { tool: string; path?: string | null }): Promise<unknown> => ({}),
  calls: [] as string[],
  modes: [] as string[],
  selected: [] as string[],
  overrides: [] as { tool: string; path?: string | null }[],
  notes: [] as { message: string; level: string }[],
  preflightOpened: 0,
  codeshareOpens: [] as (string | null)[],
  openCodeShareOutcome: null as OpenOutcome | null
};

mock.module("./run.ts", {
  namedExports: {
    inject: () => {
      transport.calls.push("inject");
      return transport.inject();
    },
    reinject: () => {
      transport.calls.push("reinject");
      return transport.reinject();
    },
    runSessionLive,
    setRunMode: (mode: string) => {
      transport.modes.push(mode);
    }
  }
});

mock.module("./device.ts", {
  namedExports: {
    deviceSelectedSerial,
    deviceError,
    refreshDevices: () => {
      transport.calls.push("refreshDevices");
      return transport.refreshDevices();
    },
    selectDevice: (serial: string) => {
      transport.selected.push(serial);
      deviceSelectedSerial.value = serial;
    },
    startServer: () => {
      transport.calls.push("startServer");
      return transport.startServer();
    }
  }
});

mock.module("./toolchain.ts", {
  namedExports: {
    refreshToolchain: () => {
      transport.calls.push("refreshToolchain");
      return transport.refreshToolchain();
    },
    toolchainError
  }
});

mock.module("./workbench.ts", {
  namedExports: {
    openPreflight: () => {
      transport.preflightOpened += 1;
    },
    recordNote: (message: string, level = "info") => {
      transport.notes.push({ message, level });
    },
    workbenchFinding,
    workbenchFindingAt
  }
});

mock.module("./sessions.ts", {
  namedExports: { sessionFinding }
});

mock.module("./codeshare.ts", {
  namedExports: {
    openCodeShare: async (reference: string | null = null) => {
      // The real store opens the dialog and answers with the outcome of *this*
      // call; the mock records the reference so the dispatch is what the test
      // pins, and returns the outcome the test chose.
      transport.codeshareOpens.push(reference);
      return transport.openCodeShareOutcome;
    }
  }
});

mock.module("../ipc/client.ts", {
  namedExports: {
    toolchainSetOverride: (request: { tool: string; path?: string | null }) => {
      transport.overrides.push(request);
      return transport.setOverride(request);
    }
  }
});

const store = await import("./recovery.ts");

/* -------------------------------------------------------------------------- */
/* Fixtures                                                                   */
/* -------------------------------------------------------------------------- */

const SERVER_FAILURE: AppError = {
  code: "server_not_running",
  message: "frida-server is not running on the device",
  detail: null,
  recovery: null,
  retryable: true
};

const DEVICE_FAILURE: AppError = {
  code: "device_not_found",
  message: "no device is attached",
  detail: null,
  recovery: null,
  retryable: true
};

const TOOL_FAILURE: AppError = {
  code: "toolchain_missing",
  message: "adb could not be resolved",
  detail: null,
  recovery: null,
  retryable: true
};

const SESSION: SessionInfo = {
  sessionId: "s1",
  serial: "S1",
  mode: "attach",
  targetKind: "package",
  target: "com.example.target",
  scriptName: "hook.js",
  state: "running",
  startedAt: AT,
  durationMs: 0,
  logCount: 0
};

const STARTED: RunOutcome = { status: "started", session: SESSION };
const RUNNING: ServerStatus = {
  state: "running",
  pid: "4242",
  path: "/data/local/tmp/frida-server",
  serverVersion: "17.1.0",
  cliVersion: "17.1.0",
  versionMatch: true,
  error: null
};

const FINDING: DiagnosticFinding = {
  code: "spawn-timeout",
  title: "Spawn timed out",
  reason: "The target did not report a pid in time.",
  action: "Attach to the running process instead.",
  recovery: { kind: "attach_instead", label: "Attach instead", target: null },
  recoverable: true
};

const UNREACHABLE: AppError = {
  code: "codeshare_unreachable",
  message: "CodeShare could not be reached and no cached copy exists",
  detail: null,
  recovery: null,
  retryable: true
};

const SHARED_PROJECT: SharedProject = {
  reference: "owner/slug",
  id: "project-1",
  name: "SSL pinning bypass",
  description: "Bypasses certificate pinning",
  owner: "owner",
  slug: "slug",
  fridaVersion: "17.1.0",
  likes: 9,
  source: "// reviewed source\n",
  fingerprint: "ab".repeat(32),
  trustState: "new",
  url: "https://codeshare.frida.re/@owner/slug/",
  origin: "online",
  cachedAt: null,
  warning: null
};

const OTHER_FINDING: DiagnosticFinding = {
  code: "port-busy",
  title: "Port already in use",
  reason: "Another process holds the forwarding port.",
  action: "Forward a different port.",
  recovery: { kind: "retry", label: "Retry", target: null },
  recoverable: true
};

function action(kind: RecoveryKind, target: string | null = null): RecoveryAction {
  return { kind, label: kind, target };
}

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let settle: ((value: T) => void) | null = null;
  const promise = new Promise<T>((resolve) => {
    settle = resolve;
  });

  return { promise, resolve: (value: T) => (settle as unknown as (v: T) => void)(value) };
}

beforeEach(() => {
  deviceSelectedSerial.value = "S1";
  deviceError.value = null;
  toolchainError.value = null;
  runSessionLive.value = false;
  workbenchFinding.value = null;
  workbenchFindingAt.value = null;
  sessionFinding.value = null;

  transport.inject = async () => {
    throw new Error("inject was not stubbed");
  };
  transport.reinject = async () => {
    throw new Error("reinject was not stubbed");
  };
  transport.refreshDevices = async () => [];
  transport.refreshToolchain = async () => null;
  transport.startServer = async () => RUNNING;
  transport.setOverride = async () => ({});
  transport.calls = [];
  transport.modes = [];
  transport.selected = [];
  transport.overrides = [];
  transport.notes = [];
  transport.preflightOpened = 0;
  transport.codeshareOpens = [];
  transport.openCodeShareOutcome = { kind: "project", project: SHARED_PROJECT };
  store.clearRecoveryOutcome();
});

/* -------------------------------------------------------------------------- */
/* retry                                                                      */
/* -------------------------------------------------------------------------- */

describe("retry", () => {
  it("re-injects the live session", async () => {
    runSessionLive.value = true;
    transport.reinject = async () => STARTED;

    const result = await store.runRecovery(action("retry"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.calls, ["reinject"]);
  });

  it("injects when no session is live", async () => {
    transport.inject = async () => STARTED;

    const result = await store.runRecovery(action("retry"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.calls, ["inject"]);
  });

  it("reports a failed run as a failed recovery, not done", async () => {
    transport.inject = async () => ({ status: "failed", error: SERVER_FAILURE });

    const result = await store.runRecovery(action("retry"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.code, "server_not_running");
    assert.equal(transport.notes.at(-1)?.level, "error");
  });

  it("reports an unavailable run with its reason", async () => {
    transport.inject = async () => ({ status: "unavailable", reason: "Select a target first." });

    const result = await store.runRecovery(action("retry"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.message, "Select a target first.");
  });
});

/* -------------------------------------------------------------------------- */
/* frida-server                                                               */
/* -------------------------------------------------------------------------- */

describe("starting frida-server", () => {
  it("reports a start that reaches the running state", async () => {
    const result = await store.runRecovery(action("start_server"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.calls, ["startServer"]);
  });

  it("selects the device the failure came from", async () => {
    deviceSelectedSerial.value = "S1";

    await store.runRecovery(action("start_server", "S2"));

    assert.deepEqual(transport.selected, ["S2"]);
  });

  it("fails before calling the device when nothing is selected", async () => {
    deviceSelectedSerial.value = null;

    const result = await store.runRecovery(action("start_server"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.message, "no device is selected");
    assert.deepEqual(transport.calls, []);
  });

  it("reports the device store's failure", async () => {
    transport.startServer = async () => {
      deviceError.value = DEVICE_FAILURE;
      return null;
    };

    const result = await store.runRecovery(action("start_server"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.code, "device_not_found");
  });

  it("reports a server that did not reach the running state", async () => {
    transport.startServer = async () => ({ ...RUNNING, state: "stopped", pid: null });

    const result = await store.runRecovery(action("start_server"));

    assert.equal(result.status, "failed");
    assert.match(
      result.status === "failed" ? result.error.message : "",
      /did not start \(stopped\)/
    );
  });

  it("stays pending until the start settles", async () => {
    const answer = deferred<ServerStatus | null>();
    transport.startServer = () => answer.promise;

    const running = store.runRecovery(action("start_server"));
    assert.equal(store.recoveryPending.value, true);

    answer.resolve(RUNNING);
    await running;

    assert.equal(store.recoveryPending.value, false);
  });
});

/* -------------------------------------------------------------------------- */
/* redetect and overrides                                                     */
/* -------------------------------------------------------------------------- */

describe("redetect", () => {
  it("refreshes devices and then the toolchain", async () => {
    const result = await store.runRecovery(action("redetect"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.calls, ["refreshDevices", "refreshToolchain"]);
  });

  it("stops at a failing device refresh", async () => {
    transport.refreshDevices = async () => {
      deviceError.value = DEVICE_FAILURE;
      return [];
    };

    const result = await store.runRecovery(action("redetect"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.code, "device_not_found");
    assert.deepEqual(transport.calls, ["refreshDevices"]);
  });

  it("reports a failing toolchain refresh", async () => {
    transport.refreshToolchain = async () => {
      toolchainError.value = TOOL_FAILURE;
      return null;
    };

    const result = await store.runRecovery(action("redetect"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.code, "toolchain_missing");
  });
});

describe("resetting a tool override", () => {
  it("clears the override for the named tool", async () => {
    const result = await store.runRecovery(action("reset_override", "adb"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.overrides, [{ tool: "adb", path: null }]);
  });

  it("defaults to frida when the action names no tool", async () => {
    await store.runRecovery(action("reset_override"));

    assert.deepEqual(transport.overrides, [{ tool: "frida", path: null }]);
  });

  it("reports a rejected override", async () => {
    transport.setOverride = async () => {
      throw TOOL_FAILURE;
    };

    const result = await store.runRecovery(action("reset_override", "adb"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.code, "toolchain_missing");
  });

  it("reports a toolchain error left by the refresh", async () => {
    transport.refreshToolchain = async () => {
      toolchainError.value = TOOL_FAILURE;
      return null;
    };

    const result = await store.runRecovery(action("reset_override"));

    assert.equal(result.status, "failed");
  });
});

/* -------------------------------------------------------------------------- */
/* local-only kinds                                                           */
/* -------------------------------------------------------------------------- */

describe("local actions", () => {
  it("switches to attach", async () => {
    const result = await store.runRecovery(action("attach_instead"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.modes, ["attach"]);
  });

  it("opens pre-flight", async () => {
    const result = await store.runRecovery(action("run_preflight"));

    assert.equal(result.status, "handled");
    assert.equal(transport.preflightOpened, 1);
  });
});

describe("reviewing a script", () => {
  it("opens CodeShare on the reference the failure names", async () => {
    const result = await store.runRecovery(action("review_script", "owner/slug"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.codeshareOpens, ["owner/slug"]);
  });

  it("opens the browser when the failure names no reference", async () => {
    const result = await store.runRecovery(action("review_script"));

    assert.equal(result.status, "handled");
    assert.deepEqual(transport.codeshareOpens, [null]);
  });

  it("fails when the project cannot be fetched", async () => {
    transport.openCodeShareOutcome = { kind: "failed", error: UNREACHABLE };

    const result = await store.runRecovery(action("review_script", "owner/slug"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.code, "codeshare_unreachable");
    assert.equal(transport.notes.at(-1)?.level, "error");
  });

  it("fails when the browser cannot list anything", async () => {
    transport.openCodeShareOutcome = { kind: "failed", error: UNREACHABLE };

    const result = await store.runRecovery(action("review_script"));

    assert.equal(result.status, "failed");
    assert.equal(result.status === "failed" && result.error.code, "codeshare_unreachable");
  });

  it("reports a listing that succeeded, not an earlier failure", async () => {
    // The outcome of this call is the only failure signal; an open that produced
    // a page is handled even though the previous attempt never reached CodeShare.
    transport.openCodeShareOutcome = { kind: "browse", search: null };

    const result = await store.runRecovery(action("review_script"));

    assert.equal(result.status, "handled");
    assert.equal(transport.notes.at(-1)?.level, "info");
  });
});

describe("kinds the workbench cannot honour", () => {
  for (const kind of ["fetch_server", "open_settings"] as const) {
    it(`reports ${kind} as unavailable rather than done`, async () => {
      const result = await store.runRecovery(action(kind));

      assert.equal(result.status, "unhandled");
      assert.match(result.status === "unhandled" ? result.reason : "", /no handler/);
      assert.equal(transport.notes.at(-1)?.level, "warn");
    });
  }
});

/* -------------------------------------------------------------------------- */
/* reporting and the newest finding                                           */
/* -------------------------------------------------------------------------- */

describe("reporting", () => {
  it("records one line for the outcome and one message for the bar", async () => {
    const result = await store.runRecovery(action("attach_instead"));

    assert.deepEqual(store.recoveryOutcome.value, result);
    assert.equal(store.recoveryMessage.value, "attach_instead — done");
    assert.equal(transport.notes.length, 1);
  });

  it("says a failed action failed, with the cause", async () => {
    transport.inject = async () => ({ status: "failed", error: SERVER_FAILURE });

    await store.runRecovery(action("retry"));

    assert.match(store.recoveryMessage.value ?? "", /^retry — frida-server is not running/);
  });

  it("clears the last outcome", async () => {
    await store.runRecovery(action("attach_instead"));
    store.clearRecoveryOutcome();

    assert.equal(store.recoveryOutcome.value, null);
    assert.equal(store.recoveryMessage.value, null);
  });
});

describe("the newest finding", () => {
  it("is the only source that has one", () => {
    sessionFinding.value = { finding: FINDING, at: AT };
    assert.equal(store.recoveryFinding.value?.code, "spawn-timeout");

    sessionFinding.value = null;
    workbenchFinding.value = OTHER_FINDING;
    workbenchFindingAt.value = AT;
    assert.equal(store.recoveryFinding.value?.code, "port-busy");
  });

  it("prefers the later app:log finding", () => {
    sessionFinding.value = { finding: FINDING, at: "2025-01-01T00:00:01.000Z" };
    workbenchFinding.value = OTHER_FINDING;
    workbenchFindingAt.value = "2025-01-01T00:00:09.000Z";

    assert.equal(store.recoveryFinding.value?.code, "port-busy");
  });

  it("prefers the later session finding", () => {
    sessionFinding.value = { finding: FINDING, at: "2025-01-01T00:00:09.000Z" };
    workbenchFinding.value = OTHER_FINDING;
    workbenchFindingAt.value = "2025-01-01T00:00:01.000Z";

    assert.equal(store.recoveryFinding.value?.code, "spawn-timeout");
  });

  it("is empty when neither source has one", () => {
    assert.equal(store.recoveryFinding.value, null);
  });
});
