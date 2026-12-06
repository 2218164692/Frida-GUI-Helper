/**
 * Run store: the pre-flight gate, the start/stop/restart transitions, and the
 * profile round trip. Every test drives store actions the way the header does.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";
import { watch } from "vue";

import type {
  AppInfo,
  ParameterSchema,
  PreflightCheck,
  PreflightCheckId,
  PreflightReport,
  PreflightRequest,
  Profile,
  ProfileSaveRequest,
  SessionInfo,
  SessionRestartRequest,
  SessionStartRequest,
  ServerStatus,
  Settings
} from "../ipc/types.ts";

const APP_INFO: AppInfo = {
  name: "Frida GUI Helper",
  version: "1.0.9",
  platform: "windows",
  arch: "x86_64",
  fridaTargetVersion: "17.2.17",
  toolchainMode: "system"
};

const SERVER: ServerStatus = {
  state: "running",
  pid: "42",
  path: "/data/local/tmp/frida-server",
  serverVersion: "17.2.17",
  cliVersion: "17.2.17",
  versionMatch: true,
  error: null
};

const CHECKS: PreflightCheck[] = (
  ["device", "root", "abi", "cli", "server-binary", "server", "target"] as PreflightCheckId[]
).map((id) => ({
  id,
  label: id,
  status: "pass",
  message: `${id} passed`,
  action: null
}));

function report(ready: boolean, failing: PreflightCheckId | null = null): PreflightReport {
  return {
    ready,
    deviceSerial: "S1",
    abi: "arm64-v8a",
    cliVersion: "17.2.17",
    serverVersion: ready ? "17.2.17" : null,
    serverPath: null,
    targetAvailable: true,
    checkedAt: "2025-01-01T00:00:00.000Z",
    checks: CHECKS.map((entry) =>
      entry.id === failing
        ? { ...entry, status: "fail", message: `${entry.id} failed`, action: "repair it" }
        : entry
    )
  };
}

function session(overrides: Partial<SessionInfo> = {}): SessionInfo {
  return {
    sessionId: "session-1",
    serial: "S1",
    mode: "attach",
    targetKind: "package",
    target: "com.example.target",
    scriptName: "hook.js",
    state: "running",
    startedAt: "2025-01-01T00:00:00.000Z",
    durationMs: 0,
    logCount: 0,
    ...overrides
  };
}

function profile(overrides: Partial<Profile> = {}): Profile {
  return {
    id: "profile-1",
    name: "Demo",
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
    lastRunAt: "",
    ...overrides
  };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  preflight: report(true) as PreflightReport,
  preflightCalls: 0,
  preflightRequests: [] as PreflightRequest[],
  starts: [] as SessionStartRequest[],
  stops: [] as string[],
  restarts: [] as SessionRestartRequest[],
  saves: [] as ProfileSaveRequest[],
  schema: null as ParameterSchema | null,
  /** Per-source override, so a test can give two scripts two schemas. */
  schemaFor: null as ((source: string) => ParameterSchema | null) | null,
  /** Adds an async tick to `script_parse`, so a race has a window to happen in. */
  parseTick: false,
  /** Transport calls in the order they landed: `parse:<source>` and `start`. */
  order: [] as string[],
  startFails: false,
  profiles: [] as Profile[],
  removedProfiles: [] as string[],
  serverStatus: SERVER as ServerStatus
};

mock.module("../ipc/client.ts", {
  namedExports: {
    getAppInfo: async () => APP_INFO,
    isPreviewMode: () => false,
    subscribeAppEvents: async () => () => {},

    sessionList: async () => [],
    sessionLogs: async () => [],
    sessionStart: async (request: SessionStartRequest) => {
      if (transport.startFails) {
        throw new Error("the engine refused the start");
      }
      transport.order.push("start");
      transport.starts.push(request);
      return session({
        sessionId: `session-${transport.starts.length}`,
        mode: request.mode,
        targetKind: request.targetKind,
        target: request.target,
        scriptName: request.scriptName ?? "untitled.js"
      });
    },
    sessionStop: async (request: { sessionId: string }) => {
      transport.stops.push(request.sessionId);
      return session({
        sessionId: request.sessionId,
        state: "exited",
        exitReason: "stopped"
      });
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
    sessionRestart: async (request: SessionRestartRequest) => {
      transport.restarts.push(request);
      // Mirrors `Frida::restart`: every restart mints a new session id.
      return session({ sessionId: `restarted-${transport.restarts.length}` });
    },

    deviceList: async () => [
      {
        serial: "S1",
        state: "device",
        model: "Pixel",
        product: null,
        transportId: null,
        isAuthorized: true,
        platform: "android"
      }
    ],
    deviceApps: async () => [],
    deviceProcesses: async () => [],
    serverStatus: async () => transport.serverStatus,
    serverStart: async () => transport.serverStatus,
    serverStop: async () => ({ wasRunning: true, detail: "" }),

    preflightRun: async (request: PreflightRequest) => {
      transport.preflightCalls += 1;
      transport.preflightRequests.push(request);
      return transport.preflight;
    },
    preflightRepair: async () => transport.preflight,

    scriptParse: async (request: { source: string }) => {
      transport.order.push(`parse:${request.source}`);

      // A real `script_parse` is an IPC round trip, so the answer never lands in
      // the same tick the call started. The regression tests that mirror the
      // parameter bar's watcher need that gap to be real.
      if (transport.parseTick) {
        await new Promise((resolve) => setTimeout(resolve, 0));
      }

      return transport.schemaFor === null
        ? transport.schema
        : transport.schemaFor(request.source);
    },
    scriptHubList: async () => [],
    scriptImport: async () => {
      throw new Error("not stubbed");
    },

    profileList: async () => transport.profiles,
    profileGet: async (request: { id: string }) => profile({ id: request.id }),
    profileSave: async (request: ProfileSaveRequest) => {
      transport.saves.push(request);
      return profile({
        id: request.id ?? "saved",
        name: request.name ?? "",
        target: request.target ?? "",
        mode: request.mode ?? "attach",
        targetKind: request.targetKind ?? "package"
      });
    },
    profileDelete: async (request: { id: string }) => {
      transport.removedProfiles.push(request.id);
      return null;
    },
    profileLast: async () => null,
    // Mirrors `profile_mark_run`: the record comes back with a fresh timestamp,
    // and everything else it already held is preserved.
    profileMarkRun: async (request: { id: string }) => ({
      ...(transport.profiles.find((entry) => entry.id === request.id) ??
        profile({ id: request.id })),
      lastRunAt: "2025-02-02T00:00:00.000Z"
    }),

    scriptLocalList: async () => [],
    scriptLocalSave: async () => {
      throw new Error("not stubbed");
    },
    scriptLocalDelete: async () => null,
    scriptLocalRecordRun: async () => null
  }
});

const device = await import("./device.ts");
const preflight = await import("./preflight.ts");
const run = await import("./run.ts");
const sessions = await import("./sessions.ts");
const workbench = await import("./workbench.ts");
const params = await import("./params.ts");
const editor = await import("./editor.ts");
const profiles = await import("./profiles.ts");
const workspace = await import("./workspace.ts");

/** A settings document with no connection block: the USB default. */
function settingsDocument(connection?: Settings["connection"]): Settings {
  return {
    toolchain: {},
    managedDir: "",
    mirrorBaseUrl: "https://mirror.example/frida",
    proxyUrl: "",
    theme: "dark",
    terminalHeight: 216,
    autoPreflightBeforeInject: false,
    ...(connection === undefined ? {} : { connection })
  };
}

beforeEach(async () => {
  transport.preflight = report(true);
  transport.preflightCalls = 0;
  transport.preflightRequests = [];
  transport.starts = [];
  transport.stops = [];
  transport.restarts = [];
  transport.saves = [];
  transport.schema = null;
  transport.schemaFor = null;
  transport.parseTick = false;
  transport.order = [];
  transport.startFails = false;
  transport.profiles = [];
  transport.removedProfiles = [];
  transport.serverStatus = SERVER;
  workspace.applySettings(settingsDocument());

  // The profile store is a module singleton; emptying it also clears its
  // "last run" pointer, so no test inherits another one's records.
  await profiles.refreshProfiles();

  device.clearDevices();
  await device.refreshDevices();

  sessions.clearSessions();
  preflight.clearPreflight();
  preflight.setAutoBeforeInject(false);
  workbench.closePreflight();
  workbench.toggleTerminal(true);
  workbench.closeSaveProfile();

  params.resetParameters();
  // One clean tab per test: the editor no longer replaces a document in place,
  // so a tab left by an earlier test could otherwise win the id de-duplication.
  editor.resetEditorStoreForTest();
  editor.loadEditorDocument({
    source: "Java.perform(() => {});",
    name: "hook.js",
    id: null
  });

  run.forgetRun();
  run.setRunMode("attach");
  run.setTargetKind("package");
  run.setRunExtraArgs("");
  run.chooseTarget("package", "com.example.target");
});

/** The session ids the restart transport was asked about, in order. */
function restartedIds(): string[] {
  return transport.restarts.map((request) => request.sessionId);
}

describe("target selection", () => {
  it("normalises a pid selector when switching to spawn", () => {
    run.chooseTarget("pid", "4242");
    assert.equal(run.runTargetKind.value, "pid");

    run.setRunMode("spawn");

    assert.equal(run.runMode.value, "spawn");
    assert.equal(run.runTargetKind.value, "package");
    assert.equal(run.runTargetValue.value, "");
  });

  it("clears the value when switching how it is interpreted", () => {
    run.chooseTarget("package", "com.example.target");

    run.setTargetKind("name");

    assert.equal(run.runTargetKind.value, "name");
    assert.equal(run.runTargetValue.value, "");
  });
});

describe("inject", () => {
  it("starts immediately when auto pre-flight is off", async () => {
    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.equal(transport.preflightCalls, 0);
    assert.equal(transport.starts.length, 1);
    assert.equal(transport.starts[0]?.serial, "S1");
    assert.equal(transport.starts[0]?.target, "com.example.target");
    assert.equal(transport.starts[0]?.scriptSource, "Java.perform(() => {});");
    assert.equal(run.runSessionLive.value, true);
  });

  it("runs pre-flight first when the preference is on, and proceeds when ready", async () => {
    preflight.setAutoBeforeInject(true);

    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.equal(transport.preflightCalls, 1);
    assert.equal(transport.starts.length, 1);
  });

  it("blocks the run on a failing report and opens the dialog", async () => {
    preflight.setAutoBeforeInject(true);
    transport.preflight = report(false, "server");

    const outcome = await run.inject();

    assert.equal(outcome.status, "blocked");
    assert.equal(transport.starts.length, 0);
    assert.equal(workbench.workbenchPreflightOpen.value, true);
  });

  it("refuses without a target", async () => {
    run.chooseTarget("package", "");

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
  });

  it("refuses a pid target that is not a number", async () => {
    run.chooseTarget("pid", "not-a-pid");

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
  });

  it("refuses while a required parameter is empty", async () => {
    transport.schema = {
      name: "Demo",
      description: "",
      parameters: [
        {
          name: "targetClass",
          label: "Target class",
          description: "",
          placeholder: "",
          type: "string",
          required: true,
          hasDefault: false
        }
      ]
    };
    await params.refreshSchema("source");

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
  });

  it("refuses while an optional number draft is not a number, naming the reason", async () => {
    transport.schema = {
      name: "Demo",
      description: "",
      parameters: [
        {
          name: "maxHits",
          label: "Max hits",
          description: "",
          placeholder: "",
          type: "number",
          required: false,
          hasDefault: true,
          default: 16
        }
      ]
    };
    await params.refreshSchema("source");
    params.setParameterDraft("maxHits", "1e");

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
    assert.match(workbench.workbenchLines.value.at(-1)?.message ?? "", /Max hits must be a number/);
  });

  it("starts after the user clears an optional number, submitting no value for it", async () => {
    transport.schema = {
      name: "Demo",
      description: "",
      parameters: [
        {
          name: "maxHits",
          label: "Max hits",
          description: "",
          placeholder: "",
          type: "number",
          required: false,
          hasDefault: true,
          default: 16
        }
      ]
    };
    await params.refreshSchema("source");
    params.setParameterDraft("maxHits", "");

    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.equal("maxHits" in (transport.starts[0]?.values ?? {}), false);
  });

  it("reports a failed start without claiming a session", async () => {
    transport.startFails = true;

    const outcome = await run.inject();

    assert.equal(outcome.status, "failed");
    assert.equal(transport.starts.length, 0);
    assert.equal(run.runSession.value, null);
    assert.equal(run.runError.value?.code, "internal");
  });
});

describe("stop and re-inject", () => {
  it("stops the session this run started", async () => {
    await run.inject();
    const id = run.runSession.value?.sessionId;

    const outcome = await run.stopActiveRun();

    assert.equal(outcome.status, "stopped");
    assert.deepEqual(transport.stops, [id]);
    assert.equal(run.runSessionLive.value, false);
  });

  it("re-injects after the session exited", async () => {
    await run.inject();
    const id = run.runSession.value?.sessionId;
    await run.stopActiveRun();

    const outcome = await run.reinject();

    assert.equal(outcome.status, "started");
    assert.deepEqual(restartedIds(), [id]);
  });

  it("adopts the restarted session id so stop and re-inject keep working", async () => {
    await run.inject();
    const original = run.runSession.value?.sessionId;
    assert.equal(original, "session-1");

    const outcome = await run.reinject();

    assert.equal(outcome.status, "started");
    assert.equal(run.runSession.value?.sessionId, "restarted-1");
    assert.notEqual(run.runSession.value?.sessionId, original);
    assert.equal(run.runSessionLive.value, true);

    await run.stopActiveRun();
    assert.deepEqual(transport.stops, ["restarted-1"]);

    await run.reinject();
    assert.deepEqual(restartedIds(), ["session-1", "restarted-1"]);
    assert.equal(run.runSession.value?.sessionId, "restarted-2");
  });

  it("refuses to re-inject before the first start", async () => {
    const outcome = await run.reinject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.restarts.length, 0);
  });

  it("honours the pre-flight gate before a restart", async () => {
    await run.inject();
    preflight.setAutoBeforeInject(true);
    transport.preflight = report(false, "root");

    const outcome = await run.reinject();

    assert.equal(outcome.status, "blocked");
    assert.equal(transport.restarts.length, 0);
  });

  it("validates the restarted session's own target, not a target changed since", async () => {
    await run.inject();
    run.chooseTarget("package", "com.example.other");
    preflight.setAutoBeforeInject(true);
    transport.preflight = report(true);

    const outcome = await run.reinject();

    assert.equal(outcome.status, "started");
    assert.equal(transport.preflightRequests.length, 1);
    assert.deepEqual(transport.preflightRequests[0]?.target, {
      kind: "package",
      value: "com.example.target"
    });
  });
});

describe("profiles", () => {
  it("loads a profile into the target, the mode, and the editor", async () => {
    await run.applyProfile(
      profile({
        mode: "spawn",
        target: "com.example.demo",
        targetKind: "package",
        scriptSource: "console.log('demo');",
        scriptName: "demo.js"
      })
    );

    assert.equal(run.runMode.value, "spawn");
    assert.equal(run.runTargetValue.value, "com.example.demo");
    assert.equal(editor.editorSource.value, "console.log('demo');");
    assert.equal(editor.editorScriptName.value, "demo.js");
  });

  it("runs a profile with its own mode and target", async () => {
    const outcome = await run.runProfile(
      profile({ mode: "spawn", target: "com.example.demo" })
    );

    assert.equal(outcome.status, "started");
    assert.equal(transport.starts.length, 1);
    assert.equal(transport.starts[0]?.mode, "spawn");
    assert.equal(transport.starts[0]?.target, "com.example.demo");
  });

  /** Script A: the document that was open before the profile load. */
  const SCRIPT_A: ParameterSchema = {
    name: "A",
    description: "",
    parameters: [
      {
        name: "hits",
        label: "Hits",
        description: "",
        placeholder: "",
        type: "number",
        required: false,
        hasDefault: true,
        default: 1
      },
      {
        name: "verbose",
        label: "Verbose",
        description: "",
        placeholder: "",
        type: "string",
        required: false,
        hasDefault: true,
        default: ""
      }
    ]
  };

  /** Script B, carried by the profile: another string, another number, and a */
  /** `verbose` whose declared type changed from string to boolean. */
  const SCRIPT_B: ParameterSchema = {
    name: "B",
    description: "",
    parameters: [
      {
        name: "targetClass",
        label: "Target class",
        description: "",
        placeholder: "",
        type: "string",
        required: true,
        hasDefault: false
      },
      {
        name: "maxHits",
        label: "Max hits",
        description: "",
        placeholder: "",
        type: "number",
        required: false,
        hasDefault: true,
        default: 16
      },
      {
        name: "verbose",
        label: "Verbose",
        description: "",
        placeholder: "",
        type: "boolean",
        required: false,
        hasDefault: true,
        default: false
      }
    ]
  };

  /** What Script B's form must hold after a profile load: types, not strings. */
  const RESTORED_B = { targetClass: "com.example.Baz", maxHits: 32, verbose: true };

  /**
   * Mirrors `ParameterBar.vue`: the panel is always mounted, so every document
   * change debounces a re-parse — including the change a profile load makes while
   * `applyProfile()` is awaiting its own parse.
   */
  function watchEditorLikeParameterBar(): () => void {
    return watch(editor.editorSource, (source) => {
      params.scheduleSchemaRefresh(source);
    });
  }

  it("parses the profile's own script before restoring its typed parameter values", async () => {
    transport.schemaFor = (source) => (source === "// script-b" ? SCRIPT_B : SCRIPT_A);

    // Script A's schema and the values typed against it are what the store holds
    // when the profile is loaded — the stale state the restore must not reuse.
    editor.loadEditorDocument({ source: "// script-a", name: "a.js", id: null });
    await params.refreshSchema("// script-a");
    params.setParameterDraft("hits", "7");
    params.setParameterValue("verbose", "inherited");

    transport.order = [];

    await run.applyProfile(
      profile({
        scriptSource: "// script-b",
        scriptName: "b.js",
        variables: { targetClass: "com.example.Baz", maxHits: "32", verbose: "true" }
      })
    );

    assert.deepEqual(
      transport.order,
      ["parse:// script-b"],
      "the profile's own document is parsed before any value is restored"
    );
    assert.equal(params.parameterSchema.value?.name, "B");
    assert.deepEqual(params.parameterValuesState.value, RESTORED_B);

    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.deepEqual(transport.starts[0]?.values, RESTORED_B);

    // Types, not strings: `session_start` validates against the same schema, so
    // `32` has to leave as a number and `true` as a boolean — and the parse that
    // produced them has to be the one before the start.
    const parsedAt = transport.order.indexOf("parse:// script-b");
    assert.ok(parsedAt >= 0 && parsedAt < transport.order.indexOf("start"));
  });

  it("keeps the profile's schema when the parameter bar debounces the same edit", async () => {
    transport.schemaFor = (source) => (source === "// script-b" ? SCRIPT_B : SCRIPT_A);
    // The answer lands a tick later, which is the window the race needed.
    transport.parseTick = true;

    editor.loadEditorDocument({ source: "// script-a", name: "a.js", id: null });
    await params.refreshSchema("// script-a");
    params.setParameterDraft("hits", "7");

    const stop = watchEditorLikeParameterBar();
    try {
      const outcome = await run.runProfile(
        profile({
          scriptSource: "// script-b",
          scriptName: "b.js",
          variables: { targetClass: "com.example.Baz", maxHits: "32", verbose: "true" }
        })
      );

      assert.equal(outcome.status, "started", "one-click run must not abort mid-parse");
      assert.equal(params.parameterSchema.value?.name, "B", "Script B's schema survived");
      assert.equal(params.parametersParsing.value, false, "parsing settled");
      assert.deepEqual(transport.starts[0]?.values, RESTORED_B);
    } finally {
      stop();
      params.resetParameters();
    }
  });

  it("keeps the last profile's schema when one-click re-running it", async () => {
    transport.schemaFor = () => SCRIPT_B;
    transport.parseTick = true;
    transport.profiles = [
      profile({
        id: "profile-b",
        target: "com.example.demo",
        scriptSource: "// script-b",
        scriptName: "b.js",
        variables: { targetClass: "com.example.Baz", maxHits: "32", verbose: "true" },
        lastRunAt: "2025-02-02T00:00:00.000Z"
      })
    ];
    await profiles.refreshProfiles();

    const stop = watchEditorLikeParameterBar();
    try {
      const outcome = await run.runLastProfile();

      assert.equal(outcome.status, "started", "run last must not abort mid-parse");
      assert.equal(params.parameterSchema.value?.name, "B");
      assert.equal(params.parametersParsing.value, false);
      assert.deepEqual(transport.starts[0]?.values, RESTORED_B);
    } finally {
      stop();
      params.resetParameters();
    }
  });

  it("takes the session request after the parse, so a fresh value is what runs", async () => {
    transport.parseTick = true;
    // The schema's re-parse is what fixes `maxHits` from `1e` to the declared
    // default; a request snapshotted before the parse would carry no value.
    transport.schema = {
      name: "Params",
      description: "",
      parameters: [
        {
          name: "maxHits",
          label: "Max hits",
          description: "",
          placeholder: "",
          type: "number",
          required: false,
          hasDefault: true,
          default: 16
        }
      ]
    };

    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.deepEqual(transport.starts[0]?.values, { maxHits: 16 });
  });

  it("updates the active profile in place and pre-fills its name", async () => {
    transport.profiles = [profile({ id: "profile-1", name: "Demo profile" })];
    await profiles.refreshProfiles();
    await run.applyProfile(transport.profiles[0] as Profile);

    assert.equal(run.runDefaultProfileName.value, "Demo profile");
    assert.equal(run.runUpdatingProfile.value, true);

    const saved = await run.saveCurrentProfile("Renamed profile");

    assert.equal(saved?.id, "profile-1");
    assert.equal(transport.saves[0]?.id, "profile-1");
    assert.equal(transport.saves[0]?.name, "Renamed profile");
  });

  it("saves as a new profile without carrying the active profile's id", async () => {
    transport.profiles = [profile({ id: "profile-1", name: "Loaded" })];
    await profiles.refreshProfiles();
    await run.applyProfile(transport.profiles[0] as Profile);

    const updated = await run.saveCurrentProfile("Loaded again");
    assert.equal(updated?.id, "profile-1");
    assert.equal(transport.saves[0]?.id, "profile-1");

    const created = await run.saveCurrentProfile("A copy", { asNew: true });

    assert.equal(created?.id, "saved", "the backend mints a fresh profile");
    assert.equal(transport.saves[1]?.id, undefined, "no id travels with `asNew`");
    assert.equal(transport.saves[1]?.name, "A copy");
  });

  it("does not carry a deleted profile id into the next save", async () => {
    transport.profiles = [profile({ id: "profile-1", name: "Demo profile" })];
    await profiles.refreshProfiles();
    await run.applyProfile(transport.profiles[0] as Profile);
    assert.equal(run.runActiveProfileId.value, "profile-1");

    const removed = await run.deleteRunProfile("profile-1");

    assert.equal(removed, true);
    assert.equal(run.runActiveProfileId.value, null);
    assert.equal(run.runUpdatingProfile.value, false);

    await run.saveCurrentProfile("Fresh profile");

    assert.equal(transport.saves[0]?.id, undefined);
    assert.deepEqual(transport.removedProfiles, ["profile-1"]);
  });

  it("keys pre-flight and a save on the profile's server path until the device answers", async () => {
    await run.applyProfile(profile({ serverPath: "/data/local/tmp/profile-server" }));

    assert.equal(run.preflightContext()?.serverPath, "/data/local/tmp/profile-server");
    assert.equal(run.runActiveServerPath.value, "/data/local/tmp/profile-server");

    await run.saveCurrentProfile("With server");
    assert.equal(transport.saves[0]?.serverPath, "/data/local/tmp/profile-server");

    // Once the sidebar has re-read the device, the live answer wins: a profile
    // path never overrides what the device just reported.
    await device.refreshServerStatus();
    assert.equal(run.preflightContext()?.serverPath, "/data/local/tmp/frida-server");
  });

  it("forgets the profile's server path when the context stops being that profile", async () => {
    await run.applyProfile(profile({ serverPath: "/data/local/tmp/profile-server" }));
    assert.equal(run.runActiveServerPath.value, "/data/local/tmp/profile-server");

    run.setTargetKind("name");

    assert.equal(run.runActiveProfileId.value, null);
    assert.equal(run.preflightContext()?.serverPath, null);
  });

  it("does not leak a profile's server path to another device", async () => {
    await run.applyProfile(profile({ serverPath: "/data/local/tmp/profile-server" }));
    assert.equal(run.preflightContext()?.serverPath, "/data/local/tmp/profile-server");

    // Switching the device clears its server facts but cannot run the run store's
    // own cleanup, so the seed has to be scoped to the serial it was loaded for.
    device.selectDevice("S2");

    assert.equal(run.preflightContext()?.serial, "S2");
    assert.equal(run.preflightContext()?.serverPath, null);
    assert.equal(run.runActiveServerPath.value, null);

    // Back on the profile's own device the seed applies again: it is a fact about
    // that serial, not a global override.
    device.selectDevice("S1");
    assert.equal(run.preflightContext()?.serverPath, "/data/local/tmp/profile-server");
  });

  it("saves the current context and parameter values", async () => {
    transport.schema = {
      name: "Demo",
      description: "",
      parameters: [
        {
          name: "flag",
          label: "Flag",
          description: "",
          placeholder: "",
          type: "boolean",
          required: false,
          hasDefault: true,
          default: true
        }
      ]
    };
    await params.refreshSchema("source");

    const saved = await run.saveCurrentProfile("My profile");

    assert.equal(saved?.name, "My profile");
    assert.equal(transport.saves.length, 1);
    assert.equal(transport.saves[0]?.name, "My profile");
    assert.equal(transport.saves[0]?.deviceSerial, "S1");
    assert.equal(transport.saves[0]?.target, "com.example.target");
    assert.equal(transport.saves[0]?.scriptSource, "Java.perform(() => {});");
    assert.deepEqual(transport.saves[0]?.variables, { flag: "true" });
  });

  it("re-runs the last profile through the same gate and terminal line", async () => {
    transport.profiles = [profile({ id: "profile-1", target: "com.example.demo" })];
    await profiles.refreshProfiles();
    await run.runProfile(transport.profiles[0] as Profile);
    assert.equal(transport.starts.length, 1);

    const outcome = await run.runLastProfile();

    assert.equal(outcome.status, "started");
    assert.equal(transport.starts.length, 2);
    assert.equal(transport.starts[1]?.target, "com.example.demo");
    assert.equal(run.runActiveProfileId.value, "profile-1");
    assert.match(
      workbench.workbenchLines.value.at(-1)?.message ?? "",
      /^session session-2 · attach com\.example\.demo$/
    );
  });

  it("gates a one-click repeat exactly like Inject", async () => {
    transport.profiles = [profile({ id: "profile-1" })];
    await profiles.refreshProfiles();
    await run.runProfile(transport.profiles[0] as Profile);

    preflight.setAutoBeforeInject(true);
    transport.preflight = report(false, "server");

    const outcome = await run.runLastProfile();

    assert.equal(outcome.status, "blocked");
    assert.equal(transport.starts.length, 1);
    assert.equal(workbench.workbenchPreflightOpen.value, true);
  });

  it("refuses to run last before any profile ran", async () => {
    const outcome = await run.runLastProfile();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
    assert.match(workbench.workbenchLines.value.at(-1)?.message ?? "", /No run profile/);
  });
});

describe("frida-server connection guard", () => {
  it("blocks injection and surfaces an actionable guard when frida-server is stopped", async () => {
    transport.serverStatus = {
      state: "stopped",
      pid: null,
      path: null,
      serverVersion: null,
      cliVersion: "17.2.17",
      versionMatch: false,
      error: "frida-server is not running on the device"
    };
    await device.refreshServerStatus();

    assert.equal(run.runFridaReady.value, false);
    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
    assert.equal(run.runGuard.value?.kind, "server-stopped");

    // Once the server is running and matches, the guard clears automatically.
    transport.serverStatus = SERVER;
    await device.refreshServerStatus();
    assert.equal(run.runFridaReady.value, true);
    assert.equal(run.runGuard.value, null);
  });

  it("blocks injection when frida-server version mismatches the desktop CLI", async () => {
    transport.serverStatus = {
      state: "mismatch",
      pid: "99",
      path: "/data/local/tmp/frida-server",
      serverVersion: "17.16.4",
      cliVersion: "16.5.5",
      versionMatch: false,
      error: "The desktop CLI is 16.5.5 but the device server is 17.16.4"
    };
    await device.refreshServerStatus();

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
    assert.equal(run.runGuard.value?.kind, "server-mismatch");
    assert.equal(run.runGuard.value?.serverVersion, "17.16.4");
    assert.equal(run.runGuard.value?.cliVersion, "16.5.5");
  });
});

describe("remote connection", () => {
  const REMOTE = {
    mode: "remote",
    remoteHost: "127.0.0.1:7891",
    token: "s3cret"
  } as const;

  /** Puts the workbench in remote mode with no USB device selected at all. */
  function useRemote(): void {
    workspace.applySettings(settingsDocument({ ...REMOTE }));
    device.clearDevices();
  }

  it("carries the endpoint in the pre-flight context with nothing selected", () => {
    useRemote();

    const context = run.preflightContext();

    assert.equal(context?.serial, "");
    assert.equal(context?.remoteHost, "127.0.0.1:7891");
    assert.equal(context?.target?.value, "com.example.target");
    assert.equal(run.runCanInject.value, true);
  });

  it("injects over the endpoint without a USB device", async () => {
    useRemote();

    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.equal(transport.starts.length, 1);
    assert.equal(transport.starts[0]?.serial, "");
    assert.equal(transport.starts[0]?.remoteHost, "127.0.0.1:7891");
    assert.equal(run.runSessionLive.value, true);
  });

  it("runs the pre-flight gate against the endpoint", async () => {
    useRemote();
    preflight.setAutoBeforeInject(true);

    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.equal(transport.preflightCalls, 1);
    assert.equal(transport.preflightRequests[0]?.serial, "");
    assert.equal(transport.preflightRequests[0]?.remoteHost, "127.0.0.1:7891");
  });

  it("blocks when the endpoint has no running frida-server", async () => {
    useRemote();
    transport.serverStatus = {
      state: "stopped",
      pid: null,
      path: null,
      serverVersion: null,
      cliVersion: "17.2.17",
      versionMatch: false,
      error: null
    };

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
    assert.equal(run.runGuard.value?.kind, "server-stopped");
  });

  it("still refuses without a device in USB mode", async () => {
    device.clearDevices();

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.equal(transport.starts.length, 0);
    assert.equal(run.runCanInject.value, false);
    // No context is built at all, so the refusal is the request guard rather than
    // the server guard: there is nothing to address.
    assert.equal(run.preflightContext(), null);
  });
});

describe("gadget connection", () => {
  /**
   * Puts the workbench on a Gadget.
   *
   * `withDevice` keeps a USB serial selected, which is a real state — the app
   * under test is a repackaged build, and the phone it came from may still be
   * plugged in — and is what lets the platform reach the pre-flight context.
   */
  function useGadget(withDevice = false): void {
    workspace.applySettings(
      settingsDocument({ mode: "gadget", remoteHost: "", token: "" })
    );
    if (!withDevice) {
      device.clearDevices();
      assert.equal(device.deviceSelectedSerial.value, null);
    }
  }

  it("fills the one target a gadget exposes in a single action", () => {
    run.chooseTarget("pid", "4242");
    run.setRunMode("spawn");

    run.applyGadgetTarget();

    assert.equal(run.runMode.value, "attach");
    assert.equal(run.runTargetKind.value, "name");
    assert.equal(run.runTargetValue.value, "Gadget");
  });

  it("defaults a blank target to Gadget, attach, and the loopback endpoint", async () => {
    useGadget();
    run.chooseTarget("name", "   ");

    const request = run.sessionRequest();

    assert.equal(request?.serial, "");
    assert.equal(request?.remoteHost, "127.0.0.1:27042");
    assert.equal(request?.isGadget, true);
    assert.equal(request?.mode, "attach");
    assert.equal(request?.targetKind, "name");
    assert.equal(request?.target, "Gadget");
    assert.equal(run.runCanInject.value, true, "a blank target is complete here");

    const outcome = await run.inject();

    assert.equal(outcome.status, "started");
    assert.equal(transport.starts.length, 1);
    assert.equal(transport.starts[0]?.target, "Gadget");
  });

  it("refuses spawn, because the gadget is already loaded", async () => {
    useGadget();
    run.applyGadgetTarget();
    run.setRunMode("spawn");

    const outcome = await run.inject();

    assert.equal(outcome.status, "unavailable");
    assert.match(
      outcome.status === "unavailable" ? outcome.reason : "",
      /only supports Attach/
    );
    assert.equal(transport.starts.length, 0);
  });

  it("carries isGadget and the empty platform in the pre-flight context", () => {
    useGadget();
    run.applyGadgetTarget();

    const context = run.preflightContext();

    assert.equal(context?.serial, "");
    assert.equal(context?.remoteHost, "127.0.0.1:27042");
    assert.equal(context?.isGadget, true);
    assert.equal(context?.platform, null);
    assert.deepEqual(context?.target, { kind: "name", value: "Gadget" });
  });

  it("carries the platform of a device that is still plugged in", () => {
    useGadget(true);
    run.applyGadgetTarget();

    assert.equal(run.preflightContext()?.platform, "android");
  });

  it("saves the default gadget target into a profile", async () => {
    useGadget();
    run.applyGadgetTarget();

    await run.saveCurrentProfile("Gadget run");

    assert.equal(transport.saves.length, 1);
    assert.equal(transport.saves[0]?.target, "Gadget");
    assert.equal(transport.saves[0]?.targetKind, "name");
    assert.equal(transport.saves[0]?.deviceSerial, "");
  });
});

describe("extra CLI flags", () => {
  it("sends no flag list while the field is empty", () => {
    const request = run.sessionRequest();

    assert.equal(request !== null && "extraArgs" in request, false);
  });

  it("tokenises the field and sends the flags with the request", async () => {
    run.setRunExtraArgs(`-o "out put.log" --runtime=v8`);

    assert.deepEqual(run.runExtraArgs.value, ["-o", "out put.log", "--runtime=v8"]);

    await run.inject();

    assert.deepEqual(transport.starts[0]?.extraArgs, ["-o", "out put.log", "--runtime=v8"]);
  });

  it("formats a list back into the one-line field", () => {
    run.setRunExtraArgsList(["-o", "C:/my logs/out.log"]);

    assert.equal(run.runExtraArgsRaw.value, '-o "C:/my logs/out.log"');
    assert.deepEqual(run.runExtraArgs.value, ["-o", "C:/my logs/out.log"]);
  });
});

describe("re-inject the current code", () => {
  it("falls back to inject when no session is running here", async () => {
    const outcome = await run.reinjectCurrentCode();

    assert.equal(outcome.status, "started");
    assert.equal(transport.starts.length, 1);
    assert.equal(transport.restarts.length, 0);
  });

  it("restarts the current session with the document on screen", async () => {
    await run.inject();
    const id = run.runSession.value?.sessionId;

    editor.setEditorSource("Java.perform(() => console.log('edited'));");
    editor.setEditorName("edited.js");
    run.setRunExtraArgs("--runtime=v8");

    const outcome = await run.reinjectCurrentCode();

    assert.equal(outcome.status, "started");
    assert.equal(transport.restarts.length, 1);
    assert.equal(transport.restarts[0]?.sessionId, id);
    assert.equal(transport.restarts[0]?.scriptSource, "Java.perform(() => console.log('edited'));");
    assert.equal(transport.restarts[0]?.scriptName, "edited.js");
    assert.deepEqual(transport.restarts[0]?.extraArgs, ["--runtime=v8"]);
    assert.equal(run.runSession.value?.sessionId, "restarted-1");
    assert.match(workbench.workbenchLines.value.at(-1)?.message ?? "", /restarted-1/);
  });

  it("sends the document the editor holds, not a replay of the original request", async () => {
    await run.inject();

    // `reinject` still replays the original request verbatim; only the
    // current-code shortcut sends overrides.
    await run.reinjectCurrentCode();

    assert.deepEqual(transport.restarts[0], {
      sessionId: "session-1",
      scriptSource: "Java.perform(() => {});",
      scriptName: "hook.js",
      values: {},
      extraArgs: []
    });
  });
});

describe("extra flags on profiles", () => {
  it("restores a profile's flags into the field", async () => {
    run.setRunExtraArgs("--runtime=qjs");

    await run.applyProfile(profile({ extraArgs: ["-o", "out put.log"] }));

    assert.deepEqual(run.runExtraArgs.value, ["-o", "out put.log"]);
  });

  it("clears the field when a profile carries no flags", async () => {
    run.setRunExtraArgs("--runtime=qjs");

    await run.applyProfile(profile());

    assert.equal(run.runExtraArgsRaw.value, "");
    assert.deepEqual(run.runExtraArgs.value, []);
  });

  it("saves the current flags with the profile", async () => {
    run.setRunExtraArgs("--runtime=v8 --no-pause");

    await run.saveCurrentProfile("With flags");

    assert.deepEqual(transport.saves.at(-1)?.extraArgs, ["--runtime=v8", "--no-pause"]);
  });
});
