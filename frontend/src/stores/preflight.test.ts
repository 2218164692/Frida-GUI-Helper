/**
 * Pre-flight store: two callers share one run, a report is only reused for the
 * device it names, and the pre-inject gate never runs when the preference is off.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { PreflightReport, PreflightRequest } from "../ipc/types.ts";

function report(serial: string, ready = true): PreflightReport {
  return {
    ready,
    deviceSerial: serial,
    abi: "arm64-v8a",
    cliVersion: "17.2.17",
    serverVersion: "17.2.17",
    serverPath: null,
    targetAvailable: true,
    checkedAt: "2025-01-01T00:00:00.000Z",
    checks: []
  };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  run: async (_request: PreflightRequest): Promise<PreflightReport> => report("A"),
  repair: async (): Promise<PreflightReport> => report("A"),
  runs: 0,
  repairs: 0,
  requests: [] as PreflightRequest[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    preflightRun: (request: PreflightRequest) => {
      transport.runs += 1;
      transport.requests.push(request);
      return transport.run(request);
    },
    preflightRepair: () => {
      transport.repairs += 1;
      return transport.repair();
    }
  }
});

const store = await import("./preflight.ts");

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
  transport.runs = 0;
  transport.repairs = 0;
  transport.requests = [];
  transport.run = async (request) => report(request.serial ?? "");
  transport.repair = async () => report("A");
  store.clearPreflight();
  store.setAutoBeforeInject(false);
});

describe("runPreflight", () => {
  it("stores the report and clears the running flag", async () => {
    const next = await store.runPreflight({ serial: "A" });

    assert.equal(next?.deviceSerial, "A");
    assert.equal(store.preflightReport.value?.deviceSerial, "A");
    assert.equal(store.preflightRunning.value, false);
    assert.equal(store.preflightReady.value, true);
  });

  it("shares one run between concurrent callers for the same device", async () => {
    const pending = deferred<PreflightReport>();
    transport.run = () => pending.promise;

    const first = store.runPreflight({ serial: "A" });
    const second = store.runPreflight({ serial: "A" });

    assert.equal(transport.runs, 1);
    pending.resolve(report("A"));
    const [left, right] = await Promise.all([first, second]);

    assert.equal(left?.deviceSerial, "A");
    assert.equal(right?.deviceSerial, "A");
    assert.equal(transport.runs, 1);
  });

  it("queues a second run when the first belongs to another device", async () => {
    const pending = deferred<PreflightReport>();
    transport.run = (request) =>
      request.serial === "A" ? pending.promise : Promise.resolve(report("B"));

    const first = store.runPreflight({ serial: "A" });
    const second = store.runPreflight({ serial: "B" });

    assert.equal(transport.runs, 1);
    pending.resolve(report("A"));
    const [, right] = await Promise.all([first, second]);

    assert.equal(transport.runs, 2);
    assert.equal(right?.deviceSerial, "B");
    assert.equal(store.preflightReport.value?.deviceSerial, "B");
  });

  it("does not join an in-flight run for a different target on the same device", async () => {
    const pending = deferred<PreflightReport>();
    transport.run = (request) =>
      request.target?.value === "1" ? pending.promise : Promise.resolve(report("A"));

    const first = store.runPreflight({
      serial: "A",
      target: { kind: "pid", value: "1" }
    });
    const second = store.runPreflight({
      serial: "A",
      target: { kind: "pid", value: "2" }
    });

    assert.equal(transport.runs, 1);
    pending.resolve(report("A"));
    await Promise.all([first, second]);

    assert.equal(transport.runs, 2);
    assert.deepEqual(
      transport.requests.map((request) => request.target?.value),
      ["1", "2"]
    );
  });

  it("does not join an in-flight run when the mode differs", async () => {
    const pending = deferred<PreflightReport>();
    transport.run = (request) =>
      request.mode === "spawn" ? pending.promise : Promise.resolve(report("A"));

    const first = store.runPreflight({ serial: "A", mode: "spawn" });
    const second = store.runPreflight({ serial: "A", mode: "attach" });

    assert.equal(transport.runs, 1);
    pending.resolve(report("A"));
    await Promise.all([first, second]);

    assert.equal(transport.runs, 2);
  });

  it("reports a failed run without discarding the previous report", async () => {
    await store.runPreflight({ serial: "A" });

    transport.run = async () => {
      throw new Error("adb disappeared");
    };
    const next = await store.runPreflight({ serial: "A" });

    assert.equal(next, null);
    assert.equal(store.preflightReport.value?.deviceSerial, "A");
    assert.equal(store.preflightError.value?.message, "adb disappeared");
  });
});

describe("ensurePreflight", () => {
  it("reuses the report for the same serial, mode, target, and server path", async () => {
    const request: PreflightRequest = {
      serial: "A",
      mode: "attach",
      target: { kind: "pid", value: "1" },
      serverPath: "/data/local/tmp/frida-server"
    };
    await store.runPreflight(request);

    const next = await store.ensurePreflight(request);

    assert.equal(next?.deviceSerial, "A");
    assert.equal(transport.runs, 1);
  });

  it("runs again for a different device", async () => {
    await store.runPreflight({ serial: "A" });

    const next = await store.ensurePreflight({ serial: "B" });

    assert.equal(next?.deviceSerial, "B");
    assert.equal(transport.runs, 2);
  });

  it("runs again when the target changes on the same device", async () => {
    await store.runPreflight({ serial: "A", target: { kind: "pid", value: "1" } });

    const next = await store.ensurePreflight({
      serial: "A",
      target: { kind: "pid", value: "2" }
    });

    assert.equal(next?.deviceSerial, "A");
    assert.equal(transport.runs, 2);
    assert.equal(
      store.preflightReportFor({ serial: "A", target: { kind: "pid", value: "1" } }),
      null
    );
  });

  it("runs again when the mode or server path changes", async () => {
    await store.runPreflight({ serial: "A", mode: "attach" });

    await store.ensurePreflight({ serial: "A", mode: "spawn" });
    await store.ensurePreflight({
      serial: "A",
      mode: "spawn",
      serverPath: "/data/local/tmp/other-server"
    });

    assert.equal(transport.runs, 3);
  });
});

describe("report lookup", () => {
  it("returns a report only for the context it was produced for", async () => {
    const request: PreflightRequest = {
      serial: "A",
      mode: "attach",
      target: { kind: "package", value: "com.example.target" }
    };
    await store.runPreflight(request);

    assert.equal(store.preflightReportFor(request)?.deviceSerial, "A");
    assert.equal(
      store.preflightReportFor({
        serial: "A",
        target: { kind: "package", value: "com.example.other" }
      }),
      null
    );
    assert.equal(store.preflightReportFor({ serial: "B" }), null);
    assert.equal(store.preflightReportFor(null), null);
  });

  it("drops the lookup when the report is cleared", async () => {
    await store.runPreflight({ serial: "A" });
    store.clearPreflight();

    assert.equal(store.preflightReportFor({ serial: "A" }), null);
  });
});

describe("preflightBeforeInject", () => {
  it("does nothing when the preference is off", async () => {
    const next = await store.preflightBeforeInject({ serial: "A" });
    assert.equal(next, null);
    assert.equal(transport.runs, 0);
  });

  it("runs and returns the report when the preference is on", async () => {
    store.setAutoBeforeInject(true);
    transport.run = async () => report("A", false);

    const next = await store.preflightBeforeInject({ serial: "A" });

    assert.equal(next?.ready, false);
    assert.equal(transport.runs, 1);
  });
});

describe("repairCheck", () => {
  it("stores the fresh report and clears the repairing flag", async () => {
    transport.repair = async () => report("A");

    const next = await store.repairCheck("server", { serial: "A" });

    assert.equal(next?.deviceSerial, "A");
    assert.equal(transport.repairs, 1);
    assert.equal(store.preflightRepairingId.value, null);
  });

  it("refuses a second repair while one is in flight", async () => {
    const pending = deferred<PreflightReport>();
    transport.repair = () => pending.promise;

    const first = store.repairCheck("server", { serial: "A" });
    const second = await store.repairCheck("root", { serial: "A" });

    assert.equal(transport.repairs, 1);
    assert.equal(second, null);
    pending.resolve(report("A"));
    await first;
  });
});
