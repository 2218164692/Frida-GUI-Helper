/**
 * Diagnostics store behaviour: the destination gate, the one command call, and
 * the redaction count the panel reports back.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { AppError, BundleOutcome, BundleRequest } from "../ipc/types.ts";

const REFUSED: AppError = {
  code: "storage_io",
  message: "the destination directory does not exist",
  detail: null,
  recovery: null,
  retryable: false
};

const ANSWER: BundleOutcome = {
  path: "E:/tmp/frida-diagnostics.zip",
  sizeBytes: 8192,
  redactions: 27
};

const transport = {
  requests: [] as BundleRequest[],
  answer: async (_request: BundleRequest): Promise<BundleOutcome> => ANSWER,
  notes: [] as { message: string; level: string }[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    diagnosticsBundle: (request: BundleRequest) => {
      transport.requests.push(request);
      return transport.answer(request);
    }
  }
});

mock.module("./workbench.ts", {
  namedExports: {
    recordNote: (message: string, level = "info") => {
      transport.notes.push({ message, level });
    }
  }
});

const store = await import("./diagnostics.ts");

beforeEach(() => {
  transport.requests = [];
  transport.notes = [];
  transport.answer = async () => ANSWER;
  store.setBundleDestination("");
  store.clearBundleOutcome();
});

describe("the destination gate", () => {
  it("does nothing, and calls nothing, while the field is empty", async () => {
    assert.equal(await store.exportBundle(), null);
    assert.deepEqual(transport.requests, []);
    assert.equal(store.bundleBusy.value, false);
  });

  it("sends the trimmed destination the user typed", async () => {
    store.setBundleDestination("  E:/tmp/frida-diagnostics  ");

    await store.exportBundle();

    assert.deepEqual(transport.requests, [
      { destination: "E:/tmp/frida-diagnostics" } as BundleRequest
    ]);
  });
});

describe("a written bundle", () => {
  it("keeps the outcome, including how many values were redacted", async () => {
    store.setBundleDestination("E:/tmp/frida-diagnostics.zip");

    const answer = await store.exportBundle();

    assert.equal(answer?.redactions, 27);
    assert.equal(store.bundleOutcome.value?.sizeBytes, 8192);
    assert.equal(store.bundleError.value, null);
    assert.equal(store.bundleBusy.value, false);
    assert.match(transport.notes[0]?.message ?? "", /27 redactions/);
  });

  it("stays busy until the write settles", async () => {
    let settle: ((value: BundleOutcome) => void) | null = null;
    transport.answer = () =>
      new Promise<BundleOutcome>((resolve) => {
        settle = resolve;
      });
    store.setBundleDestination("E:/tmp/frida-diagnostics.zip");

    const running = store.exportBundle();
    assert.equal(store.bundleBusy.value, true);

    (settle as unknown as (value: BundleOutcome) => void)(ANSWER);
    await running;

    assert.equal(store.bundleBusy.value, false);
  });
});

describe("a refused write", () => {
  it("normalises the failure, keeps no outcome, and reports it once", async () => {
    transport.answer = async () => {
      throw REFUSED;
    };
    store.setBundleDestination("E:/missing/frida-diagnostics.zip");

    assert.equal(await store.exportBundle(), null);
    assert.equal(store.bundleError.value?.code, "storage_io");
    assert.equal(store.bundleOutcome.value, null);
    assert.equal(transport.notes.at(-1)?.level, "error");
  });

  it("clears the last answer when the destination changes", async () => {
    store.setBundleDestination("E:/tmp/frida-diagnostics.zip");
    await store.exportBundle();

    store.setBundleDestination("E:/tmp/other.zip");

    assert.equal(store.bundleOutcome.value, null);
    assert.equal(store.bundleError.value, null);
  });
});
