/**
 * Parameter store: defaults come from the schema, form input is coerced to the
 * declared type, and a required parameter with no value blocks the run.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { ParameterSchema, ScriptParameter, ScriptParseRequest } from "../ipc/types.ts";

function parameter(overrides: Partial<ScriptParameter> = {}): ScriptParameter {
  return {
    name: "targetClass",
    label: "Target class",
    description: "",
    placeholder: "",
    type: "string",
    required: false,
    hasDefault: false,
    ...overrides
  };
}

const SCHEMA: ParameterSchema = {
  name: "Demo script",
  description: "Parameters for the demo",
  parameters: [
    parameter({ name: "targetClass", label: "Target class", required: true }),
    parameter({
      name: "retries",
      label: "Retries",
      type: "number",
      hasDefault: true,
      default: 2
    }),
    parameter({
      name: "verbose",
      label: "Verbose",
      type: "boolean",
      hasDefault: true,
      default: false
    }),
    parameter({
      name: "mode",
      label: "Mode",
      type: "select",
      options: ["fast", "safe"],
      hasDefault: true,
      default: "safe"
    })
  ]
};

/** Mutable transport: each test swaps in the schema it needs. */
const transport = {
  schema: SCHEMA as ParameterSchema | null,
  parse: async (_request: ScriptParseRequest): Promise<ParameterSchema | null> =>
    transport.schema
};

mock.module("../ipc/client.ts", {
  namedExports: {
    scriptParse: (request: ScriptParseRequest) => transport.parse(request)
  }
});

const store = await import("./params.ts");

/** A promise a test resolves by hand, to hold a parse open. */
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
  transport.schema = SCHEMA;
  transport.parse = async () => transport.schema;
  store.resetParameters();
});

describe("schema refresh", () => {
  it("applies declared defaults and empty strings for required text", async () => {
    await store.refreshSchema("source");

    assert.deepEqual(store.parameterValuesState.value, {
      targetClass: "",
      retries: 2,
      verbose: false,
      mode: "safe"
    });
    assert.equal(store.parametersReady.value, false);
    assert.deepEqual(
      store.parameterMissingRequired.value.map((entry) => entry.name),
      ["targetClass"]
    );
  });

  it("keeps a value whose name survives a re-parse and drops the rest", async () => {
    await store.refreshSchema("source");
    store.setParameterValue("targetClass", "com.example.Main");
    store.setParameterValue("retries", "5");
    store.setParameterValue("removed", "x");

    transport.schema = {
      ...SCHEMA,
      parameters: SCHEMA.parameters.filter((entry) => entry.name !== "mode")
    };
    await store.refreshSchema("source");

    assert.equal(store.parameterValuesState.value.targetClass, "com.example.Main");
    assert.equal(store.parameterValuesState.value.retries, 5);
    assert.equal("removed" in store.parameterValuesState.value, false);
    assert.equal("mode" in store.parameterValuesState.value, false);
    assert.equal(store.parametersReady.value, true);
  });

  it("keeps the previous schema when parsing fails", async () => {
    await store.refreshSchema("source");
    transport.parse = async () => {
      throw new Error("metadata is malformed");
    };

    await store.refreshSchema("broken");

    assert.equal(store.parameterSchema.value?.name, "Demo script");
    assert.equal(store.parameterError.value?.message, "metadata is malformed");
  });

  it("treats a missing schema as no parameters and therefore ready", async () => {
    transport.schema = null;
    await store.refreshSchema("source");

    assert.equal(store.parameterSchema.value, null);
    assert.equal(store.parametersReady.value, true);
    assert.deepEqual(store.parameterValues.value, {});
  });
});

describe("debounce versus an explicit parse", () => {
  it("ignores a debounced refresh for the source an explicit parse is awaiting", async () => {
    const pending = deferred<ParameterSchema | null>();
    transport.parse = () => pending.promise;

    const explicit = store.refreshSchema("source-a");
    assert.equal(store.parametersParsing.value, true);

    // `ParameterBar.vue`'s always-mounted watcher fires for the very document
    // this parse is handling — exactly what a profile load produces.
    store.scheduleSchemaRefresh("source-a");

    pending.resolve(SCHEMA);
    await explicit;

    assert.equal(store.parameterSchema.value?.name, "Demo script");
    assert.equal(store.parametersParsing.value, false);
  });

  it("clears the parsing flag when the debounce invalidates a parse for another source", async () => {
    const pending = deferred<ParameterSchema | null>();
    transport.parse = () => pending.promise;

    const explicit = store.refreshSchema("source-a");
    assert.equal(store.parametersParsing.value, true);

    store.scheduleSchemaRefresh("source-b", 60_000);

    // Nothing is left to clear the flag when the stale answer lands, so the
    // debounce clears it now instead of leaving it true for the whole window.
    assert.equal(store.parametersParsing.value, false);

    pending.resolve(SCHEMA);
    await explicit;

    assert.equal(store.parameterSchema.value, null, "the answer belonged to another source");
    assert.equal(store.parametersParsing.value, false);

    store.resetParameters();
  });

  it("does not re-ask the backend for a source it has already parsed", async () => {
    let calls = 0;
    transport.parse = async () => {
      calls += 1;
      return SCHEMA;
    };

    await store.refreshSchema("source-a");
    store.scheduleSchemaRefresh("source-a", 60_000);

    assert.equal(calls, 1);

    store.resetParameters();
  });
});

describe("values", () => {
  beforeEach(async () => {
    await store.refreshSchema("source");
    store.setParameterValue("targetClass", "com.example.Main");
  });

  it("submits typed values, skipping empty optional strings", async () => {
    store.setParameterValue("retries", "7");
    store.setParameterValue("verbose", true);

    assert.deepEqual(store.parameterValues.value, {
      targetClass: "com.example.Main",
      retries: 7,
      verbose: true,
      mode: "safe"
    });
  });

  it("rejects an option that the schema does not declare", async () => {
    store.setParameterValue("mode", "turbo");
    assert.equal(store.parameterValuesState.value.mode, "safe");
  });

  it("coerces a stored profile's strings once the schema is known", async () => {
    store.applyStoredValues({ retries: "9", verbose: "true", mode: "fast" });

    assert.equal(store.parameterValuesState.value.retries, 9);
    assert.equal(store.parameterValuesState.value.verbose, true);
    assert.equal(store.parameterValuesState.value.mode, "fast");
  });

  it("keeps raw profile strings until a schema arrives, then coerces them", async () => {
    store.resetParameters();
    store.applyStoredValues({ retries: "4", verbose: "true" });
    assert.equal(store.parameterValuesState.value.retries, "4");

    await store.refreshSchema("source");

    assert.equal(store.parameterValuesState.value.retries, 4);
    assert.equal(store.parameterValuesState.value.verbose, true);
  });

  it("stores profile variables as strings", () => {
    assert.deepEqual(store.parameterValuesForProfile.value, {
      targetClass: "com.example.Main",
      retries: "2",
      verbose: "false",
      mode: "safe"
    });
  });
});

describe("draft edits", () => {
  beforeEach(async () => {
    await store.refreshSchema("source");
  });

  it("keeps a cleared optional number blank instead of restoring its default", async () => {
    store.setParameterDraft("retries", "");

    assert.equal(store.parameterValuesState.value.retries, "");
    assert.equal("retries" in store.parameterValues.value, false);

    // The 300 ms re-parse must not undo the clear while the user is typing.
    await store.refreshSchema("source");

    assert.equal(store.parameterValuesState.value.retries, "");
  });

  it("keeps a cleared optional select blank", async () => {
    store.setParameterDraft("mode", "");

    assert.equal(store.parameterValuesState.value.mode, "");
    assert.equal("mode" in store.parameterValues.value, false);

    await store.refreshSchema("source");

    assert.equal(store.parameterValuesState.value.mode, "");
  });

  it("commits a blank and reports a number issue for an unrepresentable draft", () => {
    store.setParameterDraft("retries", "1e");

    assert.equal(store.parameterValuesState.value.retries, "");
    assert.equal(store.parameterIssues.value.retries?.kind, "number");
    assert.equal(store.parameterDrafts.value.retries, "1e");

    // The inline hint and readiness are the same signal: Inject must not proceed
    // while an optional number box says its text is not a number.
    assert.equal(store.parametersReady.value, false);
  });

  it("commits a representable number draft and submits it", () => {
    store.setParameterDraft("retries", "7");

    assert.equal(store.parameterValuesState.value.retries, 7);
    assert.equal(store.parameterValues.value.retries, 7);
    assert.equal(store.parameterIssues.value.retries, undefined);
  });

  it("blocks readiness for a required number whose draft cannot be represented", async () => {
    transport.schema = {
      ...SCHEMA,
      parameters: [
        parameter({
          name: "retries",
          label: "Retries",
          type: "number",
          required: true,
          hasDefault: true,
          default: 8
        })
      ]
    };
    await store.refreshSchema("source");
    assert.equal(store.parametersReady.value, true);

    store.setParameterDraft("retries", "1e");
    assert.equal(store.parametersReady.value, false);
    assert.equal(store.parameterIssues.value.retries?.kind, "number");
    assert.equal("retries" in store.parameterValues.value, false);

    store.setParameterDraft("retries", "");
    assert.equal(store.parametersReady.value, false);
    assert.equal(store.parameterIssues.value.retries?.kind, "required");
  });

  it("treats a whitespace-only required string as missing", () => {
    store.setParameterDraft("targetClass", "   ");

    assert.equal(store.parametersReady.value, false);
    assert.equal(store.parameterIssues.value.targetClass?.kind, "required");
    assert.equal("targetClass" in store.parameterValues.value, false);
  });

  it("drops a stale number draft when the parameter becomes a string", async () => {
    store.setParameterDraft("retries", "1e");
    assert.equal(store.parameterDrafts.value.retries, "1e");

    transport.schema = {
      ...SCHEMA,
      parameters: SCHEMA.parameters.map((entry) =>
        entry.name === "retries"
          ? { ...entry, type: "string" as const, hasDefault: false, default: undefined }
          : entry
      )
    };
    await store.refreshSchema("source");

    assert.equal("retries" in store.parameterDrafts.value, false);
    assert.equal(store.parameterIssues.value.retries, undefined);
    assert.equal(store.parameterValuesState.value.retries, "");

    // The control is live again: a string edit is accepted and displayed.
    store.setParameterDraft("retries", "abc");
    assert.equal(store.parameterValuesState.value.retries, "abc");
    assert.equal("retries" in store.parameterDrafts.value, false);
    assert.equal(store.parameterIssues.value.retries, undefined);
  });

  it("drops a stale number draft when the parameter becomes a select", async () => {
    store.setParameterDraft("retries", "1e");

    transport.schema = {
      ...SCHEMA,
      parameters: SCHEMA.parameters.map((entry) =>
        entry.name === "retries"
          ? {
              ...entry,
              type: "select" as const,
              hasDefault: true,
              default: "fast",
              options: ["fast", "safe"]
            }
          : entry
      )
    };
    await store.refreshSchema("source");

    assert.equal("retries" in store.parameterDrafts.value, false);
    assert.equal(store.parameterValuesState.value.retries, "fast");

    store.setParameterDraft("retries", "safe");
    assert.equal(store.parameterValuesState.value.retries, "safe");
  });

  it("restores every declared default on reset and forgets the drafts", () => {
    store.setParameterDraft("retries", "");
    store.setParameterDraft("mode", "");

    store.resetParameterValues();

    assert.equal(store.parameterValuesState.value.retries, 2);
    assert.equal(store.parameterValuesState.value.mode, "safe");
    assert.deepEqual(store.parameterDrafts.value, {});
  });

  it("drops a draft whose parameter the schema no longer declares", async () => {
    store.setParameterDraft("retries", "1e");

    transport.schema = {
      ...SCHEMA,
      parameters: SCHEMA.parameters.filter((entry) => entry.name !== "retries")
    };
    await store.refreshSchema("source");

    assert.deepEqual(store.parameterDrafts.value, {});
    assert.equal(store.parameterIssues.value.retries, undefined);
  });
});
