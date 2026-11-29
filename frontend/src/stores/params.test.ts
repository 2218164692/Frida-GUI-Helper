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
