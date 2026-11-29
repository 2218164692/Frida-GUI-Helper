/**
 * `@frida-gui` form rules.
 *
 * The cases that matter are the ones a form gets wrong silently: a declared
 * `false`/`0`/`""` default read as "no default", a value carried into a schema
 * that no longer declares it, and a number leaving the form as a string.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { ParameterSchema, ScriptParameter } from "../ipc/types.ts";
import {
  applyStoredParameterValues,
  coerceParameterValue,
  declaredDefault,
  defaultParameterValues,
  initialParameterValue,
  isBlankValue,
  missingRequiredParameters,
  numberDraftIssue,
  parameterProblemMessage,
  parseNumberDraft,
  profileParameterValues,
  reconcileParameterValues,
  resolveParameterIssue,
  retypedParameters,
  submittedParameterValues,
  validateParameterValue,
  valueFromDraft,
  type ParameterIssue
} from "./param-form.ts";

function parameter(overrides: Partial<ScriptParameter> = {}): ScriptParameter {
  return {
    name: "targetClass",
    label: "Target class",
    type: "string",
    required: false,
    hasDefault: false,
    ...overrides
  };
}

const SCHEMA: ParameterSchema = {
  name: "Demo",
  description: "Demo parameters",
  parameters: [
    parameter({ name: "targetClass", label: "Target class", required: true }),
    parameter({ name: "retries", label: "Retries", type: "number", hasDefault: true, default: 0 }),
    parameter({
      name: "verbose",
      label: "Verbose",
      type: "boolean",
      hasDefault: true,
      default: false
    }),
    parameter({
      name: "tag",
      label: "Tag",
      type: "string",
      hasDefault: true,
      default: ""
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

describe("declared defaults", () => {
  it("honours falsy defaults when hasDefault is set", () => {
    assert.equal(declaredDefault(SCHEMA.parameters[1] as ScriptParameter), 0);
    assert.equal(declaredDefault(SCHEMA.parameters[2] as ScriptParameter), false);
    assert.equal(declaredDefault(SCHEMA.parameters[3] as ScriptParameter), "");
  });

  it("treats an omitted default as absent even when `default` is present", () => {
    const omitted = parameter({ hasDefault: false, default: "shadow" });
    assert.equal(declaredDefault(omitted), undefined);
  });

  it("falls back per type when nothing is declared", () => {
    assert.equal(initialParameterValue(parameter()), "");
    assert.equal(initialParameterValue(parameter({ type: "boolean" })), false);
    assert.equal(initialParameterValue(parameter({ type: "number" })), "");
    assert.equal(initialParameterValue(parameter({ type: "select", options: ["a"] })), "");
  });

  it("builds every declared default for a reset", () => {
    assert.deepEqual(defaultParameterValues(SCHEMA), {
      targetClass: "",
      retries: 0,
      verbose: false,
      tag: "",
      mode: "safe"
    });
  });

  it("ignores a default the declared type cannot represent", () => {
    const broken = parameter({ type: "number", hasDefault: true, default: "not-a-number" });
    assert.equal(initialParameterValue(broken), "");
  });
});

describe("coercion", () => {
  it("parses numbers from strings and rejects NaN", () => {
    assert.equal(coerceParameterValue(parameter({ type: "number" }), " 42 "), 42);
    assert.equal(coerceParameterValue(parameter({ type: "number" }), "abc"), undefined);
    assert.equal(coerceParameterValue(parameter({ type: "number" }), Number.NaN), undefined);
    assert.equal(coerceParameterValue(parameter({ type: "number" }), Number.POSITIVE_INFINITY), undefined);
  });

  it("maps the boolean spellings a profile stores", () => {
    const flag = parameter({ type: "boolean" });
    assert.equal(coerceParameterValue(flag, "true"), true);
    assert.equal(coerceParameterValue(flag, "false"), false);
    assert.equal(coerceParameterValue(flag, true), true);
    assert.equal(coerceParameterValue(flag, "yes"), undefined);
  });

  it("rejects a select value the schema does not declare", () => {
    const select = parameter({ type: "select", options: ["fast", "safe"] });
    assert.equal(coerceParameterValue(select, "fast"), "fast");
    assert.equal(coerceParameterValue(select, "turbo"), undefined);
  });

  it("stringifies anything a text field can hold", () => {
    assert.equal(coerceParameterValue(parameter(), 7), "7");
    assert.equal(coerceParameterValue(parameter(), undefined), undefined);
  });

  it("parses a number draft and refuses an empty or partial one", () => {
    assert.equal(parseNumberDraft("16"), 16);
    assert.equal(parseNumberDraft(" 1.5 "), 1.5);
    assert.equal(parseNumberDraft(""), null);
    assert.equal(parseNumberDraft("1e"), null);
  });
});

describe("reconciliation", () => {
  it("keeps values whose name survived and drops the rest", () => {
    const previous = {
      targetClass: "com.example.Main",
      retries: "5",
      removed: "x",
      mode: "turbo"
    };

    assert.deepEqual(reconcileParameterValues(SCHEMA, previous), {
      targetClass: "com.example.Main",
      retries: 5,
      verbose: false,
      tag: "",
      mode: "safe"
    });
  });

  it("starts from the declared defaults when nothing is known", () => {
    assert.deepEqual(reconcileParameterValues(SCHEMA), defaultParameterValues(SCHEMA));
  });

  it("forgets everything when the script declares nothing", () => {
    assert.deepEqual(reconcileParameterValues(null, { targetClass: "x" }), {});
  });

  it("applies stored profile strings on top of the current values", () => {
    const values = reconcileParameterValues(SCHEMA);
    const next = applyStoredParameterValues(SCHEMA, values, {
      retries: "9",
      verbose: "true",
      mode: "fast"
    });

    assert.equal(next.retries, 9);
    assert.equal(next.verbose, true);
    assert.equal(next.mode, "fast");
    assert.equal(next.targetClass, "");
  });

  it("holds raw profile strings while no schema is known", () => {
    const next = applyStoredParameterValues(null, {}, { retries: "4", verbose: "true" });
    assert.equal(next.retries, "4");
    assert.equal(next.verbose, "true");
  });
});

describe("validation", () => {
  it("reports a missing required value and accepts a blank optional one", () => {
    const required = SCHEMA.parameters[0] as ScriptParameter;
    assert.deepEqual(validateParameterValue(required, ""), {
      name: "targetClass",
      kind: "required",
      message: "Target class is required"
    });
    assert.equal(validateParameterValue(parameter(), ""), null);
  });

  it("rejects a non-numeric number and an undeclared option", () => {
    const number = parameter({ name: "retries", label: "Retries", type: "number", hasDefault: true });
    assert.equal(validateParameterValue(number, 3)?.kind, undefined);
    assert.equal(validateParameterValue(number, "many")?.kind, "number");

    const select = parameter({
      name: "mode",
      label: "Mode",
      type: "select",
      options: ["fast", "safe"]
    });
    assert.equal(validateParameterValue(select, "safe"), null);
    assert.equal(validateParameterValue(select, "turbo")?.kind, "option");
  });

  it("hints at the number box that holds an unrepresentable draft", () => {
    const number = parameter({ name: "retries", label: "Retries", type: "number" });
    assert.equal(numberDraftIssue(number, "12"), null);
    assert.equal(numberDraftIssue(number, "1e")?.kind, "number");
    assert.equal(numberDraftIssue(number, ""), null);

    const requiredNumber = parameter({ name: "retries", label: "Retries", type: "number", required: true });
    assert.equal(numberDraftIssue(requiredNumber, "")?.kind, "required");
  });

  it("lists the required parameters that still have no value", () => {
    const values = reconcileParameterValues(SCHEMA);
    assert.deepEqual(
      missingRequiredParameters(SCHEMA, values).map((entry) => entry.name),
      ["targetClass"]
    );

    values.targetClass = "com.example.Main";
    assert.deepEqual(missingRequiredParameters(SCHEMA, values), []);
  });
});

describe("serialization", () => {
  it("submits typed values and drops blank optionals", () => {
    const values = reconcileParameterValues(SCHEMA, {
      targetClass: "com.example.Main",
      retries: "2",
      verbose: true,
      tag: "",
      mode: "fast"
    });

    assert.deepEqual(submittedParameterValues(SCHEMA, values), {
      targetClass: "com.example.Main",
      retries: 2,
      verbose: true,
      mode: "fast"
    });
  });

  it("keeps false and zero, which are values rather than absence", () => {
    const values = reconcileParameterValues(SCHEMA, {
      targetClass: "com.example.Main",
      retries: 0,
      verbose: false
    });

    const submitted = submittedParameterValues(SCHEMA, values);
    assert.equal(submitted.verbose, false);
    assert.equal(submitted.retries, 0);
  });

  it("drops a whitespace-only optional string from the payload", () => {
    const values = { ...defaultParameterValues(SCHEMA), tag: "   " };

    assert.equal("tag" in submittedParameterValues(SCHEMA, values), false);
  });

  it("serialises profile variables as strings", () => {
    const submitted = submittedParameterValues(SCHEMA, {
      targetClass: "com.example.Main",
      retries: 2,
      verbose: false,
      mode: "safe"
    });

    assert.deepEqual(profileParameterValues(submitted), {
      targetClass: "com.example.Main",
      retries: "2",
      verbose: "false",
      mode: "safe"
    });
  });

  it("submits nothing for a script without a schema", () => {
    assert.deepEqual(submittedParameterValues(null, { stale: "x" }), {});
  });
});

describe("blanks and drafts", () => {
  it("treats a whitespace-only string as blank, and keeps zero and false as values", () => {
    assert.equal(isBlankValue("   "), true);
    assert.equal(isBlankValue("\n\t"), true);
    assert.equal(isBlankValue(" x "), false);
    assert.equal(isBlankValue(0), false);
    assert.equal(isBlankValue(false), false);
  });

  it("keeps a required string made of spaces missing, matching the Rust validator", () => {
    const required = SCHEMA.parameters[0] as ScriptParameter;

    assert.equal(validateParameterValue(required, "   ")?.kind, "required");
    assert.deepEqual(
      missingRequiredParameters(SCHEMA, { ...defaultParameterValues(SCHEMA), targetClass: "  " }).map(
        (entry) => entry.name
      ),
      ["targetClass"]
    );
  });

  it("commits a blank for a cleared or unrepresentable number draft", () => {
    const number = parameter({ type: "number", hasDefault: true, default: 16 });

    assert.equal(valueFromDraft(number, ""), "");
    assert.equal(valueFromDraft(number, "1e"), "");
    assert.equal(valueFromDraft(number, " 16 "), 16);
  });

  it("commits a blank for a select draft that declares no option", () => {
    const select = parameter({
      type: "select",
      options: ["fast", "safe"],
      hasDefault: true,
      default: "fast"
    });

    assert.equal(valueFromDraft(select, ""), "");
    assert.equal(valueFromDraft(select, "safe"), "safe");
    assert.equal(valueFromDraft(select, "turbo"), "");
  });

  it("reports the draft's own issue instead of the blank it committed", () => {
    const number = parameter({ name: "retries", label: "Retries", type: "number", required: true });

    assert.equal(resolveParameterIssue(number, "", "1e")?.kind, "number");
    assert.equal(resolveParameterIssue(number, "", "")?.kind, "required");
    assert.equal(resolveParameterIssue(number, 4, "4"), null);

    const optional = parameter({ type: "number" });
    assert.equal(resolveParameterIssue(optional, "", ""), null);
  });

  it("keeps an explicitly cleared value blank across a re-parse", () => {
    const previous = reconcileParameterValues(SCHEMA);
    previous.retries = "";

    const next = reconcileParameterValues(SCHEMA, previous);

    assert.equal(next.retries, "");
    assert.equal(reconcileParameterValues(SCHEMA, { ...previous, gone: "" }).gone, undefined);
  });

  it("still applies the declared default to a parameter the previous map never had", () => {
    assert.equal(reconcileParameterValues(SCHEMA, { targetClass: "x" }).retries, 0);
  });

  it("resolves a blank boolean entry to its declared default instead of keeping ''", () => {
    const flagSchema: ParameterSchema = {
      name: "Flags",
      description: "",
      parameters: [
        parameter({
          name: "logging",
          label: "Logging",
          type: "boolean",
          hasDefault: true,
          default: true
        }),
        parameter({ name: "verbose", label: "Verbose", type: "boolean" })
      ]
    };

    const next = reconcileParameterValues(flagSchema, { logging: "", verbose: "" });

    assert.equal(next.logging, true);
    assert.equal(next.verbose, false);
  });

  it("names the parameters whose declared type changed between schemas", () => {
    const retyped: ParameterSchema = {
      ...SCHEMA,
      parameters: SCHEMA.parameters.map((entry) =>
        entry.name === "retries" ? { ...entry, type: "string" as const } : entry
      )
    };

    assert.deepEqual(retypedParameters(SCHEMA, retyped), ["retries"]);
    assert.deepEqual(retypedParameters(SCHEMA, SCHEMA), []);
    assert.deepEqual(retypedParameters(null, retyped), []);
    assert.deepEqual(retypedParameters(SCHEMA, null), []);
  });
});

describe("parameter problem message", () => {
  const required = parameter({ name: "targetClass", label: "Target class", required: true });
  const missingIssue: ParameterIssue = {
    name: "targetClass",
    kind: "required",
    message: "Target class is required"
  };

  it("names a missing required value by its label", () => {
    assert.equal(
      parameterProblemMessage([missingIssue], [required]),
      "Fill in the required parameters: Target class."
    );
  });

  it("names an invalid optional value by the message its control shows", () => {
    const issue: ParameterIssue = {
      name: "maxHits",
      kind: "number",
      message: "Max hits must be a number"
    };

    assert.equal(
      parameterProblemMessage([issue], []),
      "Fix these parameters first: Max hits must be a number."
    );
  });

  it("lists an invalid value once, not again as missing", () => {
    const retries = parameter({ name: "retries", label: "Retries", type: "number", required: true });
    const issue: ParameterIssue = {
      name: "retries",
      kind: "number",
      message: "Retries must be a number"
    };

    assert.equal(
      parameterProblemMessage([issue], [retries, required]),
      "Fix these parameters first: Retries must be a number; fill in Target class."
    );
  });

  it("falls back when nothing is reported", () => {
    assert.equal(parameterProblemMessage([], []), "The script's parameters are not valid yet.");
  });
});
