/**
 * `@frida-gui` form rules: defaults, reconciliation, validation, and the typed
 * payload a session start submits.
 *
 * The Rust parser owns what a schema *means*; this module owns how a form
 * behaves around it. Three rules keep it honest:
 *
 * - `hasDefault` is the only signal that separates a declared `false`, `0`, or
 *   `""` from an omitted default, so a form never invents a value the script did
 *   not ask for;
 * - a value that the declared type cannot represent is rejected, not coerced
 *   into `NaN` or into `"false"`, so a rejected edit leaves the last good value
 *   in place;
 * - submission carries types, not strings: `session_start` validates against the
 *   same schema, so a number must leave here as a number.
 *
 * Pure: no Vue import, no `ipc/client` import. Only type-only DTO imports.
 */

import type { ParameterSchema, ScriptParameter } from "../ipc/types";

/** One value per declared parameter, keyed by parameter name. */
export type ParameterValues = Record<string, unknown>;

/** Why one control is unhappy, in the words the parameter bar shows. */
export type ParameterIssueKind = "required" | "number" | "option";

export interface ParameterIssue {
  name: string;
  kind: ParameterIssueKind;
  message: string;
}

/** A finite number, or `undefined` when the input cannot be one. */
export function finiteNumber(value: unknown): number | undefined {
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }

  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : undefined;
  }

  return undefined;
}

/**
 * Parses a number field's text.
 *
 * `null` means "not a number": an empty box is not zero, and a half-typed `1e`
 * is not one either. The component shows an inline hint instead of silently
 * submitting a default.
 */
export function parseNumberDraft(text: string): number | null {
  const trimmed = text.trim();
  if (trimmed === "") {
    return null;
  }

  return finiteNumber(trimmed) ?? null;
}

/**
 * Coerces one value into the declared type.
 *
 * `undefined` means "cannot be represented", which callers turn into the
 * declared default — never into a silently mangled string.
 */
export function coerceParameterValue(
  parameter: ScriptParameter,
  value: unknown
): unknown | undefined {
  switch (parameter.type) {
    case "number":
      return finiteNumber(value);
    case "boolean":
      if (typeof value === "boolean") {
        return value;
      }
      if (value === "true" || value === 1) {
        return true;
      }
      if (value === "false" || value === 0) {
        return false;
      }
      return undefined;
    case "select": {
      if (typeof value !== "string") {
        return undefined;
      }
      return (parameter.options ?? []).includes(value) ? value : undefined;
    }
    default:
      if (value === undefined || value === null) {
        return undefined;
      }
      return typeof value === "string" ? value : String(value);
  }
}

/**
 * The declared default, or `undefined` when the schema omitted one.
 *
 * `hasDefault` decides, so `default: false`, `default: 0`, and `default: ""`
 * survive: reading `parameter.default` alone would drop all three.
 */
export function declaredDefault(parameter: ScriptParameter): unknown | undefined {
  if (!parameter.hasDefault) {
    return undefined;
  }

  return coerceParameterValue(parameter, parameter.default);
}

/** The value a parameter starts at when nothing better is known. */
export function initialParameterValue(parameter: ScriptParameter): unknown {
  const declared = declaredDefault(parameter);
  if (declared !== undefined) {
    return declared;
  }

  return parameter.type === "boolean" ? false : "";
}

/**
 * Rebuilds the value map for a schema, keeping the values whose names survived.
 *
 * Two rules protect what the user typed:
 *
 * - a parameter the new schema dropped is forgotten, because `session_start`
 *   rejects an unknown key and would fail the whole run;
 * - an explicitly cleared parameter (a number box emptied to `""`) stays blank.
 *   A re-parse lands 300 ms after every edit in the editor, so falling back to the
 *   declared default here would undo the clear mid-typing and make `16`
 *   impossible to backspace out of. A boolean is exempt: `""` is not one of its
 *   values, and keeping it would render a switch as off while the renderer falls
 *   back to the declared `default: true`.
 */
export function reconcileParameterValues(
  schema: ParameterSchema | null,
  previous: ParameterValues = {}
): ParameterValues {
  const values: ParameterValues = {};

  for (const parameter of schema?.parameters ?? []) {
    const known = Object.prototype.hasOwnProperty.call(previous, parameter.name);
    if (known && parameter.type !== "boolean" && isBlankValue(previous[parameter.name])) {
      values[parameter.name] = "";
      continue;
    }

    const coerced = coerceParameterValue(parameter, previous[parameter.name]);
    values[parameter.name] = coerced === undefined ? initialParameterValue(parameter) : coerced;
  }

  return values;
}

/** Every declared default, for "reset to defaults". */
export function defaultParameterValues(schema: ParameterSchema | null): ParameterValues {
  return reconcileParameterValues(schema, {});
}

/**
 * True when a value carries nothing the user could submit.
 *
 * A whitespace-only string is blank: `script_params::validate_value` rejects one
 * for a required parameter, so the form must agree with the backend instead of
 * letting a run fail after Inject.
 */
export function isBlankValue(value: unknown): boolean {
  if (value === undefined || value === null) {
    return true;
  }

  return typeof value === "string" && value.trim() === "";
}

/**
 * Names whose declared type changed between two schemas.
 *
 * A live `@frida-gui` edit can retype a parameter. The value the form held was
 * meaningful for the old declaration only, so the store forgets it and starts the
 * new control at its declared default, instead of showing a blank the user never
 * typed for this control or a string the new type cannot represent.
 */
export function retypedParameters(
  previous: ParameterSchema | null,
  next: ParameterSchema | null
): string[] {
  if (previous === null) {
    return [];
  }

  const before = new Map(
    previous.parameters.map((parameter) => [parameter.name, parameter.type] as const)
  );
  const changed: string[] = [];

  for (const parameter of next?.parameters ?? []) {
    const type = before.get(parameter.name);
    if (type !== undefined && type !== parameter.type) {
      changed.push(parameter.name);
    }
  }

  return changed;
}

/**
 * The typed value a raw control edit commits.
 *
 * A number box that holds text the declaration cannot represent commits a blank, never
 * the previous number: submission must not carry a value the user cannot see, and
 * a required field must stop the run instead of sending the stale one. Clearing an
 * optional number or select therefore also stays blank rather than snapping back
 * to its declared default.
 */
export function valueFromDraft(parameter: ScriptParameter, text: string): unknown {
  switch (parameter.type) {
    case "number":
      return parseNumberDraft(text) ?? "";
    case "select":
      return (parameter.options ?? []).includes(text) ? text : "";
    default:
      return text;
  }
}

/**
 * The issue one control shows, draft included.
 *
 * A number draft wins over the committed value, because an unrepresentable draft
 * commits a blank but must be reported as a bad number, not as "required".
 */
export function resolveParameterIssue(
  parameter: ScriptParameter,
  value: unknown,
  draft?: string
): ParameterIssue | null {
  if (draft !== undefined && parameter.type === "number") {
    return numberDraftIssue(parameter, draft);
  }

  return validateParameterValue(parameter, value);
}

/** Required parameters that still have no usable value. */
export function missingRequiredParameters(
  schema: ParameterSchema | null,
  values: ParameterValues
): ScriptParameter[] {
  return (schema?.parameters ?? []).filter((parameter) => {
    if (!parameter.required) {
      return false;
    }

    const value = values[parameter.name];
    return isBlankValue(value) || (typeof value === "number" && Number.isNaN(value));
  });
}

/**
 * Validates one submitted value against its declaration.
 *
 * Returns `null` for a good value, including a blank optional one. The `number`
 * issue is the one a form can hit after coercion, because a box can hold text the
 * declaration cannot represent.
 */
export function validateParameterValue(
  parameter: ScriptParameter,
  value: unknown
): ParameterIssue | null {
  if (isBlankValue(value)) {
    return parameter.required
      ? { name: parameter.name, kind: "required", message: `${parameter.label} is required` }
      : null;
  }

  switch (parameter.type) {
    case "number":
      return finiteNumber(value) === undefined
        ? { name: parameter.name, kind: "number", message: `${parameter.label} must be a number` }
        : null;
    case "select":
      return typeof value === "string" && (parameter.options ?? []).includes(value)
        ? null
        : {
            name: parameter.name,
            kind: "option",
            message: `${parameter.label} must be one of ${(parameter.options ?? []).join(", ")}`
          };
    default:
      return null;
  }
}

/**
 * Validates what a number box currently holds.
 *
 * The box keeps the user's text while it is unrepresentable, so the hint can
 * point at the exact control instead of a generic banner.
 */
export function numberDraftIssue(parameter: ScriptParameter, text: string): ParameterIssue | null {
  if (text.trim() === "") {
    return parameter.required
      ? { name: parameter.name, kind: "required", message: `${parameter.label} is required` }
      : null;
  }

  return parseNumberDraft(text) === null
    ? { name: parameter.name, kind: "number", message: `${parameter.label} must be a number` }
    : null;
}

/**
 * What `session_start` receives: declared parameters only, blank optionals aside.
 *
 * `false` and `0` are values, not absence, so they are submitted; an empty
 * string is the form's "not filled in" and is dropped.
 */
export function submittedParameterValues(
  schema: ParameterSchema | null,
  values: ParameterValues
): ParameterValues {
  const submitted: ParameterValues = {};

  for (const parameter of schema?.parameters ?? []) {
    const value = values[parameter.name];
    if (isBlankValue(value)) {
      continue;
    }
    submitted[parameter.name] = value;
  }

  return submitted;
}

/**
 * What a profile stores: the submitted values as strings.
 *
 * `profiles.json` keeps strings, and the schema turns them back into numbers and
 * booleans on load; `submittedParameterValues` stays the typed source of truth.
 */
export function profileParameterValues(submitted: ParameterValues): Record<string, string> {
  const stored: Record<string, string> = {};

  for (const [name, value] of Object.entries(submitted)) {
    stored[name] = String(value);
  }

  return stored;
}

/**
 * The one line a blocked Inject shows for the parameter form.
 *
 * A missing required value is named by its label; an invalid value — an optional
 * number box holding `1e`, say — is named by the message its own control already
 * displays, because "fill in" would be the wrong instruction for it. A parameter
 * with an invalid value is never listed twice.
 */
export function parameterProblemMessage(
  issues: readonly ParameterIssue[],
  missing: readonly ScriptParameter[]
): string {
  const invalid = issues.filter((issue) => issue.kind !== "required");
  const invalidNames = new Set(invalid.map((issue) => issue.name));
  const labels = missing
    .filter((parameter) => !invalidNames.has(parameter.name))
    .map((parameter) => parameter.label);

  if (invalid.length > 0) {
    const parts = [invalid.map((issue) => issue.message).join("; ")];
    if (labels.length > 0) {
      parts.push(`fill in ${labels.join(", ")}`);
    }

    return `Fix these parameters first: ${parts.join("; ")}.`;
  }

  return labels.length > 0
    ? `Fill in the required parameters: ${labels.join(", ")}.`
    : "The script's parameters are not valid yet.";
}

/**
 * Applies stored profile strings on top of the current values.
 *
 * Before the first parse no schema is known, so raw strings are held as-is and
 * `reconcileParameterValues` coerces them once the schema arrives.
 */
export function applyStoredParameterValues(
  schema: ParameterSchema | null,
  values: ParameterValues,
  stored: Record<string, string>
): ParameterValues {
  const next: ParameterValues = { ...values };

  for (const [name, value] of Object.entries(stored)) {
    const parameter = schema?.parameters.find((entry) => entry.name === name);
    const coerced = parameter === undefined ? value : coerceParameterValue(parameter, value);
    next[name] = coerced === undefined ? value : coerced;
  }

  return next;
}
