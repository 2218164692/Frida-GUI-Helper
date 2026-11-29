/**
 * Parameter store: the `@frida-gui` schema of the current script and the values
 * the form holds for it.
 *
 * Parsing belongs to the Rust side (`script_parse`), so this store only debounces
 * the call (docs/ARCHITECTURE.md §7.4), keeps one value per declared parameter,
 * and coerces form input into the type the schema declared. A value that no
 * longer exists in the schema is dropped, never sent: `session_start` validates
 * against the schema, and a stale key would fail the whole run.
 */

import { computed, ref } from "vue";

import { scriptParse } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  ParameterSchema,
  ScriptParameter,
  ScriptParseRequest
} from "../ipc/types";

/** The schema re-parse waits for the user to stop typing. */
export const PARAMETER_PARSE_DELAY_MS = 300;

const schema = ref<ParameterSchema | null>(null);
const values = ref<Record<string, unknown>>({});
const parsing = ref(false);
const lastError = ref<AppError | null>(null);

let timer: ReturnType<typeof setTimeout> | null = null;
let ticket = 0;

/** A finite number, so `NaN` and `Infinity` never reach the renderer. */
function finiteNumber(value: unknown): number | undefined {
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
 * Coerces one value into the declared type.
 *
 * Returns `undefined` when the value cannot be represented, which the caller
 * turns into the parameter's default — never into a silently mangled string.
 */
function coerce(parameter: ScriptParameter, value: unknown): unknown {
  switch (parameter.type) {
    case "number":
      return finiteNumber(value);
    case "boolean":
      if (typeof value === "boolean") {
        return value;
      }
      if (value === "true") {
        return true;
      }
      if (value === "false") {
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

/** The value a parameter starts at when nothing better is known. */
function initialValue(parameter: ScriptParameter): unknown {
  if (parameter.hasDefault) {
    const declared = coerce(parameter, parameter.default);
    if (declared !== undefined) {
      return declared;
    }
  }

  return parameter.type === "boolean" ? false : "";
}

/** Rebuilds the value map for a schema, keeping values whose names survived. */
function merge(next: ParameterSchema | null, previous: Record<string, unknown>): Record<string, unknown> {
  const merged: Record<string, unknown> = {};

  for (const parameter of next?.parameters ?? []) {
    const coerced = coerce(parameter, previous[parameter.name]);
    merged[parameter.name] =
      coerced === undefined ? initialValue(parameter) : coerced;
  }

  return merged;
}

/** Parses the script and stores the schema plus its initial values. */
export async function refreshSchema(source: string): Promise<ParameterSchema | null> {
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }

  const current = ++ticket;
  parsing.value = true;

  try {
    const request: ScriptParseRequest = { source };
    const next = await scriptParse(request);

    if (current !== ticket) {
      return schema.value;
    }

    schema.value = next;
    values.value = merge(next, values.value);
    lastError.value = null;

    return next;
  } catch (error) {
    if (current === ticket) {
      lastError.value = normalizeError(error);
    }
    return null;
  } finally {
    if (current === ticket) {
      parsing.value = false;
    }
  }
}

/** Debounces a parse, so typing does not call the backend on every keystroke. */
export function scheduleSchemaRefresh(
  source: string,
  delayMs = PARAMETER_PARSE_DELAY_MS
): void {
  if (timer !== null) {
    clearTimeout(timer);
  }

  // An answer for the previous source is already obsolete; discard it when it
  // lands instead of showing a schema the editor no longer holds.
  ticket += 1;

  timer = setTimeout(() => {
    timer = null;
    void refreshSchema(source);
  }, delayMs);
}

/** Records one form edit; an unrepresentable value falls back to the default. */
export function setParameterValue(name: string, value: unknown): void {
  const parameter = schema.value?.parameters.find((entry) => entry.name === name);
  if (parameter === undefined) {
    return;
  }

  const coerced = coerce(parameter, value);
  values.value = {
    ...values.value,
    [name]: coerced === undefined ? initialValue(parameter) : coerced
  };
}

/**
 * Applies stored profile variables.
 *
 * A profile keeps strings because `profiles.json` does; the schema is what turns
 * them back into numbers and booleans. Before the first parse the raw strings
 * are held as-is, and `merge` coerces them once the schema arrives.
 */
export function applyStoredValues(stored: Record<string, string>): void {
  const next = { ...values.value };

  for (const [name, value] of Object.entries(stored)) {
    const parameter = schema.value?.parameters.find((entry) => entry.name === name);
    const coerced = parameter === undefined ? value : coerce(parameter, value);
    next[name] = coerced === undefined ? value : coerced;
  }

  values.value = next;
}

/** Forgets the schema and every value, for a new document. */
export function resetParameters(): void {
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }

  ticket += 1;
  schema.value = null;
  values.value = {};
  parsing.value = false;
  lastError.value = null;
}

/** Required parameters that still have no usable value. */
const missingRequired = computed<ScriptParameter[]>(() =>
  (schema.value?.parameters ?? []).filter((parameter) => {
    if (!parameter.required) {
      return false;
    }

    const value = values.value[parameter.name];
    return value === undefined || value === "" || (typeof value === "number" && Number.isNaN(value));
  })
);

/** What `session_start` receives: only declared parameters with a value. */
const submittedValues = computed<Record<string, unknown>>(() => {
  const submitted: Record<string, unknown> = {};

  for (const parameter of schema.value?.parameters ?? []) {
    const value = values.value[parameter.name];
    if (value === undefined || value === "") {
      continue;
    }
    submitted[parameter.name] = value;
  }

  return submitted;
});

/** What a profile stores: the same values, as the strings the file keeps. */
const profileValues = computed<Record<string, string>>(() => {
  const stored: Record<string, string> = {};

  for (const [name, value] of Object.entries(submittedValues.value)) {
    stored[name] = String(value);
  }

  return stored;
});

export const parameterSchema = computed(() => schema.value);
export const parameterValuesState = computed(() => values.value);
export const parameterMissingRequired = missingRequired;
export const parameterValues = submittedValues;
export const parameterValuesForProfile = profileValues;
export const parametersReady = computed(() => missingRequired.value.length === 0);
export const parametersParsing = computed(() => parsing.value);
export const parameterError = computed(() => lastError.value);
