/**
 * Parameter store: the `@frida-gui` schema of the current script, the values the
 * form holds for it, and the raw text a number box is still typing.
 *
 * Parsing belongs to the Rust side (`script_parse`), so this store only debounces
 * the call (docs/ARCHITECTURE.md §7.4) and keeps the answers reactive. The rules
 * — defaults, reconciliation, coercion, validation, payload typing — live in
 * `domain/param-form.ts`, which is pure and unit-tested on its own; this file is
 * the stateful, debounced wrapper around them.
 *
 * The raw draft of a number field lives here too, not in the component: it is the
 * one piece of form state that can disagree with the committed value, and two
 * copies would let `parametersReady` say "go" while the box shows an error. A
 * draft that cannot be represented commits a blank, so no stale number can reach
 * `session_start`.
 */

import { computed, ref } from "vue";

import { scriptParse } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppError, ParameterSchema, ScriptParseRequest } from "../ipc/types";
import {
  applyStoredParameterValues,
  coerceParameterValue,
  defaultParameterValues,
  initialParameterValue,
  missingRequiredParameters,
  profileParameterValues,
  reconcileParameterValues,
  resolveParameterIssue,
  retypedParameters,
  submittedParameterValues,
  valueFromDraft,
  type ParameterIssue,
  type ParameterValues
} from "../domain/param-form";

/** The schema re-parse waits for the user to stop typing. */
export const PARAMETER_PARSE_DELAY_MS = 300;

const schema = ref<ParameterSchema | null>(null);
const values = ref<ParameterValues>({});
/** Raw text of the number box being edited, keyed by parameter name. */
const drafts = ref<Record<string, string>>({});
const parsing = ref(false);
const lastError = ref<AppError | null>(null);

let timer: ReturnType<typeof setTimeout> | null = null;
let ticket = 0;
/**
 * The source of the newest explicit parse, or `null` when none is known.
 *
 * The debounce exists for edits, not to re-ask a question that is already being
 * answered: without this, the parameter bar's always-mounted `watch(editorSource)`
 * would schedule a refresh for the very document an explicit parse is awaiting
 * and, by bumping the ticket, discard that parse's answer — the window between a
 * profile load and its first `session_start`.
 */
let lastRequestedSource: string | null = null;

/**
 * Drops drafts the schema no longer justifies.
 *
 * A draft only exists for a number box, and it is only valid while the parameter
 * is still a number: when a live `@frida-gui` edit turns `maxHits` into a string
 * or a select, the stale text would otherwise be shown for a control that no
 * longer accepts it, and the field would look frozen.
 */
function pruneDrafts(
  next: ParameterSchema | null,
  previous: Record<string, string>
): Record<string, string> {
  const pruned: Record<string, string> = {};

  for (const parameter of next?.parameters ?? []) {
    if (parameter.type !== "number") {
      continue;
    }

    const draft = previous[parameter.name];
    if (draft !== undefined) {
      pruned[parameter.name] = draft;
    }
  }

  return pruned;
}

/** Parses the script and stores the schema plus its initial values. */
export async function refreshSchema(source: string): Promise<ParameterSchema | null> {
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }

  lastRequestedSource = source;
  const current = ++ticket;
  parsing.value = true;

  try {
    const request: ScriptParseRequest = { source };
    const next = await scriptParse(request);

    if (current !== ticket) {
      return schema.value;
    }

    // A parameter whose type changed keeps neither its old value nor its old
    // draft: both were meaningful for the previous declaration only.
    const retained = { ...values.value };
    for (const name of retypedParameters(schema.value, next)) {
      delete retained[name];
    }

    schema.value = next;
    values.value = reconcileParameterValues(next, retained);
    drafts.value = pruneDrafts(next, drafts.value);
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

/**
 * Debounces a parse, so typing does not call the backend on every keystroke.
 *
 * A schedule for the source an explicit parse is already handling is dropped
 * whole: the caller that asked for that source is awaiting the answer, and
 * invalidating it here would leave `parametersParsing` true until this timer
 * fired and would hand a stale `null` schema back to the awaiting caller.
 */
export function scheduleSchemaRefresh(
  source: string,
  delayMs = PARAMETER_PARSE_DELAY_MS
): void {
  if (source === lastRequestedSource && lastError.value === null) {
    return;
  }

  if (timer !== null) {
    clearTimeout(timer);
  }

  // An answer for the previous source is already obsolete; discard it when it
  // lands instead of showing a schema the editor no longer holds. Nothing is in
  // flight to clear that flag for us, so it is cleared here — otherwise
  // `parametersParsing` would stay true for the whole debounce window.
  if (source !== lastRequestedSource) {
    lastRequestedSource = null;
    parsing.value = false;
  }

  ticket += 1;

  timer = setTimeout(() => {
    timer = null;
    void refreshSchema(source);
  }, delayMs);
}

/**
 * Records one raw edit from a text, number, or select control.
 *
 * The committed value is always recomputed, so a cleared or unrepresentable box
 * commits a blank instead of leaving the previous value behind — that is what
 * keeps `parametersReady` honest while the user edits.
 */
export function setParameterDraft(name: string, text: string): void {
  const parameter = schema.value?.parameters.find((entry) => entry.name === name);
  if (parameter === undefined) {
    return;
  }

  values.value = { ...values.value, [name]: valueFromDraft(parameter, text) };

  // Only a number box can hold text its declaration cannot represent; a string or
  // select commits exactly what it shows, so it needs no second copy. A draft left
  // over from an earlier number declaration is dropped here too, so the control
  // shows what it now holds instead of the text the type no longer accepts.
  if (parameter.type === "number") {
    drafts.value = { ...drafts.value, [name]: text };
    return;
  }

  if (drafts.value[name] !== undefined) {
    const next = { ...drafts.value };
    delete next[name];
    drafts.value = next;
  }
}

/** Records one typed edit, for a toggle or a value from outside the form. */
export function setParameterValue(name: string, value: unknown): void {
  const parameter = schema.value?.parameters.find((entry) => entry.name === name);
  if (parameter === undefined) {
    return;
  }

  const coerced = coerceParameterValue(parameter, value);
  values.value = {
    ...values.value,
    [name]: coerced === undefined ? initialParameterValue(parameter) : coerced
  };

  if (drafts.value[name] !== undefined) {
    const next = { ...drafts.value };
    delete next[name];
    drafts.value = next;
  }
}

/** Restores every declared default, which is the form's "reset" action. */
export function resetParameterValues(): void {
  drafts.value = {};
  values.value = defaultParameterValues(schema.value);
}

/**
 * Applies stored profile variables.
 *
 * A profile keeps strings because `profiles.json` does; the schema is what turns
 * them back into numbers and booleans. Before the first parse the raw strings
 * are held as-is, and reconciliation coerces them once the schema arrives.
 */
export function applyStoredValues(stored: Record<string, string>): void {
  drafts.value = {};
  values.value = applyStoredParameterValues(schema.value, values.value, stored);
}

/** Forgets the schema and every value, for a new document. */
export function resetParameters(): void {
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }

  ticket += 1;
  lastRequestedSource = null;
  schema.value = null;
  values.value = {};
  drafts.value = {};
  parsing.value = false;
  lastError.value = null;
}

/** Required parameters that still have no usable value. */
const missingRequired = computed(() =>
  missingRequiredParameters(schema.value, values.value)
);

/** One issue per unhappy control, keyed by parameter name. */
const issues = computed<Record<string, ParameterIssue>>(() => {
  const found: Record<string, ParameterIssue> = {};

  for (const parameter of schema.value?.parameters ?? []) {
    const issue = resolveParameterIssue(
      parameter,
      values.value[parameter.name],
      drafts.value[parameter.name]
    );

    if (issue !== null) {
      found[parameter.name] = issue;
    }
  }

  return found;
});

/**
 * Readiness for `Inject`: no missing required value and no invalid value.
 *
 * Every issue counts, not only the required ones. An optional number whose box
 * holds `1e` shows a red inline hint; letting the run proceed would drop the value
 * silently and let the script fall back to its own default, which is the opposite
 * of what the form is telling the user.
 */
const ready = computed(() => Object.keys(issues.value).length === 0);

/** What `session_start` receives: only declared parameters with a value. */
const submitted = computed(() =>
  submittedParameterValues(schema.value, values.value)
);

/** What a profile stores: the same values, as the strings the file keeps. */
const profileValues = computed(() => profileParameterValues(submitted.value));

export const parameterSchema = computed(() => schema.value);
export const parameterValuesState = computed(() => values.value);
export const parameterDrafts = computed(() => drafts.value);
export const parameterMissingRequired = missingRequired;
export const parameterIssues = issues;
export const parameterValues = submitted;
export const parameterValuesForProfile = profileValues;
export const parametersReady = ready;
export const parametersParsing = computed(() => parsing.value);
export const parameterError = computed(() => lastError.value);
