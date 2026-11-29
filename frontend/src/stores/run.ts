/**
 * Run store: what the header is about to run, and the one place a run is gated,
 * started, stopped, or restarted.
 *
 * Three rules shape it:
 *
 * - **One run context.** The target, the injection mode, and the active profile
 *   live here; the editor document lives in `stores/editor.ts` and the parameter
 *   values in `stores/params.ts`. Nothing keeps a second copy.
 * - **The pre-flight gate is honoured, not advisory.** With
 *   `autoPreflightBeforeInject` on, a failing report blocks the start and raises
 *   the dialog; with it off, the start goes straight through.
 * - **Every outcome is announced once.** A start, a stop, a block, and a failure
 *   each write one line to the terminal and, for a block, open the dialog, so
 *   the header, the profile menu, and a future palette share the same feedback.
 */

import { computed, ref } from "vue";

import { DEFAULT_SCRIPT } from "../domain/default-script";
import { parameterProblemMessage } from "../domain/param-form";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  InjectMode,
  PreflightReport,
  PreflightRequest,
  Profile,
  ProfileSaveRequest,
  SessionInfo,
  SessionStartRequest,
  SessionTargetKind
} from "../ipc/types";
import { deviceSelectedSerial, deviceServer, selectDevice } from "./device";
import {
  editorScriptId,
  editorScriptName,
  editorSource,
  loadEditorDocument
} from "./editor";
import {
  parameterIssues,
  parameterMissingRequired,
  parameterValues,
  parameterValuesForProfile,
  parametersParsing,
  parametersReady,
  applyStoredValues,
  refreshSchema
} from "./params";
import {
  preflightAutoBeforeInject,
  preflightBeforeInject,
  preflightError
} from "./preflight";
import {
  deleteProfile,
  markProfileRun,
  profileListState,
  saveProfile
} from "./profiles";
import { recordScriptRun } from "./scripts";
import {
  restartSession,
  sessionError,
  sessionListState,
  startSession,
  stopSession
} from "./sessions";
import { openPreflight, recordNote, toggleTerminal } from "./workbench";

export type RunOutcome =
  | { status: "started"; session: SessionInfo }
  | { status: "stopped"; session: SessionInfo }
  | { status: "blocked"; report: PreflightReport }
  | { status: "failed"; error: AppError }
  | { status: "unavailable"; reason: string };

const TARGET_KINDS: readonly SessionTargetKind[] = ["pid", "package", "name"];

const mode = ref<InjectMode>("attach");
const targetKind = ref<SessionTargetKind>("package");
const targetValue = ref("");
const activeProfileId = ref<string | null>(null);
const runSessionId = ref<string | null>(null);
const injecting = ref(false);
const lastError = ref<AppError | null>(null);

/** Rejects a target that is only whitespace or a pid that is not a number. */
function targetProblem(value: string, kind: SessionTargetKind): string | null {
  const trimmed = value.trim();
  if (trimmed === "") {
    return "Choose a target process, package, or name first.";
  }

  if (kind === "pid" && !/^\d+$/.test(trimmed)) {
    return "A pid target must be a number.";
  }

  return null;
}

/** The pre-flight context for the current target, or `null` without a device. */
export function preflightContext(): PreflightRequest | null {
  const serial = deviceSelectedSerial.value;
  if (serial === null) {
    return null;
  }

  const value = targetValue.value.trim();
  return {
    serial,
    mode: mode.value,
    target: value === "" ? null : { kind: targetKind.value, value },
    serverPath: deviceServer.value?.path ?? null
  };
}

/** The active profile, but only while it still exists in the loaded list. */
function activeProfile(): Profile | null {
  const id = activeProfileId.value;
  if (id === null) {
    return null;
  }

  return profileListState.value.find((profile) => profile.id === id) ?? null;
}

/** The `session_start` request for the current context, or `null` when incomplete. */
export function sessionRequest(): SessionStartRequest | null {
  const serial = deviceSelectedSerial.value;
  const value = targetValue.value.trim();
  if (serial === null || value === "") {
    return null;
  }

  return {
    serial,
    mode: mode.value,
    targetKind: targetKind.value,
    target: value,
    scriptName: editorScriptName.value,
    scriptSource: editorSource.value,
    values: parameterValues.value
  };
}

/** Writes the outcome's one line and raises the dialog a block calls for. */
function announce(outcome: RunOutcome): RunOutcome {
  switch (outcome.status) {
    case "started":
      recordNote(
        `session ${outcome.session.sessionId} · ${outcome.session.mode} ${outcome.session.target}`,
        "info",
        "session"
      );
      toggleTerminal(false);
      break;
    case "stopped":
      recordNote(`session ${outcome.session.sessionId} stopped`, "info", "session");
      break;
    case "blocked":
      recordNote(
        "pre-flight blocked the injection: repair the failing checks, then inject again",
        "warn",
        "preflight"
      );
      openPreflight();
      break;
    case "failed":
      recordNote(outcome.error.message, "error", "session");
      break;
    case "unavailable":
      recordNote(outcome.reason, "warn", "run");
      break;
  }

  return outcome;
}

function failed(fallback: string, error: AppError | null = null): RunOutcome {
  const envelope = error ?? normalizeError(new Error(fallback));
  lastError.value = envelope;
  return announce({ status: "failed", error: envelope });
}

/** Applies the auto pre-flight gate; `null` means the run may proceed. */
async function gate(context: PreflightRequest): Promise<RunOutcome | null> {
  if (!preflightAutoBeforeInject.value) {
    return null;
  }

  const report = await preflightBeforeInject(context);
  if (report === null) {
    return failed("Pre-flight could not complete", preflightError.value);
  }

  if (!report.ready) {
    return announce({ status: "blocked", report });
  }

  return null;
}

/**
 * Switches the injection mode.
 *
 * Spawning addresses an installed package, so a pid or process name would be an
 * impossible target; switching to spawn normalises the selector instead of
 * letting the engine reject it later.
 */
export function setRunMode(next: InjectMode): void {
  mode.value = next;

  if (next === "spawn" && targetKind.value !== "package") {
    targetKind.value = "package";
    targetValue.value = "";
    activeProfileId.value = null;
  }
}

/**
 * Switches how the target value is interpreted.
 *
 * The value is cleared: a pid typed in package mode would silently address the
 * wrong thing, and an empty field is a clearer prompt than a wrong one.
 */
export function setTargetKind(next: SessionTargetKind): void {
  if (!TARGET_KINDS.includes(next) || next === targetKind.value) {
    return;
  }

  targetKind.value = next;
  targetValue.value = "";
  activeProfileId.value = null;

  // Only spawning a package is possible; a pid or process name means attach.
  if (next !== "package" && mode.value === "spawn") {
    mode.value = "attach";
  }
}

export function setTargetValue(next: string): void {
  targetValue.value = next;
}

/** Chooses a target from the sidebar or the picker in one step. */
export function chooseTarget(kind: SessionTargetKind, value: string): void {
  targetKind.value = kind;
  targetValue.value = value;

  if (kind !== "package" && mode.value === "spawn") {
    mode.value = "attach";
  }
}

/**
 * Loads a saved profile into the run context.
 *
 * The device switch clears that device's facts in the device store; the sidebar
 * then re-reads the server state. A profile without source keeps the current
 * document rather than blanking the editor.
 */
export function applyProfile(profile: Profile): void {
  if (profile.deviceSerial.trim() !== "") {
    selectDevice(profile.deviceSerial);
  }

  mode.value = profile.mode === "spawn" ? "spawn" : "attach";
  targetKind.value = TARGET_KINDS.includes(profile.targetKind as SessionTargetKind)
    ? (profile.targetKind as SessionTargetKind)
    : "package";
  targetValue.value = profile.target;
  activeProfileId.value = profile.id;

  if (mode.value === "spawn" && targetKind.value !== "package") {
    mode.value = "attach";
  }

  const source = profile.scriptSource.trim() === "" ? editorSource.value : profile.scriptSource;
  loadEditorDocument({
    source: source === "" ? DEFAULT_SCRIPT : source,
    name: profile.scriptName === "" ? "untitled.js" : profile.scriptName,
    id: profile.scriptID === "" ? null : profile.scriptID
  });

  applyStoredValues(profile.variables ?? {});
}

/** Injects the current document into the current target. */
export async function inject(): Promise<RunOutcome> {
  const context = preflightContext();
  const request = sessionRequest();

  if (context === null || request === null) {
    return announce({
      status: "unavailable",
      reason: "Select a device and a target before injecting."
    });
  }

  const problem = targetProblem(targetValue.value, targetKind.value);
  if (problem !== null) {
    return announce({ status: "unavailable", reason: problem });
  }

  if (parametersParsing.value) {
    return announce({
      status: "unavailable",
      reason: "The script's parameters are still being parsed."
    });
  }

  // Parse before validating: a debounce may not have fired yet for an edit the
  // user just made, and injecting a stale schema would use stale values.
  await refreshSchema(editorSource.value);

  if (!parametersReady.value) {
    return announce({
      status: "unavailable",
      reason: parameterProblemMessage(
        Object.values(parameterIssues.value),
        parameterMissingRequired.value
      )
    });
  }

  if (injecting.value) {
    return announce({
      status: "unavailable",
      reason: "An injection is already in progress."
    });
  }

  injecting.value = true;
  try {
    const blocked = await gate(context);
    if (blocked !== null) {
      return blocked;
    }

    const session = await startSession(request);
    if (session === null) {
      return failed("The session could not start", sessionError.value);
    }

    runSessionId.value = session.sessionId;
    lastError.value = null;

    if (editorScriptId.value !== null) {
      void recordScriptRun(editorScriptId.value);
    }
    if (activeProfileId.value !== null) {
      void markProfileRun(activeProfileId.value);
    }

    return announce({ status: "started", session });
  } finally {
    injecting.value = false;
  }
}

/** Stops the session this workbench started. */
export async function stopActiveRun(): Promise<RunOutcome> {
  const id = runSessionId.value;
  if (id === null) {
    return announce({ status: "unavailable", reason: "No session is running here." });
  }

  const session = await stopSession(id);
  if (session === null) {
    return failed("The session could not be stopped", sessionError.value);
  }

  return announce({ status: "stopped", session });
}

/**
 * The pre-flight context for a restart.
 *
 * `session_restart` replays the original request, so the gate must validate that
 * session's target and mode — not whatever the user has selected since.
 */
function reinjectContext(): PreflightRequest | null {
  const session = runSession.value;
  if (session === null) {
    return preflightContext();
  }

  return {
    serial: session.serial,
    mode: session.mode,
    target: { kind: session.targetKind, value: session.target },
    serverPath:
      deviceSelectedSerial.value === session.serial ? (deviceServer.value?.path ?? null) : null
  };
}

/** Re-injects the same target and document through the engine's restart. */
export async function reinject(): Promise<RunOutcome> {
  const id = runSessionId.value;
  if (id === null) {
    return announce({
      status: "unavailable",
      reason: "Inject once before re-injecting."
    });
  }

  const context = reinjectContext();
  if (context === null) {
    return announce({
      status: "unavailable",
      reason: "Select a device before re-injecting."
    });
  }

  if (injecting.value) {
    return announce({
      status: "unavailable",
      reason: "An injection is already in progress."
    });
  }

  injecting.value = true;
  try {
    const blocked = await gate(context);
    if (blocked !== null) {
      return blocked;
    }

    const session = await restartSession(id);
    if (session === null) {
      return failed("The session could not be restarted", sessionError.value);
    }

    // `Frida::restart` mints a new session id; the header's Stop and the next
    // Re-inject must address that session, not the one that just exited. The
    // restart replays the original request, so it does not re-claim whatever
    // script or profile the editor happens to hold now.
    runSessionId.value = session.sessionId;
    lastError.value = null;
    return announce({ status: "started", session });
  } finally {
    injecting.value = false;
  }
}

/** Saves the current context as a run profile. */
export async function saveCurrentProfile(name: string): Promise<Profile | null> {
  const context = preflightContext();
  if (name.trim() === "") {
    announce({ status: "unavailable", reason: "A profile needs a name." });
    return null;
  }

  if (context === null) {
    announce({
      status: "unavailable",
      reason: "Select a device before saving a profile."
    });
    return null;
  }

  const value = targetValue.value.trim();
  const active = activeProfile();

  const request: ProfileSaveRequest = {
    name: name.trim(),
    deviceSerial: context.serial,
    packageName: targetKind.value === "package" ? value : "",
    target: value,
    mode: mode.value,
    targetKind: targetKind.value,
    scriptName: editorScriptName.value,
    scriptSource: editorSource.value,
    scriptID: editorScriptId.value ?? "",
    variables: parameterValuesForProfile.value,
    serverPath: deviceServer.value?.path ?? ""
  };

  // Updating an active profile keeps its id; omitting it would make the backend
  // mint a duplicate. A deleted id is deliberately not sent.
  if (active !== null) {
    request.id = active.id;
  }

  const saved = await saveProfile(request);

  if (saved === null) {
    return null;
  }

  activeProfileId.value = saved.id;
  recordNote(`profile saved · ${saved.name}`, "info", "profile");
  return saved;
}

/** Loads a profile and immediately injects it — "run last" in one action. */
export async function runProfile(profile: Profile): Promise<RunOutcome> {
  applyProfile(profile);
  return inject();
}

/**
 * Deletes a profile and forgets it as the active one.
 *
 * Without the second step, a later save would submit the deleted id and the
 * backend would reject it with `profile_not_found`.
 */
export async function deleteRunProfile(id: string): Promise<boolean> {
  const removed = await deleteProfile(id);
  if (removed && activeProfileId.value === id) {
    activeProfileId.value = null;
  }

  return removed;
}

/** Drops the run bookkeeping; used when a device switch invalidates it. */
export function forgetRun(): void {
  runSessionId.value = null;
  activeProfileId.value = null;
  targetValue.value = "";
  lastError.value = null;
}

export const runMode = computed(() => mode.value);
export const runTargetKind = computed(() => targetKind.value);
export const runTargetValue = computed(() => targetValue.value);
export const runTargetLabel = computed(() =>
  targetValue.value.trim() === "" ? "Select target" : targetValue.value.trim()
);
export const runActiveProfileId = computed(() => activeProfileId.value);
export const runCanInject = computed(
  () =>
    deviceSelectedSerial.value !== null &&
    targetValue.value.trim() !== "" &&
    parametersReady.value &&
    !parametersParsing.value
);
export const runInjecting = computed(() => injecting.value);
export const runError = computed(() => lastError.value);
export const runSession = computed<SessionInfo | null>(() => {
  const id = runSessionId.value;
  if (id === null) {
    return null;
  }

  return sessionListState.value.find((session) => session.sessionId === id) ?? null;
});
export const runSessionLive = computed(() => {
  const session = runSession.value;
  return session !== null && (session.state === "running" || session.state === "starting");
});
export const runUpdatingProfile = computed(() => activeProfile() !== null);
export const runDefaultProfileName = computed(() => {
  const current = activeProfile();

  if (current !== null && current.name.trim() !== "") {
    return current.name;
  }

  return targetValue.value.trim() === "" ? "Untitled profile" : targetValue.value.trim();
});
