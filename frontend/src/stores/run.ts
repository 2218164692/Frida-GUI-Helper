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

import { computed, ref, watch } from "vue";

import { DEFAULT_SCRIPT } from "../domain/default-script";
import { formatExtraArgs, parseExtraArgs } from "../domain/extra-args";
import { parameterProblemMessage } from "../domain/param-form";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  InjectMode,
  PreflightReport,
  PreflightRequest,
  Profile,
  ProfileSaveRequest,
  RemoteEndpointFields,
  SessionInfo,
  SessionStartRequest,
  SessionTargetKind
} from "../ipc/types";
import {
  deviceSelected,
  deviceSelectedSerial,
  deviceServer,
  deviceServerRunning,
  refreshServerStatus,
  selectDevice
} from "./device";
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
  refreshSchema,
  resetParameters
} from "./params";
import {
  preflightAutoBeforeInject,
  preflightBeforeInject,
  preflightError
} from "./preflight";
import {
  deleteProfile,
  markProfileRun,
  profileLastRun,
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
import {
  DEFAULT_GADGET_TARGET,
  isGadgetConnection,
  isRemoteConnection,
  remoteHostLabel
} from "./workspace";

export type RunOutcome =
  | { status: "started"; session: SessionInfo }
  | { status: "stopped"; session: SessionInfo }
  | { status: "blocked"; report: PreflightReport }
  | { status: "failed"; error: AppError }
  | { status: "unavailable"; reason: string };

export type RunGuardKind =
  | "no-device"
  | "device-unauthorized"
  | "server-stopped"
  | "server-mismatch"
  | "server-unavailable";

export interface RunGuardNotice {
  kind: RunGuardKind;
  serverVersion: string | null;
  cliVersion: string | null;
  detail: string | null;
}

const TARGET_KINDS: readonly SessionTargetKind[] = ["pid", "package", "name"];

const mode = ref<InjectMode>("attach");
const targetKind = ref<SessionTargetKind>("package");
const targetValue = ref("");
/**
 * The server path the loaded profile asked for, and the device it belongs to.
 *
 * A profile carries the binary it ran against. The device store owns the live
 * answer, but switching devices clears it, so until the sidebar re-reads the
 * server state this is the only path a pre-flight report can be keyed on. The
 * seed records the serial it was loaded for: a path is a fact about one device,
 * and a later switch must not inherit it.
 */
const activeServerPath = ref<{ serial: string; path: string } | null>(null);
const activeProfileId = ref<string | null>(null);
const runSessionId = ref<string | null>(null);
const injecting = ref(false);
const lastError = ref<AppError | null>(null);
const guardNotice = ref<RunGuardNotice | null>(null);

/**
 * The extra Frida CLI flags, exactly as the header's field holds them.
 *
 * The line is the editable state and the array is derived: retyping a flag must
 * not be blocked by a half-tokenised intermediate value, and every consumer —
 * the inject request, the restart, a saved profile — reads the same array.
 */
const extraArgsRaw = ref("");

/**
 * Rejects a target the engine cannot use, or `null` when it can.
 *
 * Gadget mode is the one place a blank target is valid: the endpoint exposes a
 * single process named `Gadget`, which the boundary substitutes, so refusing a
 * blank field would block the default run. The same mode cannot spawn at all —
 * a gadget is already loaded inside the app — so a spawn there is refused with
 * the reason instead of a boundary error the user cannot act on.
 */
function targetProblem(value: string, kind: SessionTargetKind): string | null {
  const trimmed = value.trim();

  if (isGadgetConnection.value) {
    if (mode.value === "spawn") {
      return "A Frida Gadget only supports Attach: the gadget is already loaded inside the app.";
    }

    if (trimmed === "") {
      return null;
    }
  }

  if (trimmed === "") {
    return "Choose a target process, package, or name first.";
  }

  if (kind === "pid" && !/^\d+$/.test(trimmed)) {
    return "A pid target must be a number.";
  }

  return null;
}

/**
 * The endpoint fields a request carries when the workbench is in remote mode.
 *
 * The host is sent explicitly so a run addresses the endpoint the user has on
 * screen. The token is deliberately not sent: the backend inherits the saved one
 * for this very host (`ConnectionSettings::resolve`), so the secret never travels
 * through a request that the UI composes.
 */
function remoteEndpoint(): RemoteEndpointFields {
  return isRemoteConnection.value ? { remoteHost: remoteHostLabel.value } : {};
}

/**
 * The pre-flight context for the current target, or `null` when there is nothing
 * to address.
 *
 * A remote endpoint needs no USB device, so a blank serial is the correct value
 * there — the Rust boundary accepts it exactly when the request resolves a remote
 * host (`dto::PreflightRequest::into_context`).
 */
export function preflightContext(): PreflightRequest | null {
  const serial = deviceSelectedSerial.value;
  if (serial === null && !isRemoteConnection.value) {
    return null;
  }

  const value = targetValue.value.trim();
  return {
    serial: serial ?? "",
    ...remoteEndpoint(),
    isGadget: isGadgetConnection.value || undefined,
    platform: deviceSelected.value?.platform ?? null,
    mode: mode.value,
    target: value === "" ? null : { kind: targetKind.value, value },
    serverPath: serverPath()
  };
}

/**
 * The server path the current context would use: the live device answer first,
 * then the path the loaded profile carried for this very device.
 */
function serverPath(): string | null {
  const live = deviceServer.value?.path ?? null;
  if (live !== null) {
    return live;
  }

  const seeded = activeServerPath.value;
  return seeded !== null && seeded.serial === deviceSelectedSerial.value ? seeded.path : null;
}

/** Drops the loaded profile's context, including the path it carried. */
function forgetActiveProfile(): void {
  activeProfileId.value = null;
  activeServerPath.value = null;
}

/** The active profile, but only while it still exists in the loaded list. */
function activeProfile(): Profile | null {
  const id = activeProfileId.value;
  if (id === null) {
    return null;
  }

  return profileListState.value.find((profile) => profile.id === id) ?? null;
}

/**
 * The `session_start` request for the current context, or `null` when incomplete.
 *
 * Gadget mode fills in the endpoint's one target, so an empty field is a
 * complete request there: the gadget exposes exactly one process, named
 * `Gadget`, and the boundary would substitute the same value.
 */
export function sessionRequest(): SessionStartRequest | null {
  const serial = deviceSelectedSerial.value;
  const gadget = isGadgetConnection.value;
  const value = targetValue.value.trim();
  if ((serial === null && !isRemoteConnection.value) || (value === "" && !gadget)) {
    return null;
  }

  const target =
    value === "" && gadget
      ? { kind: "name" as const, value: DEFAULT_GADGET_TARGET }
      : { kind: targetKind.value, value };

  return {
    serial: serial ?? "",
    ...remoteEndpoint(),
    isGadget: gadget || undefined,
    mode: mode.value,
    targetKind: target.kind,
    target: target.value,
    scriptName: editorScriptName.value,
    scriptSource: editorSource.value,
    values: parameterValues.value,
    ...(runExtraArgs.value.length === 0 ? {} : { extraArgs: runExtraArgs.value })
  };
}

/**
 * Points the run at the one process a Gadget exposes.
 *
 * One click, because the values are not guessable from the UI: a Gadget is
 * attached to by name, and that name is always `Gadget`. Attach is set too,
 * since a gadget cannot be spawned.
 */
export function applyGadgetTarget(): void {
  mode.value = "attach";
  targetKind.value = "name";
  targetValue.value = DEFAULT_GADGET_TARGET;
  forgetActiveProfile();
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
 * Verifies the device is authorized and a matching `frida-server` is running
 * before spawning a Frida session. Blocks with an actionable notice when not.
 */
async function checkFridaConnected(): Promise<RunOutcome | null> {
  if (deviceSelectedSerial.value === null && !isRemoteConnection.value) {
    guardNotice.value = {
      kind: "no-device",
      serverVersion: null,
      cliVersion: null,
      detail: null
    };
    return announce({
      status: "unavailable",
      reason: "Connect and select an Android device before injecting."
    });
  }

  if (deviceSelected.value !== null && !deviceSelected.value.isAuthorized) {
    guardNotice.value = {
      kind: "device-unauthorized",
      serverVersion: null,
      cliVersion: null,
      detail: null
    };
    return announce({
      status: "unavailable",
      reason: "Authorize USB debugging on the selected device before injecting."
    });
  }

  // A remote endpoint is probed on every run: the last status may describe a USB
  // device the user has since left, and reading a `frida-ps` line is cheap next to
  // spawning a session against a server that is not there.
  if (
    isRemoteConnection.value ||
    !deviceServerRunning.value ||
    !(deviceServer.value?.versionMatch ?? false)
  ) {
    await refreshServerStatus();
  }

  const status = deviceServer.value;
  if (status !== null && status.state === "running" && status.versionMatch) {
    guardNotice.value = null;
    return null;
  }

  const kind: RunGuardKind =
    status?.state === "mismatch" || (status?.state === "running" && !status.versionMatch)
      ? "server-mismatch"
      : status?.state === "stopped"
        ? "server-stopped"
        : "server-unavailable";

  guardNotice.value = {
    kind,
    serverVersion: status?.serverVersion ?? null,
    cliVersion: status?.cliVersion ?? null,
    detail: status?.error ?? null
  };

  const reason =
    kind === "server-mismatch"
      ? `frida-server (${status?.serverVersion ?? "?"}) does not match desktop CLI (${status?.cliVersion ?? "?"}).`
      : kind === "server-stopped"
        ? "frida-server is not running on the selected device."
        : status?.error ?? "Cannot reach frida-server on the selected device.";

  return announce({ status: "unavailable", reason });
}

/** Dismisses the active injection guard banner. */
export function clearRunGuard(): void {
  guardNotice.value = null;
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
    forgetActiveProfile();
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
  forgetActiveProfile();

  // Only spawning a package is possible; a pid or process name means attach.
  if (next !== "package" && mode.value === "spawn") {
    mode.value = "attach";
  }
}

export function setTargetValue(next: string): void {
  targetValue.value = next;
}

/** Replaces the extra CLI flags from the header's field, verbatim. */
export function setRunExtraArgs(raw: string): void {
  extraArgsRaw.value = raw;
}

/** Replaces the extra CLI flags from an already-tokenised list (a profile load). */
export function setRunExtraArgsList(args: readonly string[]): void {
  extraArgsRaw.value = formatExtraArgs(args);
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
 * The order is the contract. The device switch clears that device's facts in the
 * device store; the sidebar then re-reads the server state, and until it does,
 * `activeServerPath` keeps the path the profile ran against. A profile without
 * source keeps the current document rather than blanking the editor.
 *
 * The script schema is parsed *before* the profile's values are restored. The
 * schema in the parameter store describes whichever document was open a moment
 * ago, and reconciling profile strings against it would either drop every key the
 * old schema did not declare or coerce them through the old parameter types. A
 * fresh parse makes the new schema the one that types the restored values.
 */
export async function applyProfile(profile: Profile): Promise<void> {
  if (profile.deviceSerial.trim() !== "") {
    selectDevice(profile.deviceSerial);
  }

  mode.value = profile.mode === "spawn" ? "spawn" : "attach";
  targetKind.value = TARGET_KINDS.includes(profile.targetKind as SessionTargetKind)
    ? (profile.targetKind as SessionTargetKind)
    : "package";
  targetValue.value = profile.target;
  activeProfileId.value = profile.id;

  const declaredPath = profile.serverPath.trim();
  const serial = deviceSelectedSerial.value;

  // The seed is scoped to the device the profile was loaded for; without a
  // selected device there is nothing to scope it to, so it is dropped.
  activeServerPath.value =
    declaredPath === "" || serial === null ? null : { serial, path: declaredPath };

  if (mode.value === "spawn" && targetKind.value !== "package") {
    mode.value = "attach";
  }

  const source = profile.scriptSource.trim() === "" ? editorSource.value : profile.scriptSource;
  loadEditorDocument({
    source: source === "" ? DEFAULT_SCRIPT : source,
    name: profile.scriptName === "" ? "untitled.js" : profile.scriptName,
    id: profile.scriptID === "" ? null : profile.scriptID
  });

  // The profile's flags replace whatever was typed, exactly as its target and
  // mode did: loading a profile is meant to reproduce that run.
  setRunExtraArgsList(profile.extraArgs ?? []);

  // Forget the previous document's schema and values: a parameter the two
  // scripts share must not inherit the value typed for the other one, and the
  // fresh parse below starts every control at its own declared default.
  resetParameters();
  await refreshSchema(editorSource.value);
  applyStoredValues(profile.variables ?? {});
}

/**
 * Injects the current document into the current target.
 *
 * A blank target is a complete request in Gadget mode — the endpoint's one
 * process is the default — so only the context has to exist there.
 */
export async function inject(): Promise<RunOutcome> {
  const context = preflightContext();
  const value = targetValue.value.trim();

  if (context === null || (value === "" && !isGadgetConnection.value)) {
    return announce({
      status: "unavailable",
      reason: "Select a device and a target before injecting."
    });
  }

  const problem = targetProblem(value, targetKind.value);
  if (problem !== null) {
    return announce({ status: "unavailable", reason: problem });
  }

  if (parametersParsing.value) {
    return announce({
      status: "unavailable",
      reason: "The script's parameters are still being parsed."
    });
  }

  // Parse before validating and before taking the request: a debounce may not
  // have fired yet for an edit the user just made, and a request built from the
  // pre-parse values would submit what the form held a moment ago instead of the
  // reconciled values `parametersReady` just approved.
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

  const request = sessionRequest();
  if (request === null) {
    return announce({
      status: "unavailable",
      reason: "Select a device and a target before injecting."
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

    if (!preflightAutoBeforeInject.value) {
      const disconnected = await checkFridaConnected();
      if (disconnected !== null) {
        return disconnected;
      }
    }

    const session = await startSession(request);
    if (session === null) {
      return failed("The session could not start", sessionError.value);
    }

    guardNotice.value = null;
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
    ...remoteEndpoint(),
    isGadget: isGadgetConnection.value || undefined,
    platform: deviceSelected.value?.platform ?? null,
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

    if (!preflightAutoBeforeInject.value) {
      const disconnected = await checkFridaConnected();
      if (disconnected !== null) {
        return disconnected;
      }
    }

    const session = await restartSession(id);
    if (session === null) {
      return failed("The session could not be restarted", sessionError.value);
    }

    guardNotice.value = null;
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

/**
 * Re-injects the document that is on screen right now into the current session.
 *
 * Re-inject replays the request that started the session, which is right for "run
 * that again" and wrong for "run what I just edited". This action carries the
 * editor's current source, name, values, and flags as overrides instead, so one
 * keystroke turns an edit into a freshly injected script. Without a session it
 * falls back to `inject()`, which is the same intent — get this document running.
 */
export async function reinjectCurrentCode(): Promise<RunOutcome> {
  const current = runSession.value;
  if (current === null) {
    return inject();
  }

  if (injecting.value) {
    return announce({
      status: "unavailable",
      reason: "An injection is already in progress."
    });
  }

  injecting.value = true;
  try {
    const session = await restartSession(current.sessionId, {
      scriptSource: editorSource.value,
      scriptName: editorScriptName.value,
      values: parameterValues.value,
      extraArgs: runExtraArgs.value
    });

    if (session === null) {
      return failed("The session could not be restarted", sessionError.value);
    }

    guardNotice.value = null;
    // The engine mints a new session id, so Stop and the next shortcut must
    // address that one rather than the session that just exited.
    runSessionId.value = session.sessionId;
    lastError.value = null;
    return announce({ status: "started", session });
  } finally {
    injecting.value = false;
  }
}

/**
 * Saves the current context as a run profile.
 *
 * `asNew` always creates a profile, even while one is loaded: "Update" and
 * "Save as new" are two deliberate intents, and only the first may carry an id.
 */
export async function saveCurrentProfile(
  name: string,
  options: { asNew?: boolean } = {}
): Promise<Profile | null> {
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
    serverPath: serverPath() ?? "",
    // Saved even when empty, so updating a profile clears flags it no longer uses
    // rather than silently inheriting them from the record on disk.
    extraArgs: runExtraArgs.value
  };

  // Updating an active profile keeps its id; omitting it would make the backend
  // mint a duplicate. A deleted id is deliberately not sent, and "Save as new"
  // omits it on purpose so a second, distinct profile is created.
  if (active !== null && options.asNew !== true) {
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
  await applyProfile(profile);
  return inject();
}

/**
 * Re-runs the profile that ran last.
 *
 * The header, the profile menu, and `nav-run-last-profile` all call this one
 * action, so a one-click repeat is gated and announced exactly like any other
 * run: same pre-flight gate, same terminal line, same blocked dialog.
 */
export async function runLastProfile(): Promise<RunOutcome> {
  const profile = profileLastRun.value;
  if (profile === null) {
    return announce({
      status: "unavailable",
      reason: "No run profile has been saved yet."
    });
  }

  return runProfile(profile);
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
    forgetActiveProfile();
  }

  return removed;
}

/** Drops the run bookkeeping; used when a device switch invalidates it. */
export function forgetRun(): void {
  runSessionId.value = null;
  forgetActiveProfile();
  targetValue.value = "";
  lastError.value = null;
  guardNotice.value = null;
}

export const runMode = computed(() => mode.value);
export const runTargetKind = computed(() => targetKind.value);
export const runTargetValue = computed(() => targetValue.value);
/** The tokenised flags the header previews and the engine receives. */
export const runExtraArgs = computed(() => parseExtraArgs(extraArgsRaw.value));
/** The one-line field's own value, so the input is controlled without re-tokenising. */
export const runExtraArgsRaw = computed(() => extraArgsRaw.value);
export const runTargetLabel = computed(() =>
  targetValue.value.trim() === "" ? "Select target" : targetValue.value.trim()
);
export const runActiveProfileId = computed(() => activeProfileId.value);
export const runActiveServerPath = computed(() => serverPath());
export const runFridaReady = computed(
  () =>
    (deviceSelected.value?.isAuthorized === true || isRemoteConnection.value) &&
    deviceServerRunning.value &&
    (deviceServer.value?.versionMatch ?? false)
);
export const runGuard = computed<RunGuardNotice | null>(() => guardNotice.value);

watch(runFridaReady, (ready) => {
  if (ready) {
    guardNotice.value = null;
  }
});
export const runCanInject = computed(
  () =>
    (deviceSelectedSerial.value !== null || isRemoteConnection.value) &&
    (targetValue.value.trim() !== "" || isGadgetConnection.value) &&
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
