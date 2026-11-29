/**
 * Failure handling shared by every store: guards, normalisation, and the one
 * place a recovery button turns into an action.
 *
 * The Rust side already classifies failures (`AppError`, docs/ARCHITECTURE.md
 * §6.3), so nothing here invents policy. This module exists to make the envelope
 * trustworthy at the edge: a rejected `invoke` may arrive as an `AppError`
 * object, as the same object serialised into a string, or as a transport-level
 * `Error` when the boundary itself broke. One normaliser turns all three into an
 * envelope, so stores never branch on the shape of a rejection.
 *
 * Pure: no Vue import, no `@tauri-apps/api` import. That is what lets
 * `errors.test.ts` run under plain `node --test`.
 */

import type { AppError, ErrorCode, RecoveryAction, RecoveryKind } from "../ipc/types";

/** Mirrors the Rust cap on `detail` (docs/ARCHITECTURE.md §6.3): 4 KiB. */
export const MAX_DETAIL_CHARS = 4096;

/** Codes serialise as `snake_case`; anything else did not come from the core. */
const CODE_PATTERN = /^[a-z][a-z0-9_]*$/;

const RECOVERY_KEYS = {
  retry: "retry",
  redetect: "redetect",
  start_server: "startServer",
  fetch_server: "fetchServer",
  attach_instead: "attachInstead",
  open_settings: "openSettings",
  reset_override: "resetOverride",
  run_preflight: "runPreflight",
  review_script: "reviewScript"
} as const satisfies Record<RecoveryKind, string>;

/**
 * The recovery surface as stores register it.
 *
 * A store supplies only the buttons it can honour: a session store has no
 * `fetchServer`, and its absence is reported rather than faked by a no-op.
 */
export type RecoveryHandlers = {
  [Key in (typeof RECOVERY_KEYS)[RecoveryKind]]?: (
    action: RecoveryAction
  ) => void | Promise<void>;
};

/** What happened to one recovery click. */
export type RecoveryOutcome =
  | { status: "handled"; kind: RecoveryKind; label: string }
  | { status: "unhandled"; kind: RecoveryKind; label: string; reason: string }
  | { status: "failed"; kind: RecoveryKind; label: string; error: AppError };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isRecoveryAction(value: unknown): value is RecoveryAction {
  if (!isRecord(value)) {
    return false;
  }

  const kind = value.kind;
  const target = value.target;

  return (
    typeof kind === "string" &&
    Object.prototype.hasOwnProperty.call(RECOVERY_KEYS, kind) &&
    typeof value.label === "string" &&
    (target === null || typeof target === "string")
  );
}

/**
 * True only for a complete `AppError` envelope.
 *
 * All five fields must be present with the documented types: `detail` and
 * `recovery` are `null` when absent, never omitted, so a guard has one shape to
 * accept instead of four to guess at.
 *
 * The code is validated as a `snake_case` token rather than against the enum.
 * The Rust side owns the list of codes, and a new one must not need a frontend
 * release to be recognised — only its recovery action is frontend-relevant, and
 * an unknown kind is rejected here.
 */
export function isAppError(value: unknown): value is AppError {
  if (!isRecord(value)) {
    return false;
  }

  const recovery = value.recovery;

  return (
    typeof value.code === "string" &&
    CODE_PATTERN.test(value.code) &&
    typeof value.message === "string" &&
    (value.detail === null || typeof value.detail === "string") &&
    (recovery === null || isRecoveryAction(recovery)) &&
    typeof value.retryable === "boolean"
  );
}

function cap(detail: string): string {
  if (detail.length <= MAX_DETAIL_CHARS) {
    return detail;
  }

  // Slice on a code-unit boundary near the cap; the Rust side caps on a UTF-8
  // boundary, so trim a dangling low surrogate rather than emit half a pair.
  const head = detail.slice(0, MAX_DETAIL_CHARS);
  const last = head.charCodeAt(head.length - 1);
  const truncated = last >= 0xd800 && last <= 0xdbff ? head.slice(0, -1) : head;

  return `${truncated}…`;
}

function internalError(message: string, detail: string | null): AppError {
  return {
    code: "internal" satisfies ErrorCode,
    message,
    detail: detail === null ? null : cap(detail),
    recovery: null,
    retryable: false
  };
}

/** Parses a string that might be a serialised `AppError`, as Tauri can deliver. */
function fromJsonString(text: string): AppError | null {
  const trimmed = text.trim();
  if (!trimmed.startsWith("{")) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(trimmed);
    return isAppError(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function messageOf(error: unknown): string {
  if (typeof error === "string") {
    const text = error.trim();
    return text === "" ? "Unknown failure" : cap(text);
  }

  if (error instanceof Error) {
    return error.message.trim() === "" ? error.name : error.message;
  }

  return "Unexpected failure";
}

/**
 * Turns anything a rejected promise can carry into an `AppError`.
 *
 * A real envelope is returned untouched — its `code` is what the UI switches on.
 * Everything else becomes `internal`, with the transport text kept in `detail`
 * for the terminal instead of being promoted to a fake classification.
 */
export function normalizeError(error: unknown): AppError {
  if (isAppError(error)) {
    return error;
  }

  if (typeof error === "string") {
    const parsed = fromJsonString(error);
    if (parsed !== null) {
      return parsed;
    }

    return internalError(messageOf(error), null);
  }

  if (error instanceof Error) {
    const stack = error.stack;
    return internalError(messageOf(error), typeof stack === "string" ? stack : null);
  }

  if (isRecord(error) && typeof error.message === "string") {
    // A partially-shaped rejection: keep the text, classify nothing.
    return internalError(error.message, null);
  }

  return internalError("Unexpected failure", error === undefined ? null : String(error));
}

/** The handler slot a recovery kind maps to, for exhaustive UI registration. */
export function recoveryHandlerKey(kind: RecoveryKind): keyof RecoveryHandlers {
  return RECOVERY_KEYS[kind];
}

/**
 * Runs the handler a recovery action names.
 *
 * Never throws: a missing handler is reported as `unhandled` so the terminal can
 * say which capability the current region does not have, and a throwing handler
 * becomes `failed` with a normalised envelope.
 */
export async function dispatchRecoveryAction(
  action: RecoveryAction,
  handlers: RecoveryHandlers
): Promise<RecoveryOutcome> {
  const key = recoveryHandlerKey(action.kind);
  const handler = handlers[key];

  if (handler === undefined) {
    return {
      status: "unhandled",
      kind: action.kind,
      label: action.label,
      reason: `no handler is registered for ${key}`
    };
  }

  try {
    await handler(action);
    return { status: "handled", kind: action.kind, label: action.label };
  } catch (error) {
    return {
      status: "failed",
      kind: action.kind,
      label: action.label,
      error: normalizeError(error)
    };
  }
}
