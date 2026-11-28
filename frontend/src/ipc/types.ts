/**
 * DTO mirrors of `src-tauri/src/commands/*.rs`.
 *
 * One type per wire payload, field-for-field, camelCase. When a Rust DTO moves,
 * this file moves with it in the same commit (docs/ARCHITECTURE.md §6.1).
 */

/** Mirrors `commands::health::AppInfo` — the shell identity and pinned versions. */
export interface AppInfo {
  name: string;
  version: string;
  platform: string;
  arch: string;
  fridaTargetVersion: string;
  toolchainMode: string;
}

/** Where an `AppInfo` payload came from. */
export type AppInfoOrigin = "tauri" | "preview";

/**
 * The M0 tracer-bullet handshake: the payload plus how it was obtained, so the
 * terminal can show whether IPC is live or the shell is in browser preview.
 */
export interface AppInfoHandshake {
  info: AppInfo;
  origin: AppInfoOrigin;
  latencyMs: number;
  /** Present when a Tauri host answered with an error and the mock took over. */
  fallbackReason?: string;
}

/**
 * Mirrors `error::ErrorCode` — the stable classification codes from
 * docs/ARCHITECTURE.md §6.3. The frontend switches on these strings, never on
 * `message` text.
 */
export type ErrorCode =
  | "toolchain_missing"
  | "toolchain_version_mismatch"
  | "toolchain_probe_failed"
  | "adb_unavailable"
  | "device_not_found"
  | "device_unauthorized"
  | "abi_unsupported"
  | "server_not_running"
  | "server_version_mismatch"
  | "server_push_failed"
  | "target_not_found"
  | "spawn_timeout"
  | "session_not_found"
  | "session_exited"
  | "script_invalid"
  | "params_invalid"
  | "storage_corrupt"
  | "storage_io"
  | "codeshare_unreachable"
  | "codeshare_fingerprint_mismatch"
  | "download_failed"
  | "checksum_mismatch"
  | "cancelled"
  | "internal";

/** Mirrors `error::RecoveryKind` — what a recovery button does. */
export type RecoveryKind =
  | "retry"
  | "redetect"
  | "start_server"
  | "fetch_server"
  | "attach_instead"
  | "open_settings"
  | "reset_override"
  | "run_preflight"
  | "review_script";

/** Mirrors `error::RecoveryAction`. */
export interface RecoveryAction {
  kind: RecoveryKind;
  label: string;
  target: string | null;
}

/**
 * Mirrors `error::AppError` — the envelope every failing command returns.
 *
 * All five fields are always present; absent values arrive as `null`, so a
 * guard never has to distinguish "missing" from "empty".
 */
export interface AppError {
  code: ErrorCode;
  message: string;
  detail: string | null;
  recovery: RecoveryAction | null;
  retryable: boolean;
}

/** Mirrors `events::EventName` — additive-only, `seq`/`at` are always present. */
export type EventName =
  | "app:log"
  | "session:updated"
  | "session:log"
  | "runtime:progress";

/** Mirrors `events::LogLevel`. */
export type LogLevel = "debug" | "info" | "warn" | "error";

/** Mirrors `events::LogStream`. */
export type LogStream = "stdout" | "stderr" | "system";

/** Mirrors `events::SessionState`. */
export type SessionState = "starting" | "running" | "stopping" | "exited" | "failed";

/** Mirrors `events::RuntimePhase`. */
export type RuntimePhase = "resolve" | "download" | "verify" | "install" | "done" | "failed";
