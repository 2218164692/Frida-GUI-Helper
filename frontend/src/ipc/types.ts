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
