/**
 * The IPC transport seam.
 *
 * This is the only module in the frontend allowed to import `@tauri-apps/api`
 * (AGENTS.md §4.5). Stores and components go through `src/ipc/client.ts`, so
 * swapping the transport or faking it in a browser preview never reaches them.
 */

import { invoke } from "@tauri-apps/api/core";

/** True when the bundle runs inside a Tauri window rather than a bare Vite tab. */
export function hasTauriHost(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** Sends one command across the IPC boundary and returns its typed payload. */
export function invokeCommand<TResponse>(
  command: string,
  args?: Record<string, unknown>
): Promise<TResponse> {
  return invoke<TResponse>(command, args);
}
