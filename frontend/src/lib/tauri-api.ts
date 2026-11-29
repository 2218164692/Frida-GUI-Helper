/**
 * The IPC transport seam.
 *
 * This is the only module in the frontend allowed to import `@tauri-apps/api`
 * (AGENTS.md §4.5). Stores and components go through `src/ipc/client.ts`, so
 * swapping the transport or faking it in a browser preview never reaches them.
 *
 * Both directions live here: `invokeCommand` for commands, `listenEvent` for the
 * four `app:log` / `session:*` / `runtime:progress` events. Subscribing once and
 * fanning out is `ipc/client.ts`'s job (docs/ARCHITECTURE.md §6.4).
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

/** Cancels one event subscription; safe to call more than once. */
export type Unsubscribe = () => void;

/** A no-op subscription, used when no Tauri host is present. */
const NOOP_UNSUBSCRIBE: Unsubscribe = () => {};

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

/**
 * Subscribes to one event name and hands over the payload only.
 *
 * Tauri's envelope carries the event name and id as well; no caller needs them,
 * because `ipc/client.ts` already knows which name it subscribed to. Without a
 * host the subscription resolves immediately to a no-op, so a browser preview
 * never throws where the desktop build listens.
 */
export async function listenEvent<T>(
  event: string,
  handler: (payload: T) => void
): Promise<Unsubscribe> {
  if (!hasTauriHost()) {
    return NOOP_UNSUBSCRIBE;
  }

  const unlisten: UnlistenFn = await listen<T>(event, (message) => {
    handler(message.payload);
  });

  return unlisten;
}
