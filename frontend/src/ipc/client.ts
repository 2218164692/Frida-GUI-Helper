/**
 * Typed command client for the M0 shell.
 *
 * Inside Tauri every call crosses the real IPC boundary. In a standalone Vite
 * tab (`npm run dev`, no host) the same call resolves to a clearly labelled
 * mock, so the workbench is reviewable in a browser without pretending that a
 * backend answered.
 */

import { hasTauriHost, invokeCommand } from "../lib/tauri-api";
import type { AppInfo, AppInfoHandshake } from "./types";

const PREVIEW_APP_INFO: AppInfo = {
  name: "Frida GUI Helper",
  version: __APP_VERSION__,
  platform: "browser",
  arch: "browser",
  fridaTargetVersion: __FRIDA_VERSION__,
  toolchainMode: "system-first"
};

function elapsedMs(startedAt: number): number {
  return Math.round((performance.now() - startedAt) * 10) / 10;
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Reads the shell identity through `get_app_info`.
 *
 * Degrades instead of throwing: a browser tab gets the preview payload, and a
 * host that fails the call falls back to the same payload with the failure
 * recorded in `fallbackReason`.
 */
export async function getAppInfo(): Promise<AppInfoHandshake> {
  const startedAt = performance.now();

  if (!hasTauriHost()) {
    return {
      info: PREVIEW_APP_INFO,
      origin: "preview",
      latencyMs: elapsedMs(startedAt)
    };
  }

  try {
    const info = await invokeCommand<AppInfo>("get_app_info");
    return { info, origin: "tauri", latencyMs: elapsedMs(startedAt) };
  } catch (error) {
    return {
      info: PREVIEW_APP_INFO,
      origin: "preview",
      latencyMs: elapsedMs(startedAt),
      fallbackReason: describe(error)
    };
  }
}
