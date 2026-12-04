/**
 * MCP store: the built-in agent endpoint as the settings panel and the sidebar
 * render it.
 *
 * One `McpStatus` in memory, because the four commands all answer with it: a
 * refresh, a start, a stop, and a token rotation each replace the same value, so
 * the badge, the port, and the generated client snippets can never describe
 * different listeners.
 *
 * Two rules:
 *
 * 1. **A failed call never invents a status.** The previous answer is kept and
 *    the failure is reported, so the panel shows the last truth plus the error
 *    rather than a confident "Stopped".
 * 2. **Saving is not starting.** A save persists the MCP block through
 *    `updateSettings` (one `settings_save`, merged onto the document so the token
 *    survives); the listener is restarted only when it is running *and* the port
 *    changed, because `settings_save` already applies an auth change live.
 */

import { computed, ref } from "vue";

import { mcpRotateToken, mcpStart, mcpStatus, mcpStop } from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppError, McpSettings, McpStartRequest, McpStatus } from "../ipc/types";
import { updateSettings, type SettingsUpdateOutcome } from "./workspace";
import { recordNote } from "./workbench";

const status = ref<McpStatus | null>(null);
const busy = ref(false);
const lastError = ref<AppError | null>(null);

/** Runs one call, adopting its answer or reporting its failure. */
async function attempt(
  label: string,
  call: () => Promise<McpStatus>
): Promise<McpStatus | null> {
  busy.value = true;

  try {
    const answer = await call();
    status.value = answer;
    lastError.value = null;

    return answer;
  } catch (error) {
    const failure = normalizeError(error);
    lastError.value = failure;
    recordNote(`${label} failed: ${failure.message}`, "error", "mcp");

    return null;
  } finally {
    busy.value = false;
  }
}

/**
 * Reads the listener's state.
 *
 * Called on mount by the sidebar and the panel. A failure leaves the last known
 * status in place, so a transient IPC error does not repaint "not running".
 */
export async function refreshMcpStatus(): Promise<McpStatus | null> {
  return attempt("mcp status", mcpStatus);
}

/**
 * Binds the listener, persisting the overrides the request carries.
 *
 * The port, auth policy, and auto-start flag travel with the start so the file
 * and the socket agree; no request means "start what is stored".
 */
export async function startMcpServer(
  request?: McpStartRequest
): Promise<McpStatus | null> {
  const answer = await attempt("mcp start", () => mcpStart(request));

  if (answer !== null) {
    recordNote(`mcp server listening on ${answer.endpointUrl}`, "info", "mcp");
  }

  return answer;
}

/** Releases the port. Idempotent at the boundary, so a double click is harmless. */
export async function stopMcpServer(): Promise<McpStatus | null> {
  const answer = await attempt("mcp stop", mcpStop);

  if (answer !== null) {
    recordNote("mcp server stopped", "info", "mcp");
  }

  return answer;
}

/** Mints a new bearer token; every configured agent must be updated afterwards. */
export async function rotateMcpToken(): Promise<McpStatus | null> {
  const answer = await attempt("mcp token rotation", mcpRotateToken);

  if (answer !== null) {
    recordNote("mcp bearer token rotated", "info", "mcp");
  }

  return answer;
}

/**
 * Persists part of the MCP block and applies the part a live listener can feel.
 *
 * The merge happens in `stores/workspace.ts` onto the document in force, so a
 * save that names only `enabled` cannot blank the token or the port. A running
 * listener is restarted only for a port change: `settings_save` updates the auth
 * policy of the live listener itself.
 */
export async function saveMcpSettings(
  patch: Partial<McpSettings>
): Promise<SettingsUpdateOutcome> {
  const wasRunning = status.value?.running === true;
  const runningPort = wasRunning ? status.value?.port : null;

  const outcome = await updateSettings({ mcp: patch });

  if (outcome.status !== "saved") {
    lastError.value = outcome.error;
    return outcome;
  }

  lastError.value = null;

  if (runningPort !== null && runningPort !== outcome.settings.mcp?.port) {
    await startMcpServer();
  } else {
    await refreshMcpStatus();
  }

  return outcome;
}

/** Turns auto-start on or off, leaving the rest of the block untouched. */
export async function saveMcpAutoStart(
  enabled: boolean
): Promise<SettingsUpdateOutcome> {
  return saveMcpSettings({ enabled });
}

export const mcpStatusState = computed(() => status.value);
export const mcpRunning = computed(() => status.value?.running === true);
export const mcpBusy = computed(() => busy.value);
export const mcpError = computed(() => lastError.value);
