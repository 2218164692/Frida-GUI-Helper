/**
 * Local script library: the scripts saved on this machine.
 *
 * Loading a script writes the editor document, so the editor, the header, and
 * the parameter rail all see the same source. Saving the current document keeps
 * its id, which makes the next save an upsert rather than a duplicate.
 */

import { computed, ref } from "vue";

import {
  scriptLocalDelete,
  scriptLocalList,
  scriptLocalRecordRun,
  scriptLocalSave
} from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppError, LocalScript, ScriptSaveRequest } from "../ipc/types";
import {
  detachEditorScript,
  editorScriptId,
  editorScriptName,
  editorSource,
  loadEditorDocument
} from "./editor";

const scripts = ref<LocalScript[]>([]);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

function time(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

const ordered = computed<LocalScript[]>(() =>
  [...scripts.value].sort((left, right) => {
    if (left.favorite !== right.favorite) {
      return left.favorite ? -1 : 1;
    }

    const used = time(right.lastUsedAt) - time(left.lastUsedAt);
    if (used !== 0) {
      return used;
    }

    const touched = time(right.updatedAt) - time(left.updatedAt);
    if (touched !== 0) {
      return touched;
    }

    return left.name.localeCompare(right.name);
  })
);

async function track<T>(task: () => Promise<T>): Promise<T | null> {
  pending.value += 1;
  try {
    const value = await task();
    lastError.value = null;
    return value;
  } catch (error) {
    lastError.value = normalizeError(error);
    return null;
  } finally {
    pending.value -= 1;
  }
}

function upsert(script: LocalScript): void {
  const index = scripts.value.findIndex((entry) => entry.id === script.id);
  if (index === -1) {
    scripts.value = [...scripts.value, script];
    return;
  }

  const next = [...scripts.value];
  next[index] = script;
  scripts.value = next;
}

/** Reloads every saved script. */
export async function refreshScripts(): Promise<LocalScript[]> {
  const list = await track(scriptLocalList);
  if (list !== null) {
    scripts.value = list;
  }

  return scripts.value;
}

/** Loads one script's source into the editor. */
export function openScript(id: string): LocalScript | null {
  const script = scripts.value.find((entry) => entry.id === id) ?? null;
  if (script === null) {
    return null;
  }

  loadEditorDocument({
    source: script.source,
    name: script.name,
    id: script.id
  });

  return script;
}

/** Saves the current editor document as a local script, creating or updating. */
export async function saveCurrentScript(): Promise<LocalScript | null> {
  const request: ScriptSaveRequest = {
    name: editorScriptName.value,
    source: editorSource.value,
    origin: "local"
  };

  if (editorScriptId.value !== null) {
    request.id = editorScriptId.value;
  }

  const saved = await track(() => scriptLocalSave(request));
  if (saved === null) {
    return null;
  }

  upsert(saved);
  loadEditorDocument({ source: saved.source, name: saved.name, id: saved.id });

  return saved;
}

/** Removes one saved script; the editor keeps whatever it already holds. */
export async function deleteScript(id: string): Promise<boolean> {
  await track(() => scriptLocalDelete({ id }));
  if (lastError.value !== null) {
    return false;
  }

  scripts.value = scripts.value.filter((script) => script.id !== id);

  // The editor must stop naming a record that no longer exists, or the next
  // save would submit that id and the backend would answer `script_not_found`.
  if (editorScriptId.value === id) {
    detachEditorScript();
  }

  return true;
}

/** Bumps a script's last-used time after an injection. */
export async function recordScriptRun(id: string): Promise<void> {
  await track(() => scriptLocalRecordRun({ id }));
}

/** Drops the local list, for a teardown or a transport reset. */
export function clearScripts(): void {
  scripts.value = [];
  lastError.value = null;
}

export const scriptListState = ordered;
export const scriptBusy = computed(() => pending.value > 0);
export const scriptError = computed(() => lastError.value);
