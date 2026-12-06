/**
 * Script panel state: the local library, the compiled-in hub, and the commands
 * that move a script in and out of the editor.
 *
 * Loading a script writes the editor document, so the editor, the header, and
 * the parameter rail all see the same source. Saving the current document keeps
 * its id, which makes the next save an upsert rather than a duplicate; opening a
 * hub template or importing a file loads the text with no id at all, so saving
 * one of those creates a local copy instead of reaching into the catalog.
 *
 * `script_local_save` replaces the whole record, so a save built from the editor
 * alone would clear the star, the tags, the description, and the origin of the
 * script it was editing. Every save here starts from the stored record and
 * overlays only what the action actually changes.
 *
 * Every command reports its outcome here, once, into the application log. The
 * toolbar and the sidebar are two clicks into the same commands, and neither can
 * be trusted to be on screen when a save fails: reporting in the store is what
 * keeps a failure from being swallowed by whichever button started it.
 */

import { computed, ref } from "vue";

import {
  scriptHubList,
  scriptImport,
  scriptLocalDelete,
  scriptLocalList,
  scriptLocalRecordRun,
  scriptLocalSave
} from "../ipc/client";
import { normalizeTags } from "../domain/script-catalog";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  ImportedScript,
  LocalScript,
  ScriptSaveRequest,
  ScriptTemplate
} from "../ipc/types";
import {
  detachEditorScript,
  editorScriptId,
  editorScriptName,
  editorSource,
  loadEditorDocument,
  markActiveTabSaved,
  renameEditorScriptById
} from "./editor";
import { recordNote } from "./workbench";

const scripts = ref<LocalScript[]>([]);
const hub = ref<ScriptTemplate[]>([]);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

/** Log source every script command reports under. */
const LOG_SOURCE = "script";

function report(message: string, level: "info" | "error" = "info"): void {
  recordNote(message, level, LOG_SOURCE);
}

/** One failed command, in the words the terminal shows. */
function reportFailure(action: string): void {
  report(`script ${action} failed: ${lastError.value?.message ?? "unknown error"}`, "error");
}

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

function find(id: string | null): LocalScript | undefined {
  if (id === null) {
    return undefined;
  }

  return scripts.value.find((entry) => entry.id === id);
}

/**
 * The stored half of a save: what the editor does not carry.
 *
 * A brand-new script has no record, so the defaults are the empty metadata the
 * backend writes for a create.
 */
function storedMetadata(
  existing: LocalScript | undefined
): Pick<ScriptSaveRequest, "favorite" | "tags" | "description" | "origin"> {
  return {
    favorite: existing?.favorite ?? false,
    tags: existing?.tags ?? [],
    description: existing?.description ?? "",
    origin: existing?.origin ?? "local"
  };
}

/**
 * A request that writes one record back unchanged.
 *
 * `script_local_save` replaces every field, so a metadata-only action starts
 * from this and overrides the one field it changes; anything it left out would
 * be stored as empty.
 */
function storedRecord(existing: LocalScript): ScriptSaveRequest {
  return {
    id: existing.id,
    name: existing.name,
    description: existing.description,
    tags: existing.tags,
    favorite: existing.favorite,
    source: existing.source,
    origin: existing.origin
  };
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
  if (list === null) {
    reportFailure("refresh");
    return scripts.value;
  }

  scripts.value = list;
  return scripts.value;
}

/** Loads one script's source into the editor. */
export function openScript(id: string): LocalScript | null {
  const script = find(id);
  if (script === undefined) {
    return null;
  }

  loadEditorDocument({
    source: script.source,
    name: script.name,
    id: script.id
  });
  report(`script loaded · ${script.name}`);

  return script;
}

/**
 * Reads the hub catalog, once.
 *
 * The catalog is compiled into the binary and cannot change while the window is
 * open, so the first read is cached; `force` is for a transport reset or a retry
 * after the first read failed.
 */
export async function loadHubTemplates(force = false): Promise<ScriptTemplate[]> {
  if (!force && hub.value.length > 0) {
    return hub.value;
  }

  const list = await track(scriptHubList);
  if (list === null) {
    reportFailure("hub read");
    return hub.value;
  }

  hub.value = list;
  return hub.value;
}

/**
 * Loads a hub template into the editor as an unsaved document.
 *
 * The template is a starting point, never a library record: the document is
 * loaded with no id, so Save current creates a local copy and a later edit of
 * that copy cannot write back into the compiled-in catalog.
 */
export async function openHubTemplate(id: string): Promise<ScriptTemplate | null> {
  const template = (await loadHubTemplates()).find((entry) => entry.id === id) ?? null;
  if (template === null) {
    return null;
  }

  loadEditorDocument({ source: template.source, name: template.name, id: null });
  report(`hub template loaded · ${template.name}`);

  return template;
}

/** Saves the current editor document as a local script, creating or updating. */
export async function saveCurrentScript(): Promise<LocalScript | null> {
  const id = editorScriptId.value;
  const request: ScriptSaveRequest = {
    name: editorScriptName.value,
    source: editorSource.value,
    ...storedMetadata(find(id))
  };

  if (id !== null) {
    request.id = id;
  }

  const saved = await track(() => scriptLocalSave(request));
  if (saved === null) {
    reportFailure("save");
    return null;
  }

  upsert(saved);
  // Saving confirms the tab that is already open; reloading the document would
  // mint a duplicate tab and leave the dirty badge on the one just written.
  markActiveTabSaved({ id: saved.id, name: saved.name, source: saved.source });
  report(`script saved · ${saved.name}`);

  return saved;
}

/** Flips one script's star and keeps every other field as stored. */
export async function toggleScriptFavorite(id: string): Promise<LocalScript | null> {
  const existing = find(id);
  if (existing === undefined) {
    return null;
  }

  const saved = await track(() =>
    scriptLocalSave({ ...storedRecord(existing), favorite: !existing.favorite })
  );
  if (saved === null) {
    reportFailure("favorite");
    return null;
  }

  upsert(saved);
  report(`script ${saved.favorite ? "starred" : "unstarred"} · ${saved.name}`);

  return saved;
}

/** What the metadata dialog may change; the source is never one of them. */
export interface ScriptMetadataPatch {
  name?: string;
  description?: string;
  tags?: readonly string[];
  favorite?: boolean;
}

/** Writes name, description, tags, and the star without touching the source. */
export async function saveScriptMetadata(
  id: string,
  patch: ScriptMetadataPatch
): Promise<LocalScript | null> {
  const existing = find(id);
  if (existing === undefined) {
    return null;
  }

  const name = (patch.name ?? existing.name).trim();
  if (name === "") {
    report("script metadata not saved: a name is required", "error");
    return null;
  }

  const saved = await track(() =>
    scriptLocalSave({
      ...storedRecord(existing),
      name,
      description: patch.description ?? existing.description,
      tags: normalizeTags(patch.tags ?? existing.tags),
      favorite: patch.favorite ?? existing.favorite
    })
  );
  if (saved === null) {
    reportFailure("metadata save");
    return null;
  }

  upsert(saved);

  // The header names the document after the record it came from, so a rename
  // must reach every tab showing it or the next save writes the old name back.
  renameEditorScriptById(saved.id, saved.name);

  report(`script metadata saved · ${saved.name}`);

  return saved;
}

/** Removes one saved script; the editor keeps whatever it already holds. */
export async function deleteScript(id: string): Promise<boolean> {
  const name = find(id)?.name ?? id;

  await track(() => scriptLocalDelete({ id }));
  if (lastError.value !== null) {
    reportFailure("delete");
    return false;
  }

  scripts.value = scripts.value.filter((script) => script.id !== id);

  // Every open tab must stop naming a record that no longer exists, or the next
  // save would submit that id and the backend would answer `script_not_found`.
  detachEditorScript(id);

  report(`script deleted · ${name}`);

  return true;
}

/**
 * Reads a script file the user picked into the editor.
 *
 * The read is the backend's, so the 2 MiB cap, the UTF-8 check, and the
 * regular-file check happen before the text crosses into the webview. The
 * document is loaded with no id: importing reads a file, it does not create a
 * library record, and Save current is what keeps it.
 */
export async function importLocalScript(path: string): Promise<ImportedScript | null> {
  const imported = await track(() => scriptImport({ path }));
  if (imported === null) {
    reportFailure("import");
    return null;
  }

  loadEditorDocument({ source: imported.source, name: imported.name, id: null });
  report(`script imported · ${imported.name} (${imported.sizeBytes} B) — save to keep it`);

  return imported;
}

/** Bumps a script's last-used time after an injection. */
export async function recordScriptRun(id: string): Promise<void> {
  await track(() => scriptLocalRecordRun({ id }));
  if (lastError.value !== null) {
    reportFailure("run marker");
  }
}

/** Drops both catalogs, for a teardown or a transport reset. */
export function clearScripts(): void {
  scripts.value = [];
  hub.value = [];
  lastError.value = null;
}

export const scriptListState = ordered;
export const scriptHubState = computed<ScriptTemplate[]>(() => hub.value);
export const scriptBusy = computed(() => pending.value > 0);
export const scriptError = computed(() => lastError.value);
