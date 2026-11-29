/**
 * Editor document store: the script source, its display name, and the local
 * script it came from.
 *
 * The document lives here rather than in `AppShell` because three regions need
 * it: the editor renders it, the header injects and saves it, and the pre-flight
 * dialog's target context does not care. Keeping one reference means loading a
 * profile, opening a local script, and typing in CodeMirror all write the same
 * value.
 */

import { computed, ref } from "vue";

import { DEFAULT_SCRIPT } from "../domain/default-script";

const source = ref(DEFAULT_SCRIPT);
const name = ref("untitled.js");
const scriptId = ref<string | null>(null);

/** One edit from CodeMirror; the value is the whole document. */
export function setEditorSource(next: string): void {
  source.value = next;
}

/** Renames the document without touching its contents. */
export function setEditorName(next: string): void {
  name.value = next.trim() === "" ? "untitled.js" : next.trim();
}

/** Replaces the document, for a profile or a saved script. */
export function loadEditorDocument(document: {
  source: string;
  name: string;
  id: string | null;
}): void {
  source.value = document.source;
  name.value = document.name.trim() === "" ? "untitled.js" : document.name.trim();
  scriptId.value = document.id;
}

/** Clears the link to a saved script without discarding the text. */
export function detachEditorScript(): void {
  scriptId.value = null;
}

export const editorSource = computed(() => source.value);
export const editorScriptName = computed(() => name.value);
export const editorScriptId = computed(() => scriptId.value);
