<script setup lang="ts">
/**
 * CodeMirror 6 host. Owns exactly one `EditorView`, created on mount and
 * destroyed on unmount; the surrounding app sees `modelValue` in and
 * `update:modelValue` out, plus the small `EditorHandle` below for the toolbar's
 * Find and Format actions. No other component constructs an `EditorView`.
 */

import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { Compartment, EditorState } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { openSearchPanel } from "@codemirror/search";
import {
  createBaseExtensions,
  createThemeExtensions,
  formattedDocument,
  type EditorHandle
} from "./editor-extensions";

const props = defineProps<{
  modelValue: string;
  /** Resolved theme, so CodeMirror's own dark facet follows the shell. */
  dark: boolean;
}>();

const emit = defineEmits<{ "update:modelValue": [value: string] }>();

const host = ref<HTMLDivElement | null>(null);
const themeCompartment = new Compartment();
let view: EditorView | null = null;

onMounted(() => {
  if (!host.value) {
    return;
  }

  view = new EditorView({
    parent: host.value,
    state: EditorState.create({
      doc: props.modelValue,
      extensions: [
        ...createBaseExtensions(),
        themeCompartment.of(createThemeExtensions(props.dark)),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            emit("update:modelValue", update.state.doc.toString());
          }
        })
      ]
    })
  });
});

onBeforeUnmount(() => {
  view?.destroy();
  view = null;
});

watch(
  () => props.dark,
  (dark) => {
    view?.dispatch({ effects: themeCompartment.reconfigure(createThemeExtensions(dark)) });
  }
);

watch(
  () => props.modelValue,
  (value) => {
    if (!view) {
      return;
    }

    const current = view.state.doc.toString();
    if (current !== value) {
      view.dispatch({ changes: { from: 0, to: current.length, insert: value } });
    }
  }
);

/**
 * Opens the search panel and leaves focus where the panel put it.
 *
 * `openSearchPanel` mounts the panel and selects `input[name="search"]`; calling
 * `view.focus()` afterwards would pull the caret straight back into the document
 * and the user would have to click the field. The panel is the one action that
 * legitimately owns focus when it opens.
 */
function openFind(): void {
  if (!view) {
    return;
  }

  openSearchPanel(view);
}

/**
 * Re-indents the whole document as one undoable transaction.
 *
 * The caret keeps its offset, clamped to the new length, so formatting does not
 * throw the user to the top of the file.
 */
function formatDocument(): void {
  if (!view) {
    return;
  }

  const current = view.state.doc.toString();
  const formatted = formattedDocument(current);
  if (formatted === null) {
    return;
  }

  const caret = Math.min(view.state.selection.main.head, formatted.length);
  view.dispatch({
    changes: { from: 0, to: current.length, insert: formatted },
    selection: { anchor: caret },
    scrollIntoView: true
  });
  view.focus();
}

function focus(): void {
  view?.focus();
}

defineExpose<EditorHandle>({ openFind, formatDocument, focus });
</script>

<template>
  <div ref="host" class="h-full min-h-0 overflow-hidden" />
</template>
