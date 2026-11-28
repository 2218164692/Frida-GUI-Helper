<script setup lang="ts">
/**
 * CodeMirror 6 host. Owns exactly one `EditorView`, created on mount and
 * destroyed on unmount; the surrounding app sees `modelValue` in and
 * `update:modelValue` out, nothing else.
 */

import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { Compartment, EditorState } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { createBaseExtensions, createThemeExtensions } from "./editor-extensions";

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
</script>

<template>
  <div ref="host" class="h-full min-h-0 overflow-hidden" />
</template>
