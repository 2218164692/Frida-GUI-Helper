<script setup lang="ts">
/**
 * The editor region: toolbar, script canvas, and the `@frida-gui` panel.
 *
 * The toolbar and the panel are siblings of the editor, so the toolbar can ask
 * for Find and Format without owning an `EditorView`: the single editor instance
 * is created by `CodeMirrorEditor.vue` and reached through the handle it exposes.
 * The panel is always mounted; `ParameterBar` owns the debounced schema refresh.
 *
 * Placement is one flex container: a column below 1280px (panel on top), a row at
 * or above it (panel as the right rail), per docs/ARCHITECTURE.md §7.3.
 */

import { defineAsyncComponent, ref } from "vue";
import EditorToolbar from "./EditorToolbar.vue";
import ParameterBar from "../params/ParameterBar.vue";
import { editorSource, setEditorSource } from "../../stores/editor";
import { t } from "../../stores/locale";
import { resolvedTheme } from "../../stores/theme";
import { workbenchParametersOpen } from "../../stores/workbench";
import type { EditorHandle } from "./editor-extensions";

// Lazily loaded so the first paint does not pay for CodeMirror.
const CodeMirrorEditor = defineAsyncComponent(() => import("./CodeMirrorEditor.vue"));

const editor = ref<EditorHandle | null>(null);

function find(): void {
  editor.value?.openFind();
}

function format(): void {
  editor.value?.formatDocument();
}
</script>

<template>
  <div class="editor-surface">
    <EditorToolbar @find="find" @format="format" />

    <div class="editor-stack">
      <div class="editor-main">
        <Suspense>
          <CodeMirrorEditor
            ref="editor"
            :model-value="editorSource"
            :dark="resolvedTheme === 'dark'"
            @update:model-value="setEditorSource"
          />
          <template #fallback>
            <div class="flex h-full items-center justify-center font-mono text-[11px] text-text-muted">
              {{ t("editor.loading") }}
            </div>
          </template>
        </Suspense>
      </div>

      <ParameterBar :open="workbenchParametersOpen" />
    </div>
  </div>
</template>

<style scoped>
.editor-surface {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-width: 0;
  min-height: 0;
}

.editor-stack {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-width: 0;
  min-height: 0;
}

.editor-main {
  flex: 1;
  min-width: 0;
  min-height: 0;
}

@media (min-width: 1280px) {
  .editor-stack {
    flex-direction: row;
  }
}
</style>
