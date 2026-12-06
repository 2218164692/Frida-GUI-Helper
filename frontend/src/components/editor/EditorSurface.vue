<script setup lang="ts">
/**
 * The editor region: tabs, toolbar, script canvas, minimap, and the `@frida-gui`
 * panel.
 *
 * The toolbar and the panel are siblings of the editor, so the toolbar can ask
 * the document for Find, Format, and the bookmark moves without owning an
 * `EditorView`: the single view is created by `CodeMirrorEditor.vue` and reached
 * through the handle it exposes.
 *
 * Two facts live here because they describe the *region*, not the document: the
 * minimap's viewport metrics (emitted by the editor on scroll/resize) and the
 * pending line jump (a store intent that must wait for the tab switch to settle
 * before the new state can be scrolled).
 *
 * Placement is one flex container: a column below 1280px (panel on top), a row at
 * or above it (panel as the right rail), per docs/ARCHITECTURE.md §7.3.
 */

import { computed, defineAsyncComponent, nextTick, ref, watch } from "vue";
import EditorTabBar from "./EditorTabBar.vue";
import EditorToolbar from "./EditorToolbar.vue";
import EditorMinimap from "./EditorMinimap.vue";
import ParameterBar from "../params/ParameterBar.vue";
import {
  editorActiveTabId,
  editorBookmarks,
  editorMinimapVisible,
  editorPendingJump,
  editorSource,
  editorTabs,
  setEditorSource,
  setTabBookmarks
} from "../../stores/editor";
import { resolvedLocale, t } from "../../stores/locale";
import { resolvedTheme } from "../../stores/theme";
import { workbenchParametersOpen } from "../../stores/workbench";
import type { EditorHandle } from "./editor-extensions";

// Lazily loaded so the first paint does not pay for CodeMirror.
const CodeMirrorEditor = defineAsyncComponent(() => import("./CodeMirrorEditor.vue"));

const editor = ref<EditorHandle | null>(null);
const minimapVisible = computed(() => editorMinimapVisible.value);
const tabIds = computed<readonly string[]>(() => editorTabs.value.map((tab) => tab.id));
const metrics = ref({ scrollTop: 0, scrollHeight: 0, clientHeight: 0 });

function find(): void {
  editor.value?.openFind();
}

function format(): void {
  editor.value?.formatDocument();
}

function bookmark(): void {
  editor.value?.toggleBookmark();
}

function nextBookmark(): void {
  editor.value?.nextBookmark();
}

function scrollToRatio(ratio: number): void {
  editor.value?.scrollToRatio(ratio);
}

/** The editor changed its marked lines; the active tab owns them. */
function handleBookmarks(lines: number[]): void {
  setTabBookmarks(editorActiveTabId.value, lines);
}

/**
 * Reveals a line the store asked for, after the tab switch it may include.
 *
 * The editor swaps `EditorState` in its own watcher; `nextTick` is the point at
 * which that has happened and the requested tab is the live one.
 */
watch(editorPendingJump, async (jump) => {
  if (jump === null) {
    return;
  }

  await nextTick();
  if (jump.tabId !== editorActiveTabId.value) {
    return;
  }

  editor.value?.jumpToLine(jump.line);
});
</script>

<template>
  <div class="editor-surface">
    <EditorTabBar />
    <EditorToolbar
      @find="find"
      @format="format"
      @bookmark="bookmark"
      @next-bookmark="nextBookmark"
    />

    <div class="editor-stack">
      <div class="editor-main">
        <div class="editor-canvas">
          <Suspense>
            <CodeMirrorEditor
              ref="editor"
              :model-value="editorSource"
              :dark="resolvedTheme === 'dark'"
              :tab-id="editorActiveTabId"
              :bookmarks="editorBookmarks"
              :locale="resolvedLocale"
              :open-tab-ids="tabIds"
              @update:model-value="setEditorSource"
              @update:bookmarks="handleBookmarks"
              @scroll-metrics="metrics = $event"
            />
            <template #fallback>
              <div
                class="flex h-full items-center justify-center font-mono text-[11px] text-text-muted"
              >
                {{ t("editor.loading") }}
              </div>
            </template>
          </Suspense>
        </div>

        <EditorMinimap
          v-if="minimapVisible"
          :source="editorSource"
          :bookmarks="editorBookmarks"
          :scroll-top="metrics.scrollTop"
          :scroll-height="metrics.scrollHeight"
          :client-height="metrics.clientHeight"
          :dark="resolvedTheme === 'dark'"
          @scroll-to-ratio="scrollToRatio"
        />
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
  display: flex;
  flex: 1;
  min-width: 0;
  min-height: 0;
}

.editor-canvas {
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
