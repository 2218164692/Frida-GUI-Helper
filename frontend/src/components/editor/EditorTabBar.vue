<script setup lang="ts">
/**
 * The editor's tab strip, one row above the toolbar.
 *
 * Every close goes through `requestCloseTab`, which is the only path that can
 * ask about unsaved text: the strip knows how to *draw* a dirty dot, not when it
 * is safe to drop a document. The `×` and a middle click are the same intent.
 *
 * The strip scrolls horizontally instead of shrinking tabs, so twenty open
 * scripts stay readable and the active tab never collapses to an ellipsis-only
 * sliver.
 */

import { Plus } from "@lucide/vue";
import {
  editorActiveTabId,
  editorTabs,
  isTabDirty,
  newTab,
  requestCloseTab,
  selectTab
} from "../../stores/editor";
import { t } from "../../stores/locale";
import { saveCurrentScript } from "../../stores/scripts";

/** Saves the tab `requestCloseTab` has just activated; `false` aborts the close. */
async function saveAndCheck(): Promise<boolean> {
  const saved = await saveCurrentScript();
  return saved !== null;
}

function close(id: string): void {
  requestCloseTab(id, saveAndCheck);
}
</script>

<template>
  <div
    class="flex h-8 shrink-0 items-stretch overflow-x-auto border-b border-border bg-chrome"
    role="tablist"
    :aria-label="t('editor.tabsAria')"
  >
    <div
      v-for="tab in editorTabs"
      :key="tab.id"
      role="tab"
      tabindex="0"
      class="group flex h-full max-w-[13rem] min-w-[5.5rem] shrink-0 cursor-pointer items-center gap-1.5 border-b border-r border-r-border px-2 font-mono text-[11px] transition-colors duration-150"
      :class="
        tab.id === editorActiveTabId
          ? 'border-b-accent bg-canvas text-text'
          : 'border-b-border bg-chrome text-text-muted hover:bg-surface hover:text-text'
      "
      :aria-selected="tab.id === editorActiveTabId"
      :title="tab.name"
      @click="selectTab(tab.id)"
      @keydown.enter.prevent="selectTab(tab.id)"
      @keydown.space.prevent="selectTab(tab.id)"
      @auxclick.middle.prevent="close(tab.id)"
    >
      <span
        v-if="isTabDirty(tab)"
        class="shrink-0 text-[8px] leading-none text-warning"
        :aria-label="t('editor.unsavedTitle')"
        :title="t('editor.unsavedTitle')"
        >●</span
      >
      <span class="truncate">{{ tab.name }}</span>

      <button
        type="button"
        class="ml-auto flex h-4 w-4 shrink-0 items-center justify-center rounded text-[12px] leading-none text-text-muted hover:bg-surface-active hover:text-text"
        :title="t('editor.closeTab')"
        :aria-label="t('editor.closeTab')"
        @click.stop="close(tab.id)"
      >
        ×
      </button>
    </div>

    <button
      type="button"
      class="flex h-full w-8 shrink-0 items-center justify-center text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
      :title="t('editor.newTab')"
      :aria-label="t('editor.newTab')"
      @click="newTab()"
    >
      <Plus :size="13" :stroke-width="1.5" />
    </button>
  </div>
</template>
