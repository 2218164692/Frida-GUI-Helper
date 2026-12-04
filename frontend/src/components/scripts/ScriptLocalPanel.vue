<script setup lang="ts">
/**
 * Local tab: the library's toolbar, its tag chips, and its rows.
 *
 * The panel is the interactive half of the Scripts list. It owns the Local
 * surface end to end — Save current, the starred-only toggle, the inline
 * import form, the tag chips, and the row actions — so a row can star, open,
 * rename, or delete a script without the tab switcher or the shared search bar
 * knowing about any of it.
 *
 * The rows and the tag counts are filtered by the parent, because the query is
 * shared with the Hub tab and one filter bar must never disagree with what it
 * counted. Everything that is only the user's local filter state (the selected
 * tag and the favourites flag) is a `v-model` argument, so the parent keeps the
 * single copy of the value `reconcileTag` repairs after a delete. Commands come
 * straight from `stores/scripts.ts`: this file reports nothing and decides
 * nothing that the store already owns.
 */

import { computed, ref } from "vue";
import { FileUp, Loader2, Pencil, Save, Star, Trash2, X } from "@lucide/vue";
import type { TagCount } from "../../domain/script-catalog";
import { t } from "../../stores/locale";
import {
  deleteScript,
  importLocalScript,
  openScript,
  saveCurrentScript,
  toggleScriptFavorite
} from "../../stores/scripts";
import type { LocalScript } from "../../ipc/types";

const props = defineProps<{
  /** The rows this filter leaves, already ordered and filtered. */
  rows: LocalScript[];
  /** Every tag in the whole library, busiest first. */
  tags: TagCount[];
  /** The selected tag, or an empty string for every tag. */
  selectedTag: string;
  favoritesOnly: boolean;
  /** A script command is in flight. */
  busy: boolean;
  /** The record the editor document came from, highlighted in the list. */
  activeScriptId: string | null;
  emptyMessage: string;
}>();

const emit = defineEmits<{
  "update:selectedTag": [value: string];
  "update:favoritesOnly": [value: boolean];
  "edit-meta": [script: LocalScript];
}>();

const importOpen = ref(false);
const importPath = ref("");

const canImport = computed(() => importPath.value.trim() !== "" && !props.busy);

function selectTag(next: string): void {
  emit("update:selectedTag", props.selectedTag === next ? "" : next);
}

/** One tag chip, selected or not; the rule lives here so both chips agree. */
function chipClass(active: boolean): string {
  return active
    ? "border-accent bg-accent-surface text-accent"
    : "border-border text-text-muted hover:text-text";
}

function toggleFavorites(): void {
  emit("update:favoritesOnly", !props.favoritesOnly);
}

function editMetadata(script: LocalScript): void {
  emit("edit-meta", script);
}

/** Reads one file into the editor; the form closes only on a successful read. */
async function submitImport(): Promise<void> {
  if (!canImport.value) {
    return;
  }

  const imported = await importLocalScript(importPath.value.trim());
  if (imported !== null) {
    importPath.value = "";
    importOpen.value = false;
  }
}
</script>

<template>
  <div>
    <div class="mb-1 flex items-center gap-1">
      <button
        type="button"
        class="flex min-w-0 flex-1 items-center justify-center gap-1.5 rounded border border-border px-1.5 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="busy"
        :title="t('scripts.saveCurrentTitle')"
        @click="saveCurrentScript()"
      >
        <Loader2 v-if="busy" :size="11" :stroke-width="1.5" class="animate-spin" />
        <Save v-else :size="11" :stroke-width="1.5" />
        {{ t("scripts.saveCurrent") }}
      </button>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded transition-colors duration-150 hover:bg-surface"
        :class="favoritesOnly ? 'text-warning' : 'text-text-muted hover:text-text'"
        :aria-pressed="favoritesOnly"
        :title="t('scripts.starredOnly')"
        :aria-label="t('scripts.starredOnly')"
        @click="toggleFavorites()"
      >
        <Star :size="12" :stroke-width="1.5" :class="favoritesOnly ? 'fill-current' : ''" />
      </button>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded transition-colors duration-150 hover:bg-surface"
        :class="importOpen ? 'bg-surface text-text' : 'text-text-muted hover:text-text'"
        :aria-expanded="importOpen"
        :title="t('scripts.importTitle')"
        :aria-label="t('scripts.importAria')"
        @click="importOpen = !importOpen"
      >
        <FileUp :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <form v-if="importOpen" class="mb-1 flex items-center gap-1" @submit.prevent="submitImport()">
      <input
        v-model="importPath"
        type="text"
        spellcheck="false"
        :placeholder="t('scripts.importPathPlaceholder')"
        :aria-label="t('scripts.importPathAria')"
        :title="t('scripts.importPathTitle')"
        class="min-w-0 flex-1 rounded border border-border bg-surface px-1.5 py-1 font-mono text-[10.5px] outline-none placeholder:text-text-muted"
      />
      <button
        type="submit"
        class="rounded border border-border px-1.5 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!canImport"
      >
        {{ t("scripts.importSubmit") }}
      </button>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :title="t('scripts.importCancel')"
        :aria-label="t('scripts.importCancel')"
        @click="importOpen = false"
      >
        <X :size="12" :stroke-width="1.5" />
      </button>
    </form>

    <div v-if="tags.length > 0" class="mb-1 flex max-h-[4.75rem] flex-wrap gap-1 overflow-y-auto">
      <button
        type="button"
        class="rounded border px-1.5 py-0.5 text-[10px] transition-colors duration-150"
        :class="chipClass(selectedTag === '')"
        @click="selectTag('')"
      >
        {{ t("common.all") }}
      </button>
      <button
        v-for="entry in tags"
        :key="entry.tag"
        type="button"
        class="rounded border px-1.5 py-0.5 text-[10px] transition-colors duration-150"
        :class="chipClass(selectedTag === entry.tag)"
        :title="t('scripts.filterByTag', { tag: entry.tag })"
        @click="selectTag(entry.tag)"
      >
        {{ entry.tag }}
        <span class="ml-0.5 font-mono text-[9px] opacity-70">{{ entry.count }}</span>
      </button>
    </div>

    <p v-if="rows.length === 0" class="px-1 py-2 text-[11.5px] text-text-muted">
      {{ emptyMessage }}
    </p>

    <ul v-else class="space-y-0.5">
      <li
        v-for="script in rows"
        :key="script.id"
        class="group flex items-center gap-1 rounded px-1 py-1 transition-colors duration-150 hover:bg-surface"
        :class="script.id === activeScriptId ? 'bg-surface-raised' : ''"
      >
        <button
          type="button"
          class="flex h-6 w-5 shrink-0 items-center justify-center rounded transition-colors duration-150"
          :class="script.favorite ? 'text-warning' : 'text-text-muted hover:text-text'"
          :aria-pressed="script.favorite"
          :title="script.favorite ? t('scripts.starRemove') : t('scripts.starAdd')"
          :aria-label="t('scripts.starToggleAria')"
          @click="toggleScriptFavorite(script.id)"
        >
          <Star :size="12" :stroke-width="1.5" :class="script.favorite ? 'fill-current' : ''" />
        </button>
        <button
          type="button"
          class="min-w-0 flex-1 text-left"
          :title="t('scripts.openTitle', { name: script.name })"
          @click="openScript(script.id)"
        >
          <span class="block truncate text-[12px]">{{ script.name }}</span>
          <span class="block truncate font-mono text-[10px] text-text-muted">
            {{ script.tags.length === 0 ? script.origin : script.tags.join(" · ") }}
          </span>
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-surface hover:text-text focus-visible:opacity-100"
          :title="t('scripts.editMetaTitle')"
          :aria-label="t('scripts.editMetaAria')"
          @click="editMetadata(script)"
        >
          <Pencil :size="12" :stroke-width="1.5" />
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-destructive-surface hover:text-destructive focus-visible:opacity-100"
          :title="t('scripts.deleteTitle')"
          :aria-label="t('scripts.deleteAria')"
          @click="deleteScript(script.id)"
        >
          <Trash2 :size="12" :stroke-width="1.5" />
        </button>
      </li>
    </ul>
  </div>
</template>
