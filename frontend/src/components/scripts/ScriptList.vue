<script setup lang="ts">
/**
 * Scripts panel: the local library and the built-in hub, one tab each.
 *
 * The local tab is the library — open a script into the editor, star it, rename
 * it, delete it, or import a `.js` file. The hub tab is the compiled-in catalog,
 * grouped by category; opening a template loads it as an unsaved document, so
 * editing it and saving creates a local copy instead of reaching into the
 * catalog.
 *
 * Filtering, grouping, and tag normalisation are pure rules in
 * `domain/script-catalog.ts`; every command and every reported outcome lives in
 * `stores/scripts.ts`. This file owns only what is on screen: which tab, the
 * query, the tag chip, the favourites toggle, and the metadata dialog.
 */

import { computed, onMounted, ref, watch } from "vue";
import {
  FileUp,
  Globe,
  Loader2,
  Pencil,
  RefreshCw,
  Save,
  Search,
  Star,
  Trash2,
  X
} from "@lucide/vue";
import {
  filterScripts,
  filterTemplates,
  groupTemplatesByCategory,
  reconcileTag,
  tagSummary
} from "../../domain/script-catalog";
import { openCodeShare } from "../../stores/codeshare";
import { editorScriptId } from "../../stores/editor";
import {
  deleteScript,
  importLocalScript,
  loadHubTemplates,
  openHubTemplate,
  openScript,
  refreshScripts,
  saveCurrentScript,
  scriptBusy,
  scriptError,
  scriptHubState,
  scriptListState,
  toggleScriptFavorite
} from "../../stores/scripts";
import type { LocalScript } from "../../ipc/types";
import ScriptMetaDialog from "./ScriptMetaDialog.vue";

type PanelTab = "local" | "hub";

const TABS: readonly { id: PanelTab; label: string }[] = [
  { id: "local", label: "Local" },
  { id: "hub", label: "Hub" }
];

const tab = ref<PanelTab>("local");
const query = ref("");
const tag = ref("");
const favoritesOnly = ref(false);
const importOpen = ref(false);
const importPath = ref("");
const metaOpen = ref(false);
const metaTarget = ref<LocalScript | null>(null);

const rows = computed(() =>
  filterScripts(scriptListState.value, {
    query: query.value,
    tag: tag.value === "" ? null : tag.value,
    favoritesOnly: favoritesOnly.value
  })
);
const tags = computed(() => tagSummary(scriptListState.value));
const templates = computed(() => filterTemplates(scriptHubState.value, query.value));
const groups = computed(() => groupTemplatesByCategory(templates.value));
const canImport = computed(() => importPath.value.trim() !== "" && !scriptBusy.value);
const hubEmpty = computed(() =>
  scriptHubState.value.length > 0
    ? "No template matches this filter."
    : scriptError.value === null
      ? "Loading the hub catalog…"
      : "The hub catalog could not be read — reload it."
);

function selectTab(next: PanelTab): void {
  tab.value = next;
  query.value = "";

  if (next === "hub") {
    void loadHubTemplates();
  }
}

function reload(): void {
  if (tab.value === "local") {
    void refreshScripts();
    return;
  }

  void loadHubTemplates(true);
}

function toggleTag(next: string): void {
  tag.value = tag.value === next ? "" : next;
}

// A chip only exists while some script carries its tag, so a delete or a re-tag
// can retire the selected one. Dropping the selection with it is what stops the
// list hiding every remaining row behind a filter the user cannot clear.
watch(tags, (entries) => {
  tag.value = reconcileTag(
    tag.value,
    entries.map((entry) => entry.tag)
  );
});

/** One tag chip, selected or not; the rule lives here so both chips agree. */
function chipClass(active: boolean): string {
  return active
    ? "border-accent bg-accent-surface text-accent"
    : "border-border text-text-muted hover:text-text";
}

function editMetadata(script: LocalScript): void {
  metaTarget.value = script;
  metaOpen.value = true;
}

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

onMounted(() => {
  void refreshScripts();
});
</script>

<template>
  <div class="px-1.5 pb-2">
    <div class="mb-1 flex items-center gap-1">
      <div class="flex flex-1 items-center gap-0.5 rounded border border-border p-0.5" role="tablist">
        <button
          v-for="entry in TABS"
          :key="entry.id"
          type="button"
          role="tab"
          class="flex-1 rounded px-1.5 py-0.5 text-[10.5px] transition-colors duration-150"
          :class="
            tab === entry.id ? 'bg-surface-raised text-text' : 'text-text-muted hover:text-text'
          "
          :aria-selected="tab === entry.id"
          @click="selectTab(entry.id)"
        >
          {{ entry.label }}
        </button>
      </div>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="scriptBusy"
        :title="tab === 'local' ? 'Refresh local scripts' : 'Reload the hub catalog'"
        :aria-label="tab === 'local' ? 'Refresh local scripts' : 'Reload the hub catalog'"
        @click="reload()"
      >
        <Loader2 v-if="scriptBusy" :size="12" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw v-else :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <label class="mb-1 flex items-center gap-1.5 rounded border border-border bg-surface px-1.5 py-1">
      <Search :size="11" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <input
        v-model="query"
        type="search"
        :placeholder="tab === 'local' ? 'Filter scripts' : 'Filter templates'"
        :aria-label="tab === 'local' ? 'Filter local scripts' : 'Filter hub templates'"
        class="w-full min-w-0 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
      />
      <span class="shrink-0 font-mono text-[10px] text-text-muted">
        {{ tab === "local" ? rows.length : templates.length }}
      </span>
    </label>

    <template v-if="tab === 'local'">
      <div class="mb-1 flex items-center gap-1">
        <button
          type="button"
          class="flex min-w-0 flex-1 items-center justify-center gap-1.5 rounded border border-border px-1.5 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
          :disabled="scriptBusy"
          title="Save the editor document as a local script"
          @click="saveCurrentScript()"
        >
          <Loader2 v-if="scriptBusy" :size="11" :stroke-width="1.5" class="animate-spin" />
          <Save v-else :size="11" :stroke-width="1.5" />
          Save current
        </button>
        <button
          type="button"
          class="flex h-6 w-6 items-center justify-center rounded transition-colors duration-150 hover:bg-surface"
          :class="favoritesOnly ? 'text-warning' : 'text-text-muted hover:text-text'"
          :aria-pressed="favoritesOnly"
          title="Show starred scripts only"
          aria-label="Show starred scripts only"
          @click="favoritesOnly = !favoritesOnly"
        >
          <Star :size="12" :stroke-width="1.5" :class="favoritesOnly ? 'fill-current' : ''" />
        </button>
        <button
          type="button"
          class="flex h-6 w-6 items-center justify-center rounded transition-colors duration-150 hover:bg-surface"
          :class="importOpen ? 'bg-surface text-text' : 'text-text-muted hover:text-text'"
          :aria-expanded="importOpen"
          title="Import a .js file from disk"
          aria-label="Import a script file"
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
          placeholder="/path/to/script.js"
          aria-label="Script file path"
          title="The file is read into the editor; Save current keeps it in the library."
          class="min-w-0 flex-1 rounded border border-border bg-surface px-1.5 py-1 font-mono text-[10.5px] outline-none placeholder:text-text-muted"
        />
        <button
          type="submit"
          class="rounded border border-border px-1.5 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
          :disabled="!canImport"
        >
          Import
        </button>
        <button
          type="button"
          class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          title="Cancel import"
          aria-label="Cancel import"
          @click="importOpen = false"
        >
          <X :size="12" :stroke-width="1.5" />
        </button>
      </form>

      <div v-if="tags.length > 0" class="mb-1 flex max-h-[4.75rem] flex-wrap gap-1 overflow-y-auto">
        <button
          type="button"
          class="rounded border px-1.5 py-0.5 text-[10px] transition-colors duration-150"
          :class="chipClass(tag === '')"
          @click="tag = ''"
        >
          All
        </button>
        <button
          v-for="entry in tags"
          :key="entry.tag"
          type="button"
          class="rounded border px-1.5 py-0.5 text-[10px] transition-colors duration-150"
          :class="chipClass(tag === entry.tag)"
          :title="`Filter by ${entry.tag}`"
          @click="toggleTag(entry.tag)"
        >
          {{ entry.tag }}
          <span class="ml-0.5 font-mono text-[9px] opacity-70">{{ entry.count }}</span>
        </button>
      </div>
    </template>

    <p
      v-if="scriptError !== null"
      class="mb-1 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10.5px] text-destructive"
    >
      {{ scriptError.message }}
    </p>

    <template v-if="tab === 'local'">
      <p v-if="rows.length === 0" class="px-1 py-2 text-[11.5px] text-text-muted">
        {{
          scriptListState.length === 0
            ? "No local scripts yet. Save the editor document to keep it here."
            : "No script matches this filter."
        }}
      </p>

      <ul v-else class="space-y-0.5">
        <li
          v-for="script in rows"
          :key="script.id"
          class="group flex items-center gap-1 rounded px-1 py-1 transition-colors duration-150 hover:bg-surface"
          :class="script.id === editorScriptId ? 'bg-surface-raised' : ''"
        >
          <button
            type="button"
            class="flex h-6 w-5 shrink-0 items-center justify-center rounded transition-colors duration-150"
            :class="script.favorite ? 'text-warning' : 'text-text-muted hover:text-text'"
            :aria-pressed="script.favorite"
            :title="script.favorite ? 'Remove the star' : 'Star this script'"
            aria-label="Toggle star"
            @click="toggleScriptFavorite(script.id)"
          >
            <Star :size="12" :stroke-width="1.5" :class="script.favorite ? 'fill-current' : ''" />
          </button>
          <button
            type="button"
            class="min-w-0 flex-1 text-left"
            :title="`Open ${script.name}`"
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
            title="Edit name, tags, and the star"
            aria-label="Edit script metadata"
            @click="editMetadata(script)"
          >
            <Pencil :size="12" :stroke-width="1.5" />
          </button>
          <button
            type="button"
            class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-destructive-surface hover:text-destructive focus-visible:opacity-100"
            title="Delete this script"
            aria-label="Delete script"
            @click="deleteScript(script.id)"
          >
            <Trash2 :size="12" :stroke-width="1.5" />
          </button>
        </li>
      </ul>
    </template>

    <template v-else>
      <p v-if="templates.length === 0" class="px-1 py-2 text-[11.5px] text-text-muted">
        {{ hubEmpty }}
      </p>

      <section v-for="group in groups" :key="group.category" class="mb-1">
        <p class="px-1 py-0.5 font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ group.category }}
        </p>
        <ul class="space-y-0.5">
          <li v-for="template in group.templates" :key="template.id">
            <button
              type="button"
              class="w-full rounded px-1 py-1 text-left transition-colors duration-150 hover:bg-surface"
              :title="`Load ${template.name} into the editor`"
              @click="openHubTemplate(template.id)"
            >
              <span class="flex items-baseline gap-1.5">
                <span class="min-w-0 flex-1 truncate text-[12px]">{{ template.name }}</span>
                <span
                  v-if="template.parameterCount > 0"
                  class="shrink-0 font-mono text-[9.5px] text-text-muted"
                >
                  {{ template.parameterCount }} in
                </span>
              </span>
              <span class="mt-0.5 block line-clamp-2 text-[10.5px] leading-snug text-text-muted">
                {{ template.description }}
              </span>
              <span class="mt-0.5 block truncate font-mono text-[9.5px] text-text-muted">
                {{ template.tags.join(" · ") }}
              </span>
            </button>
          </li>
        </ul>
      </section>
    </template>

    <button
      type="button"
      class="mt-1 flex w-full items-center justify-center gap-1.5 rounded border border-border px-1.5 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
      title="Browse CodeShare, read the source, then trust it by SHA-256 fingerprint"
      @click="openCodeShare()"
    >
      <Globe :size="11" :stroke-width="1.5" />
      CodeShare — browse &amp; review
    </button>

    <ScriptMetaDialog :open="metaOpen" :script="metaTarget" @close="metaOpen = false" />
  </div>
</template>
