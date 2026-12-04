<script setup lang="ts">
/**
 * Scripts panel: the local library and the built-in hub, one tab each.
 *
 * This file is the frame around the two catalogs. It owns the tab, the one
 * search bar both tabs share, the tag selection and the favourites flag that
 * feed that search, the error strip, and the metadata dialog; the Local tab's
 * toolbar, chips, and rows live in `ScriptLocalPanel`, and the hub rows are the
 * compiled-in catalog grouped by category.
 *
 * Filtering, grouping, and tag normalisation are pure rules in
 * `domain/script-catalog.ts`; every command and every reported outcome lives in
 * `stores/scripts.ts`. The counts beside the search field read the same
 * computed lists the two tabs render, so a number can never disagree with the
 * rows under it.
 */

import { computed, onMounted, ref, watch } from "vue";
import { Globe, Loader2, RefreshCw, Search } from "@lucide/vue";
import {
  filterScripts,
  filterTemplates,
  groupTemplatesByCategory,
  reconcileTag,
  tagSummary
} from "../../domain/script-catalog";
import { openCodeShare } from "../../stores/codeshare";
import { editorScriptId } from "../../stores/editor";
import { t } from "../../stores/locale";
import {
  loadHubTemplates,
  openHubTemplate,
  refreshScripts,
  scriptBusy,
  scriptError,
  scriptHubState,
  scriptListState
} from "../../stores/scripts";
import type { LocalScript } from "../../ipc/types";
import ScriptLocalPanel from "./ScriptLocalPanel.vue";
import ScriptMetaDialog from "./ScriptMetaDialog.vue";

type PanelTab = "local" | "hub";

const TABS: readonly { id: PanelTab; labelKey: "scripts.tab.local" | "scripts.tab.hub" }[] = [
  { id: "local", labelKey: "scripts.tab.local" },
  { id: "hub", labelKey: "scripts.tab.hub" }
];

const tab = ref<PanelTab>("local");
const query = ref("");
const selectedTag = ref("");
const favoritesOnly = ref(false);
const metaOpen = ref(false);
const metaTarget = ref<LocalScript | null>(null);

const rows = computed(() =>
  filterScripts(scriptListState.value, {
    query: query.value,
    tag: selectedTag.value === "" ? null : selectedTag.value,
    favoritesOnly: favoritesOnly.value
  })
);
const tags = computed(() => tagSummary(scriptListState.value));
const templates = computed(() => filterTemplates(scriptHubState.value, query.value));
const groups = computed(() => groupTemplatesByCategory(templates.value));
const hubEmpty = computed(() =>
  scriptHubState.value.length > 0
    ? t("scripts.hubEmptyFiltered")
    : scriptError.value === null
      ? t("scripts.hubLoading")
      : t("scripts.hubLoadError")
);
const localEmpty = computed(() =>
  scriptListState.value.length === 0
    ? t("scripts.localEmpty")
    : t("scripts.localEmptyFiltered")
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

// A chip only exists while some script carries its tag, so a delete or a re-tag
// can retire the selected one. Dropping the selection with it is what stops the
// list hiding every remaining row behind a filter the user cannot clear.
watch(tags, (entries) => {
  selectedTag.value = reconcileTag(selectedTag.value, entries.map((entry) => entry.tag));
});

function editMetadata(script: LocalScript): void {
  metaTarget.value = script;
  metaOpen.value = true;
}

onMounted(() => void refreshScripts());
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
          :class="tab === entry.id ? 'bg-surface-raised text-text' : 'text-text-muted hover:text-text'"
          :aria-selected="tab === entry.id"
          @click="selectTab(entry.id)"
        >
          {{ t(entry.labelKey) }}
        </button>
      </div>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="scriptBusy"
        :title="tab === 'local' ? t('scripts.refreshLocal') : t('scripts.reloadHub')"
        :aria-label="tab === 'local' ? t('scripts.refreshLocal') : t('scripts.reloadHub')"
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
        :placeholder="tab === 'local' ? t('scripts.filterLocal') : t('scripts.filterHub')"
        :aria-label="tab === 'local' ? t('scripts.filterLocalAria') : t('scripts.filterHubAria')"
        class="w-full min-w-0 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
      />
      <span class="shrink-0 font-mono text-[10px] text-text-muted">
        {{ tab === "local" ? rows.length : templates.length }}
      </span>
    </label>

    <p
      v-if="scriptError !== null"
      class="mb-1 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10.5px] text-destructive"
    >
      {{ scriptError.message }}
    </p>

    <ScriptLocalPanel
      v-if="tab === 'local'"
      v-model:selected-tag="selectedTag"
      v-model:favorites-only="favoritesOnly"
      :rows="rows"
      :tags="tags"
      :busy="scriptBusy"
      :active-script-id="editorScriptId"
      :empty-message="localEmpty"
      @edit-meta="editMetadata"
    />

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
              :title="t('scripts.loadTemplateTitle', { name: template.name })"
              @click="openHubTemplate(template.id)"
            >
              <span class="flex items-baseline gap-1.5">
                <span class="min-w-0 flex-1 truncate text-[12px]">{{ template.name }}</span>
                <span
                  v-if="template.parameterCount > 0"
                  class="shrink-0 font-mono text-[9.5px] text-text-muted"
                >
                  {{ t("scripts.paramCount", { count: template.parameterCount }) }}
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
      :title="t('scripts.codeshareTitle')"
      @click="openCodeShare()"
    >
      <Globe :size="11" :stroke-width="1.5" />
      {{ t("scripts.codeshareButton") }}
    </button>

    <ScriptMetaDialog :open="metaOpen" :script="metaTarget" @close="metaOpen = false" />
  </div>
</template>
