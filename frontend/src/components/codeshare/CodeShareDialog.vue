<script setup lang="ts">
/**
 * CodeShare browser: search, page through the repository, and hand one project
 * to the review inspector.
 *
 * The dialog is two screens in one surface. The list answer the directory
 * question ("which community script?") and the inspector answers the safety
 * question ("what does it do, and is this the source I reviewed?"). Reviewing is
 * never a side effect: a card opens the inspector, and only the inspector's
 * `Trust & Load` / `Trust & Save` may adopt the source, which the store enforces
 * a second time (docs/ARCHITECTURE.md §4.9).
 *
 * Every fact comes from `stores/codeshare.ts`; this file owns the draft query,
 * the reference field, and which of the two screens is showing.
 */

import { computed, ref, watch } from "vue";
import { ChevronLeft, ChevronRight, Globe, Loader2, Search, X } from "@lucide/vue";
import { MAX_QUERY_CHARS, normalizeReference } from "../../domain/codeshare";
import {
  clearCodeShareProject,
  codeshareBusy,
  codeshareCanNextPage,
  codeshareCanPreviousPage,
  codeshareLoadingProject,
  codesharePage,
  codeshareProject,
  codeshareProjectError,
  codeshareProjectNotice,
  codeshareQuery,
  codeshareResults,
  codeshareSearchError,
  codeshareSearching,
  codeshareSearchNotice,
  codeshareTotalPages,
  inspectProject,
  nextCodeSharePage,
  previousCodeSharePage,
  searchCodeShare,
  trustAndLoad,
  trustAndSave
} from "../../stores/codeshare";
import { t } from "../../stores/locale";
import ModalSurface from "../common/ModalSurface.vue";
import FingerprintReview from "./FingerprintReview.vue";

const props = defineProps<{ open: boolean }>();

const emit = defineEmits<{ close: [] }>();

const draft = ref("");
const reference = ref("");

/** The reference field's own validation, before anything crosses the seam. */
const normalizedReference = computed(() => normalizeReference(reference.value));
const referenceInvalid = computed(
  () => reference.value.trim() !== "" && normalizedReference.value === null
);
const canOpenReference = computed(
  () => normalizedReference.value !== null && !codeshareBusy.value
);
/** One banner for the list screen: a failed browse or a failed direct open. */
const listError = computed(() => codeshareProjectError.value ?? codeshareSearchError.value);
const emptyMessage = computed(() => {
  if (codeshareSearching.value) {
    return t("codeshare.searching");
  }

  if (listError.value !== null) {
    return t("codeshare.loadError");
  }

  return t("codeshare.empty");
});

function close(): void {
  emit("close");
}

/** Runs the search field's query, keeping the text the user typed. */
function submitSearch(): void {
  void searchCodeShare(draft.value);
}

/** Opens one reference directly, for a link a user pasted in. */
function submitReference(): void {
  if (!canOpenReference.value) {
    return;
  }

  void inspectProject(reference.value);
}

function openCard(target: string): void {
  void inspectProject(target);
}

/**
 * Leaves the review.
 *
 * Opened directly on a reference there is no list behind the panel yet, so backing
 * out lists one instead of showing an empty "no project matches" screen.
 */
function backToResults(): void {
  clearCodeShareProject();

  if (codeshareResults.value.length === 0) {
    void searchCodeShare("");
  }
}

/**
 * Runs one adoption action and closes on success.
 *
 * Closing is the feedback: `Trust & Load` has already written the editor, so the
 * dialog must get out of the way of the source it just revealed, and a saved
 * script is visible in the library. On `false` the dialog stays open, because the
 * store's `codeshareProjectError` is rendered above the review and is the only
 * explanation the user gets.
 */
async function adopt(mode: "load" | "save"): Promise<void> {
  const adopted = mode === "load" ? await trustAndLoad() : await trustAndSave();

  if (adopted) {
    close();
  }
}

// The store owns the query the list was fetched with; the field is only a draft
// over it. Mirroring it back keeps the box honest whenever the query changes
// without the field: `backToResults()` resets it, the backend truncates a long
// term, and a reopened dialog reuses the page it last listed.
watch(codeshareQuery, (query) => {
  draft.value = query;
});

// A fresh open starts from the directory, never from a source reviewed last
// time; the store drops the project on close, so this only resets the fields.
watch(
  () => props.open,
  (open) => {
    if (open) {
      draft.value = codeshareQuery.value;

      return;
    }

    reference.value = "";
  },
  { immediate: true }
);
</script>

<template>
  <ModalSurface :open="open" title="CodeShare" width-class="max-w-4xl" @close="close()">
    <header class="flex items-center gap-2.5 border-b border-border px-4 py-3">
      <Globe :size="16" :stroke-width="1.5" class="shrink-0 text-accent" />
      <div class="min-w-0 flex-1">
        <h2 class="text-[13.5px] font-medium">CodeShare</h2>
        <p class="truncate text-[11px] text-text-muted">
          {{ t("codeshare.subtitle") }}
        </p>
      </div>
      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :aria-label="t('codeshare.closeAria')"
        :title="t('common.close')"
        @click="close()"
      >
        <X :size="15" :stroke-width="1.5" />
      </button>
    </header>

    <div v-if="codeshareProject !== null" class="flex min-h-0 flex-col">
      <p
        v-if="codeshareProjectNotice !== null"
        class="mx-4 mt-2 rounded border border-warning bg-warning-surface px-2 py-1 text-[10.5px] text-warning"
      >
        {{ codeshareProjectNotice }}
      </p>
      <p
        v-if="codeshareProjectError !== null"
        class="mx-4 mt-2 rounded border border-border bg-destructive-surface px-2 py-1 text-[10.5px] text-destructive"
      >
        {{ codeshareProjectError.message }}
      </p>
      <FingerprintReview
        :project="codeshareProject"
        :busy="codeshareBusy"
        @back="backToResults()"
        @trust-load="adopt('load')"
        @trust-save="adopt('save')"
      />
    </div>

    <div v-else class="flex min-h-0 flex-col">
      <div class="space-y-2 px-4 py-3">
        <form class="flex items-center gap-1.5" @submit.prevent="submitSearch()">
          <label
            class="flex min-w-0 flex-1 items-center gap-1.5 rounded-md border border-border bg-surface px-2 py-1.5"
          >
            <Search :size="12" :stroke-width="1.5" class="shrink-0 text-text-muted" />
            <input
              v-model="draft"
              type="search"
              data-autofocus
              spellcheck="false"
              :maxlength="MAX_QUERY_CHARS"
              :placeholder="t('codeshare.searchPlaceholder')"
              :aria-label="t('codeshare.searchAria')"
              class="w-full min-w-0 bg-surface font-mono text-[11.5px] text-text outline-none placeholder:text-text-muted"
            />
          </label>
          <button
            type="submit"
            class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1.5 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
            :disabled="codeshareSearching"
          >
            <Loader2 v-if="codeshareSearching" :size="12" :stroke-width="1.5" class="animate-spin" />
            {{ t("common.search") }}
          </button>
        </form>

        <form class="flex items-center gap-1.5" @submit.prevent="submitReference()">
          <label
            class="flex min-w-0 flex-1 items-center gap-1.5 rounded-md border border-border px-2 py-1.5"
            :class="referenceInvalid ? 'border-destructive' : ''"
          >
            <Globe :size="12" :stroke-width="1.5" class="shrink-0 text-text-muted" />
            <input
              v-model="reference"
              type="text"
              spellcheck="false"
              :placeholder="t('codeshare.refPlaceholder')"
              :aria-label="t('codeshare.refAria')"
              class="w-full min-w-0 bg-transparent font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
            />
          </label>
          <button
            type="submit"
            class="rounded-md border border-border px-2.5 py-1.5 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
            :disabled="!canOpenReference"
            :title="t('codeshare.openTitle')"
          >
            {{ t("common.open") }}
          </button>
        </form>

        <p v-if="referenceInvalid" class="text-[10.5px] text-destructive">
          {{ t("codeshare.refInvalidPrefix") }} <span class="font-mono">author/project-slug</span>.
        </p>

        <p
          v-if="codeshareSearchNotice !== null"
          class="rounded border border-warning bg-warning-surface px-2 py-1 text-[10.5px] text-warning"
        >
          {{ codeshareSearchNotice }}
        </p>
        <p
          v-if="listError !== null"
          class="rounded border border-border bg-destructive-surface px-2 py-1 text-[10.5px] text-destructive"
        >
          {{ listError.message }}
        </p>
        <p
          v-if="codeshareLoadingProject"
          class="flex items-center gap-1.5 text-[10.5px] text-text-muted"
        >
          <Loader2 :size="11" :stroke-width="1.5" class="animate-spin" />
          {{ t("codeshare.fetching") }}
        </p>
      </div>

      <div class="max-h-[44vh] min-h-[7rem] flex-1 overflow-y-auto border-t border-border px-4 py-2">
        <p
          v-if="codeshareResults.length === 0"
          class="px-1 py-6 text-center text-[11.5px] text-text-muted"
        >
          {{ emptyMessage }}
        </p>

        <ul v-else class="space-y-0.5">
          <li v-for="item in codeshareResults" :key="item.reference">
            <button
              type="button"
              class="group flex w-full items-start gap-2 rounded px-1.5 py-1.5 text-left transition-colors duration-150 hover:bg-surface"
              :title="t('codeshare.reviewTitle', { ref: item.reference })"
              @click="openCard(item.reference)"
            >
              <div class="min-w-0 flex-1">
                <span class="block truncate text-[12px]">{{ item.name }}</span>
                <span class="mt-0.5 block line-clamp-2 text-[10.5px] leading-snug text-text-muted">
                  {{ item.description }}
                </span>
                <span class="mt-0.5 block truncate font-mono text-[9.5px] text-text-muted">
                  {{
                    t("codeshare.stats", {
                      ref: item.reference,
                      likes: item.likes,
                      views: item.views
                    })
                  }}
                </span>
              </div>
              <ChevronRight
                :size="13"
                :stroke-width="1.5"
                class="mt-1 shrink-0 text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100"
              />
            </button>
          </li>
        </ul>
      </div>

      <footer class="flex items-center gap-2 border-t border-border px-4 py-2">
        <p class="min-w-0 flex-1 font-mono text-[10px] text-text-muted">
          {{
            t("codeshare.pagination", {
              page: codesharePage,
              total: codeshareTotalPages,
              count: codeshareResults.length
            })
          }}
        </p>
        <button
          type="button"
          class="flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
          :disabled="!codeshareCanPreviousPage || codeshareSearching"
          :title="t('codeshare.prevPage')"
          :aria-label="t('codeshare.prevPage')"
          @click="previousCodeSharePage()"
        >
          <ChevronLeft :size="12" :stroke-width="1.5" />
          {{ t("common.previous") }}
        </button>
        <button
          type="button"
          class="flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
          :disabled="!codeshareCanNextPage || codeshareSearching"
          :title="t('codeshare.nextPage')"
          :aria-label="t('codeshare.nextPage')"
          @click="nextCodeSharePage()"
        >
          {{ t("common.next") }}
          <ChevronRight :size="12" :stroke-width="1.5" />
        </button>
      </footer>
    </div>
  </ModalSurface>
</template>
