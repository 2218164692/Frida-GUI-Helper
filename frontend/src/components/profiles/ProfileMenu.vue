<script setup lang="ts">
/**
 * Saved run profiles: filter the list, load one into the workbench, run one
 * immediately, delete one, or repeat the last run with a single click.
 *
 * The menu is a view over the profile store; the run itself is the run store's
 * action, so the same pre-flight gate and the same terminal line apply here, in
 * the header, and in the Ctrl+K palette. The filter is pure
 * (`domain/profile-filter.ts`), and the loaded profile carries a marker driven by
 * the run store's active id, so "Update profile" in the save dialog is never a
 * guess.
 */

import { computed, onMounted, ref } from "vue";
import { Check, FolderOpen, Loader2, Play, RefreshCw, Search, Trash2 } from "@lucide/vue";
import { filterProfiles } from "../../domain/profile-filter";
import { t } from "../../stores/locale";
import {
  applyProfile,
  deleteRunProfile,
  runActiveProfileId,
  runLastProfile,
  runProfile
} from "../../stores/run";
import {
  hydrateProfiles,
  profileBusy,
  profileError,
  profileLastRun,
  profileListState
} from "../../stores/profiles";
import { recordNote } from "../../stores/workbench";
import type { Profile } from "../../ipc/types";

const query = ref("");

const lastRun = computed(() => profileLastRun.value);
const activeId = computed(() => runActiveProfileId.value);
const rows = computed(() => filterProfiles(profileListState.value, query.value));
const nothingSaved = computed(() => profileListState.value.length === 0);

async function load(): Promise<void> {
  await hydrateProfiles();
}

async function open(profile: Profile): Promise<void> {
  await applyProfile(profile);
  recordNote(`profile loaded · ${profile.name}`, "info", "profile");
}

async function repeat(profile: Profile): Promise<void> {
  await runProfile(profile);
}

async function remove(profile: Profile): Promise<void> {
  const removed = await deleteRunProfile(profile.id);
  recordNote(
    removed ? `profile deleted · ${profile.name}` : "the profile could not be deleted",
    removed ? "info" : "error",
    "profile"
  );
}

onMounted(() => {
  // Boot already hydrates; a panel opened while that read is in flight, or after
  // it failed, must not clear the error that explains an empty list.
  if (nothingSaved.value && profileError.value === null && !profileBusy.value) {
    void load();
  }
});
</script>

<template>
  <div class="px-1.5 pb-2">
    <div class="mb-1 flex items-center gap-1">
      <button
        type="button"
        class="flex min-w-0 flex-1 items-center gap-1.5 rounded border border-border px-1.5 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="lastRun === null || profileBusy"
        :title="
          lastRun === null
            ? t('profiles.runLastEmptyTitle')
            : t('profiles.runTitle', { name: lastRun.name })
        "
        @click="runLastProfile()"
      >
        <Loader2 v-if="profileBusy" :size="11" :stroke-width="1.5" class="animate-spin" />
        <Play v-else :size="11" :stroke-width="1.5" />
        <span class="truncate">
          {{ t("header.runLast") }}{{ lastRun === null ? "" : ` · ${lastRun.name}` }}
        </span>
      </button>
      <button
        type="button"
        class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :title="t('profiles.refreshTitle')"
        :aria-label="t('profiles.refreshTitle')"
        @click="load()"
      >
        <RefreshCw :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <label
      v-if="!nothingSaved"
      class="mb-1 flex items-center gap-1.5 rounded border border-border bg-surface px-1.5 py-1"
    >
      <Search :size="11" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <input
        v-model="query"
        type="search"
        :placeholder="t('profiles.filterPlaceholder')"
        :aria-label="t('profiles.filterPlaceholder')"
        class="w-full min-w-0 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
      />
      <span class="shrink-0 font-mono text-[10px] text-text-muted">{{ rows.length }}</span>
    </label>

    <p
      v-if="profileError !== null"
      class="mb-1 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10.5px] text-destructive"
    >
      {{ profileError.message }}
    </p>

    <p v-if="nothingSaved" class="px-1 py-2 text-[11.5px] text-text-muted">
      {{ t("profiles.empty") }}
    </p>

    <p v-else-if="rows.length === 0" class="px-1 py-2 text-[11.5px] text-text-muted">
      {{ t("profiles.emptyFiltered") }}
    </p>

    <ul v-else class="space-y-0.5">
      <li
        v-for="profile in rows"
        :key="profile.id"
        class="group flex items-center gap-1 rounded px-1 py-1 transition-colors duration-150 hover:bg-surface"
        :class="profile.id === activeId ? 'bg-surface-raised' : ''"
      >
        <span
          v-if="profile.id === activeId"
          class="flex shrink-0 text-accent"
          :title="t('profiles.loadedTitle')"
          :aria-label="t('profiles.loadedAria')"
        >
          <Check :size="11" :stroke-width="1.5" />
        </span>

        <button
          type="button"
          class="min-w-0 flex-1 text-left"
          :title="`${profile.name} · ${profile.mode} ${profile.target}`"
          :aria-current="profile.id === activeId ? 'true' : undefined"
          @click="open(profile)"
        >
          <span class="block truncate text-[12px]">{{ profile.name }}</span>
          <span class="block truncate font-mono text-[10px] text-text-muted">
            {{ profile.mode }} · {{ profile.target || t("profiles.noTarget") }}
            <template v-if="profile.id === lastRun?.id">{{ t("profiles.lastRunSuffix") }}</template>
          </span>
        </button>

        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-surface-raised hover:text-text focus-visible:opacity-100"
          :title="t('profiles.loadTitle')"
          :aria-label="t('profiles.loadAria')"
          @click="open(profile)"
        >
          <FolderOpen :size="12" :stroke-width="1.5" />
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-surface-raised hover:text-accent focus-visible:opacity-100"
          :title="t('profiles.runNowTitle')"
          :aria-label="t('profiles.runNowAria')"
          @click="repeat(profile)"
        >
          <Play :size="12" :stroke-width="1.5" />
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-destructive-surface hover:text-destructive focus-visible:opacity-100"
          :title="t('profiles.deleteTitle')"
          :aria-label="t('profiles.deleteAria')"
          @click="remove(profile)"
        >
          <Trash2 :size="12" :stroke-width="1.5" />
        </button>
      </li>
    </ul>
  </div>
</template>
