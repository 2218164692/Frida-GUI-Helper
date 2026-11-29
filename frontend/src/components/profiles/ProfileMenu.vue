<script setup lang="ts">
/**
 * Saved run profiles: load one into the workbench, run one immediately, delete one,
 * or repeat the last run with a single click.
 *
 * The menu is a view over the profile store; the run itself is the run store's
 * action, so the same pre-flight gate and feedback apply here and in the header.
 */

import { computed, onMounted } from "vue";
import { FolderOpen, Loader2, Play, RefreshCw, Trash2 } from "@lucide/vue";
import { applyProfile, deleteRunProfile, runProfile } from "../../stores/run";
import {
  loadLastProfile,
  profileBusy,
  profileError,
  profileLastRun,
  profileListState,
  refreshProfiles
} from "../../stores/profiles";
import { recordNote } from "../../stores/workbench";
import type { Profile } from "../../ipc/types";

const lastRun = computed(() => profileLastRun.value);

async function load(): Promise<void> {
  await refreshProfiles();
  await loadLastProfile();
}

function open(profile: Profile): void {
  applyProfile(profile);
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
  if (profileListState.value.length === 0) {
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
        :title="lastRun === null ? 'No profile has run yet' : `Run ${lastRun.name}`"
        @click="lastRun !== null && repeat(lastRun)"
      >
        <Loader2 v-if="profileBusy" :size="11" :stroke-width="1.5" class="animate-spin" />
        <Play v-else :size="11" :stroke-width="1.5" />
        <span class="truncate">Run last{{ lastRun === null ? "" : ` · ${lastRun.name}` }}</span>
      </button>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        title="Refresh profiles"
        aria-label="Refresh profiles"
        @click="load()"
      >
        <RefreshCw :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <p
      v-if="profileError !== null"
      class="mb-1 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10.5px] text-destructive"
    >
      {{ profileError.message }}
    </p>

    <p v-if="profileListState.length === 0" class="px-1 py-2 text-[11.5px] text-text-muted">
      No saved profiles yet. Configure a target, then save the workbench as a profile.
    </p>

    <ul v-else class="space-y-0.5">
      <li
        v-for="profile in profileListState"
        :key="profile.id"
        class="group flex items-center gap-1 rounded px-1 py-1 transition-colors duration-150 hover:bg-surface"
        :class="profile.id === lastRun?.id ? 'bg-surface' : ''"
      >
        <button
          type="button"
          class="min-w-0 flex-1 text-left"
          :title="`${profile.name} · ${profile.mode} ${profile.target}`"
          @click="open(profile)"
        >
          <span class="block truncate text-[12px]">{{ profile.name }}</span>
          <span class="block truncate font-mono text-[10px] text-text-muted">
            {{ profile.mode }} · {{ profile.target || "no target" }}
          </span>
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-surface-raised hover:text-text focus-visible:opacity-100"
          title="Load this profile"
          aria-label="Load profile"
          @click="open(profile)"
        >
          <FolderOpen :size="12" :stroke-width="1.5" />
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-surface-raised hover:text-accent focus-visible:opacity-100"
          title="Run this profile now"
          aria-label="Run profile"
          @click="repeat(profile)"
        >
          <Play :size="12" :stroke-width="1.5" />
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-destructive-surface hover:text-destructive focus-visible:opacity-100"
          title="Delete this profile"
          aria-label="Delete profile"
          @click="remove(profile)"
        >
          <Trash2 :size="12" :stroke-width="1.5" />
        </button>
      </li>
    </ul>
  </div>
</template>
