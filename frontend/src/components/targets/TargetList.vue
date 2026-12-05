<script setup lang="ts">
/**
 * Target tree: running processes and installed apps, filtered as you type.
 *
 * A row selects the run target in one click. Processes are addressed by pid and
 * apps by package, so the value a session receives is the exact one the device
 * reported rather than a re-typed guess.
 */

import { computed, ref, watch } from "vue";
import { Loader2, RefreshCw, Search } from "@lucide/vue";
import { filterApps, filterProcesses } from "../../domain/target-filter";
import {
  deviceAppsIncludeSystem,
  deviceAppsState,
  deviceBusy,
  deviceError,
  deviceProcessesState,
  deviceSelectedSerial,
  refreshApps,
  refreshProcesses
} from "../../stores/device";
import { t, type MessageKey } from "../../stores/locale";
import { chooseTarget, runTargetKind, runTargetValue } from "../../stores/run";
import { isRemoteConnection } from "../../stores/workspace";
import { recordNote } from "../../stores/workbench";

type TargetTab = "processes" | "apps";

const TABS: readonly { id: TargetTab; labelKey: MessageKey }[] = [
  { id: "processes", labelKey: "target.tab.processes" },
  { id: "apps", labelKey: "target.tab.apps" }
];

const tab = ref<TargetTab>("processes");
const query = ref("");
const includeSystem = ref(deviceAppsIncludeSystem.value);

const processRows = computed(() => filterProcesses(deviceProcessesState.value, query.value));
const appRows = computed(() => filterApps(deviceAppsState.value, query.value));
const activeRows = computed(() =>
  tab.value === "processes" ? processRows.value : appRows.value
);

/**
 * Whether a list can be read at all.
 *
 * A remote endpoint and a Gadget answer with no USB device — a Wi-Fi iPhone
 * with no cable is the ordinary case there — so requiring a serial would leave
 * both tabs permanently empty.
 */
const hasSource = computed(
  () => deviceSelectedSerial.value !== null || isRemoteConnection.value
);

async function load(): Promise<void> {
  if (!hasSource.value) {
    return;
  }

  if (tab.value === "processes") {
    await refreshProcesses();
  } else {
    await refreshApps(includeSystem.value);
  }

  if (deviceError.value !== null) {
    recordNote(`target list: ${deviceError.value.message}`, "error", "device");
  }
}

function selectTab(next: TargetTab): void {
  tab.value = next;
  query.value = "";
  void load();
}

function onIncludeSystem(event: Event): void {
  includeSystem.value = (event.target as HTMLInputElement).checked;
  void refreshApps(includeSystem.value);
}

function processTarget(pid: number): string {
  return String(pid);
}

watch(
  () => [deviceSelectedSerial.value, isRemoteConnection.value] as const,
  () => {
    void load();
  },
  { immediate: true }
);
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
          {{ t(entry.labelKey) }}
        </button>
      </div>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!hasSource || deviceBusy"
        :title="t('target.refreshTitle')"
        :aria-label="t('target.refreshTitle')"
        @click="load()"
      >
        <Loader2 v-if="deviceBusy" :size="12" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw v-else :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <label class="mb-1 flex items-center gap-1.5 rounded border border-border bg-surface px-1.5 py-1">
      <Search :size="11" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <input
        v-model="query"
        type="search"
        :placeholder="tab === 'processes' ? t('target.filterProcesses') : t('target.filterApps')"
        :aria-label="t('target.filterAria')"
        class="w-full min-w-0 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
      />
      <span class="shrink-0 font-mono text-[10px] text-text-muted">{{ activeRows.total }}</span>
    </label>

    <label
      v-if="tab === 'apps'"
      class="mb-1 flex items-center gap-1.5 px-0.5 text-[10.5px] text-text-muted"
    >
      <input
        type="checkbox"
        :checked="includeSystem"
        class="h-3 w-3 accent-accent"
        @change="onIncludeSystem"
      />
      {{ t("target.includeSystem") }}
    </label>

    <p v-if="!hasSource" class="px-1 py-2 text-[11.5px] text-text-muted">
      {{ t("target.selectDeviceFirst") }}
    </p>

    <p v-else-if="activeRows.rows.length === 0" class="px-1 py-2 text-[11.5px] text-text-muted">
      {{ query.trim() === "" ? t("target.emptyUnloaded") : t("target.emptyFiltered") }}
    </p>

    <ul v-else class="space-y-0.5">
      <template v-if="tab === 'processes'">
        <li v-for="process in processRows.rows" :key="process.pid">
          <button
            type="button"
            class="flex w-full items-baseline gap-2 rounded px-1 py-0.5 text-left transition-colors duration-150 hover:bg-surface"
            :class="
              runTargetKind === 'pid' && runTargetValue === processTarget(process.pid)
                ? 'bg-surface-raised'
                : ''
            "
            :title="t('target.attachPidTitle', { pid: process.pid })"
            @click="chooseTarget('pid', processTarget(process.pid))"
          >
            <span class="min-w-0 flex-1 truncate text-[11.5px]">{{ process.name }}</span>
            <span class="shrink-0 font-mono text-[10px] text-text-muted">{{ process.pid }}</span>
          </button>
        </li>
      </template>
      <template v-else>
        <li v-for="app in appRows.rows" :key="app.package">
          <button
            type="button"
            class="flex w-full items-baseline gap-2 rounded px-1 py-0.5 text-left transition-colors duration-150 hover:bg-surface"
            :class="
              runTargetKind === 'package' && runTargetValue === app.package
                ? 'bg-surface-raised'
                : ''
            "
            :title="t('target.spawnOrAttachTitle', { pkg: app.package })"
            @click="chooseTarget('package', app.package)"
          >
            <span class="min-w-0 flex-1 truncate text-[11.5px]">{{ app.name }}</span>
            <span class="shrink-0 truncate font-mono text-[10px] text-text-muted">
              {{ app.package }}
            </span>
          </button>
        </li>
      </template>
    </ul>

    <p v-if="activeRows.truncated" class="px-1 pt-1 text-[10px] text-text-muted">
      {{ t("target.truncated", { shown: activeRows.rows.length, total: activeRows.total }) }}
    </p>
  </div>
</template>
