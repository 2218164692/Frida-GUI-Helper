<script setup lang="ts">
/**
 * Target selector: type a pid, package, or name, or pick one from the device.
 *
 * The value is the run store's single copy, so the sidebar lists, this popover,
 * and the header pill cannot disagree. Suggestions are reads from the device
 * store; loading one never changes the selection until a row is clicked.
 */

import { computed, ref, watch } from "vue";
import { ChevronDown, Loader2, Search, Target } from "@lucide/vue";
import { filterApps, filterProcesses } from "../../domain/target-filter";
import type { SessionTargetKind } from "../../ipc/types";
import {
  deviceAppsState,
  deviceBusy,
  deviceConnected,
  deviceProcessesState,
  refreshApps,
  refreshProcesses
} from "../../stores/device";
import { t, type MessageKey } from "../../stores/locale";
import {
  chooseTarget,
  runTargetKind,
  runTargetValue,
  setTargetKind,
  setTargetValue
} from "../../stores/run";
import { isRemoteConnection } from "../../stores/workspace";

const KINDS: readonly { id: SessionTargetKind; labelKey: MessageKey; placeholder: string }[] = [
  { id: "pid", labelKey: "target.kind.pid", placeholder: "4242" },
  { id: "package", labelKey: "target.kind.package", placeholder: "com.example.target" },
  { id: "name", labelKey: "target.kind.name", placeholder: "com.example.target" }
];

const open = ref(false);
const query = ref("");

const kind = computed(() => runTargetKind.value);
const kindLabel = computed(
  () => t(KINDS.find((entry) => entry.id === kind.value)?.labelKey ?? "target.kind.package")
);
const displayLabel = computed(() =>
  runTargetValue.value.trim() === "" ? t("target.selectPlaceholder") : runTargetValue.value
);
const placeholder = computed(
  () => KINDS.find((entry) => entry.id === kind.value)?.placeholder ?? "com.example.target"
);

const appSuggestions = computed(() => filterApps(deviceAppsState.value, query.value).rows.slice(0, 8));
const processSuggestions = computed(() =>
  filterProcesses(deviceProcessesState.value, query.value).rows.slice(0, 8)
);

/** A remote endpoint and a Gadget answer like a connected device. */
const canPick = computed(() => deviceConnected.value || isRemoteConnection.value);

function toggle(): void {
  open.value = !open.value;
  if (!open.value) {
    return;
  }

  query.value = "";
  if (kind.value === "package" && deviceAppsState.value.length === 0) {
    void refreshApps();
  }
  if (kind.value !== "package" && deviceProcessesState.value.length === 0) {
    void refreshProcesses();
  }
}

function switchKind(next: SessionTargetKind): void {
  setTargetKind(next);
  query.value = "";
  void loadFor(next);
}

function loadFor(next: SessionTargetKind): void {
  if (next === "package") {
    if (deviceAppsState.value.length === 0) {
      void refreshApps();
    }
    return;
  }

  if (deviceProcessesState.value.length === 0) {
    void refreshProcesses();
  }
}

function pickProcess(pid: number, name: string): void {
  if (kind.value === "name") {
    chooseTarget("name", name);
  } else {
    chooseTarget("pid", String(pid));
  }

  open.value = false;
}

function pickPackage(packageName: string): void {
  chooseTarget("package", packageName);
  open.value = false;
}

function onInput(event: Event): void {
  // The input is both the target value and the filter for the suggestion lists.
  const value = (event.target as HTMLInputElement).value;
  query.value = value;
  setTargetValue(value);
}

function commit(): void {
  if (runTargetValue.value.trim() !== "") {
    open.value = false;
  }
}

watch(kind, (next) => {
  if (open.value) {
    loadFor(next);
  }
});
</script>

<template>
  <div class="relative min-w-0">
    <button
      type="button"
      class="flex w-full min-w-0 items-center gap-2 rounded-md border border-border bg-surface px-2 py-1.5 text-left text-[12px] transition-colors duration-150 hover:bg-surface-hover"
      :aria-expanded="open"
      :title="`${displayLabel} (${kindLabel})`"
      :aria-label="t('target.chooseAria')"
      @click="toggle"
    >
      <Target :size="14" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <span class="min-w-0 flex-1 truncate" :class="runTargetValue === '' ? 'text-text-muted' : ''">
        {{ displayLabel }}
      </span>
      <span class="shrink-0 rounded border border-border px-1 font-mono text-[9.5px] uppercase">
        {{ kindLabel }}
      </span>
      <ChevronDown
        :size="13"
        :stroke-width="1.5"
        class="shrink-0 text-text-muted transition-transform duration-150"
        :class="open ? 'rotate-180' : ''"
      />
    </button>

    <div v-if="open" class="fixed inset-0 z-20" @click="open = false" />

    <div
      v-if="open"
      class="absolute top-full left-0 z-30 mt-1 w-[360px] max-w-[80vw] rounded-md border border-border bg-surface-raised p-2"
    >
      <div class="mb-1.5 flex items-center gap-0.5 rounded border border-border p-0.5">
        <button
          v-for="entry in KINDS"
          :key="entry.id"
          type="button"
          class="flex-1 rounded px-1.5 py-0.5 text-[11px] transition-colors duration-150"
          :class="
            kind === entry.id
              ? 'bg-surface-active text-text'
              : 'text-text-muted hover:text-text'
          "
          :aria-pressed="kind === entry.id"
          @click="switchKind(entry.id)"
        >
          {{ t(entry.labelKey) }}
        </button>
      </div>

      <label class="flex items-center gap-1.5 rounded border border-border bg-surface px-1.5 py-1">
        <Search :size="12" :stroke-width="1.5" class="shrink-0 text-text-muted" />
        <input
          :value="runTargetValue"
          type="text"
          :placeholder="placeholder"
          :aria-label="t('target.valueAria')"
          class="w-full min-w-0 bg-surface font-mono text-[11.5px] text-text outline-none placeholder:text-text-muted"
          @input="onInput"
          @keydown.enter.prevent="commit"
        />
        <Loader2
          v-if="deviceBusy"
          :size="12"
          :stroke-width="1.5"
          class="shrink-0 animate-spin text-text-muted"
        />
      </label>

      <p v-if="!canPick" class="px-1 py-2 text-[11px] text-text-muted">
        {{ t("target.pickerUnauthorized") }}
      </p>

      <template v-else>
        <p class="mt-1.5 px-1 font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ kind === "package" ? t("target.pickerAppsHeading") : t("target.pickerProcessesHeading") }}
        </p>
        <p v-if="kind === 'package' && appSuggestions.length === 0" class="px-1 py-1.5 text-[11px] text-text-muted">
          {{ t("target.pickerEmpty") }}
        </p>
        <p v-else-if="kind !== 'package' && processSuggestions.length === 0" class="px-1 py-1.5 text-[11px] text-text-muted">
          {{ t("target.pickerEmpty") }}
        </p>
        <ul v-else class="mt-0.5 max-h-56 overflow-y-auto">
          <template v-if="kind === 'package'">
            <li v-for="app in appSuggestions" :key="app.package">
              <button
                type="button"
                class="flex w-full items-baseline gap-2 rounded px-1 py-1 text-left transition-colors duration-150 hover:bg-surface"
                @click="pickPackage(app.package)"
              >
                <span class="min-w-0 flex-1 truncate text-[11.5px]">{{ app.name }}</span>
                <span class="shrink-0 truncate font-mono text-[10px] text-text-muted">
                  {{ app.package }}
                </span>
              </button>
            </li>
          </template>
          <template v-else>
            <li v-for="process in processSuggestions" :key="process.pid">
              <button
                type="button"
                class="flex w-full items-baseline gap-2 rounded px-1 py-1 text-left transition-colors duration-150 hover:bg-surface"
                @click="pickProcess(process.pid, process.name)"
              >
                <span class="min-w-0 flex-1 truncate text-[11.5px]">{{ process.name }}</span>
                <span class="shrink-0 font-mono text-[10px] text-text-muted">
                  {{ process.pid }}
                </span>
              </button>
            </li>
          </template>
        </ul>
      </template>
    </div>
  </div>
</template>
