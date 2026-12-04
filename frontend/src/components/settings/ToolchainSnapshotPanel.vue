<script setup lang="ts">
/**
 * Resolution snapshot: what every tool resolved to, why a candidate was
 * rejected, and the explicit pin that overrides the ladder.
 *
 * Read-only except for `toolchain_set_override`, which persists the choice
 * itself and syncs the settings document — the panel therefore never sends a
 * second `settings_save` for it. The failed attempts are shown because "frida is
 * missing" is not actionable until the resolver's own reasons are visible
 * (docs/ARCHITECTURE.md §5.1).
 *
 * `frida-ps` has no pin and no reset: `Tool::parse` accepts only `adb` and
 * `frida`, so rendering those controls would offer a button the backend answers
 * with `params_invalid`. `canOverride` is the same predicate the settings sync
 * uses, so the UI and the document cannot disagree.
 */

import { computed, reactive } from "vue";
import { CircleX, Loader2, RefreshCw, RotateCcw, SlidersHorizontal } from "@lucide/vue";
import { t } from "../../stores/locale";
import {
  refreshToolchain,
  setToolOverride,
  toolchainBusy,
  toolchainError,
  toolchainState,
  toolchainTools
} from "../../stores/toolchain";
import { canOverride } from "../../stores/workspace";
import type { ProbeFailure, Tool, ToolState } from "../../ipc/types";

/** Every tool the resolver reports, in `Tool::ALL` order. */
const TOOLS: readonly Tool[] = ["adb", "frida", "frida_ps"];

const TOOL_LABELS: Record<Tool, string> = {
  adb: "adb",
  frida: "frida",
  frida_ps: "frida-ps"
};

/** What a rejected probe candidate says in one line. */
function failureText(failure: ProbeFailure): string {
  switch (failure.kind) {
    case "not_found":
      return t("settings.toolchain.notFound");
    case "not_executable":
      return t("settings.toolchain.notExecutable");
    case "probe_failed":
      return failure.detail;
    case "no_version":
      return failure.detail;
  }
}

interface ToolRow {
  tool: Tool;
  state: ToolState | null;
}

const overrideDrafts = reactive<Record<string, string>>({ adb: "", frida: "", frida_ps: "" });

const busy = computed(() => toolchainBusy.value);
const snapshot = computed(() => toolchainState.value);
const rows = computed<ToolRow[]>(() =>
  TOOLS.map((tool) => ({
    tool,
    state: toolchainTools.value.find((entry) => entry.tool === tool) ?? null
  }))
);
const managedChip = computed(() => {
  const state = snapshot.value;
  if (state === null) {
    return t("settings.toolchain.notProbed");
  }

  return state.managedEnabled
    ? t("settings.toolchain.managed", {
        dir: state.managedDir ?? t("settings.toolchain.defaultDir")
      })
    : t("settings.toolchain.systemOnly");
});

async function reProbe(): Promise<void> {
  await refreshToolchain();
}

async function pin(tool: Tool): Promise<void> {
  const path = overrideDrafts[tool] ?? "";
  if (path.trim() === "" || !canOverride(tool)) {
    return;
  }

  await setToolOverride(tool, path);
  if (toolchainError.value === null) {
    overrideDrafts[tool] = "";
  }
}

async function reset(tool: Tool): Promise<void> {
  if (!canOverride(tool)) {
    return;
  }

  await setToolOverride(tool, null);
  overrideDrafts[tool] = "";
}
</script>

<template>
  <section class="rounded-md border border-border bg-surface">
    <header class="flex items-center gap-2 border-b border-border px-2.5 py-1.5">
      <SlidersHorizontal :size="13" :stroke-width="1.5" class="shrink-0 text-accent" />
      <span class="text-[11.5px]">{{ t("settings.toolchain.snapshot") }}</span>
      <span class="font-mono text-[10px] text-text-muted">{{ managedChip }}</span>
      <button
        type="button"
        class="ml-auto flex items-center gap-1 rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text disabled:text-text-disabled"
        :disabled="busy"
        :title="t('settings.toolchain.reprobeTitle')"
        @click="reProbe()"
      >
        <Loader2 v-if="busy" :size="10" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw v-else :size="10" :stroke-width="1.5" />
        {{ t("settings.toolchain.reprobe") }}
      </button>
    </header>

    <p
      v-if="snapshot !== null"
      class="border-b border-border px-2.5 py-1 font-mono text-[9.5px] text-text-muted"
    >
      {{ t("settings.toolchain.captured", { time: snapshot.capturedAt }) }}
    </p>
    <p v-else class="px-2.5 py-2 text-[11.5px] text-text-muted">
      {{ t("settings.toolchain.emptySnapshot") }}
    </p>

    <ul class="divide-y divide-border">
      <li v-for="row in rows" :key="row.tool" class="px-2.5 py-2">
        <div class="flex items-baseline gap-2">
          <span class="w-14 shrink-0 font-mono text-[11px]">{{ TOOL_LABELS[row.tool] }}</span>
          <template v-if="row.state?.binding">
            <span class="font-mono text-[10.5px] text-text-muted">
              {{ row.state.binding.version }}
            </span>
            <span
              class="rounded border border-border px-1 font-mono text-[9px] tracking-[0.06em] text-text-muted uppercase"
            >
              {{ row.state.binding.source }}
            </span>
          </template>
          <span v-else class="font-mono text-[10px] text-destructive">
            {{ t("settings.toolchain.unresolved") }}
          </span>
          <span class="min-w-0 flex-1 truncate font-mono text-[10px] text-text-muted">
            {{ row.state?.binding?.path ?? "" }}
          </span>
          <button
            v-if="canOverride(row.tool)"
            type="button"
            class="flex shrink-0 items-center gap-1 rounded border border-border px-1.5 py-0.5 font-mono text-[9.5px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
            :title="t('settings.toolchain.resetTitle')"
            @click="reset(row.tool)"
          >
            <RotateCcw :size="9" :stroke-width="1.5" />
            {{ t("settings.toolchain.reset") }}
          </button>
        </div>

        <p v-if="row.state?.error" class="mt-1 text-[10.5px] text-destructive">
          {{ row.state.error.message }}
        </p>

        <details v-if="(row.state?.attempts.length ?? 0) > 0" class="mt-1">
          <summary class="cursor-pointer font-mono text-[9.5px] text-text-muted">
            {{
              t("settings.toolchain.rejectedCandidates", {
                count: row.state?.attempts.length ?? 0
              })
            }}
          </summary>
          <ul class="mt-1 space-y-0.5">
            <li
              v-for="(attempt, attemptIndex) in row.state?.attempts ?? []"
              :key="attemptIndex"
              class="flex items-baseline gap-2 font-mono text-[9.5px] text-text-muted"
            >
              <CircleX :size="9" :stroke-width="1.5" class="shrink-0 text-destructive" />
              <span class="uppercase">{{ attempt.source }}</span>
              <span class="min-w-0 flex-1 truncate" :title="attempt.path ?? ''">
                {{ attempt.path ?? "—" }}
              </span>
              <span class="shrink-0 text-warning">{{ failureText(attempt.failure) }}</span>
            </li>
          </ul>
        </details>

        <div v-if="canOverride(row.tool)" class="mt-1 flex items-center gap-1.5">
          <input
            v-model="overrideDrafts[row.tool]"
            type="text"
            spellcheck="false"
            class="h-6 min-w-0 flex-1 rounded border border-border bg-surface-raised px-1.5 font-mono text-[10.5px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
            :placeholder="t('settings.toolchain.overridePlaceholder', { tool: TOOL_LABELS[row.tool] })"
          />
          <button
            type="button"
            class="shrink-0 rounded border border-border px-1.5 py-0.5 font-mono text-[9.5px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
            :title="t('settings.toolchain.pinTitle')"
            @click="pin(row.tool)"
          >
            {{ t("settings.toolchain.pin") }}
          </button>
        </div>
        <p v-else class="mt-1 font-mono text-[9.5px] text-text-muted">
          {{ t("settings.toolchain.noOverride") }}
        </p>
      </li>
    </ul>
  </section>
</template>
