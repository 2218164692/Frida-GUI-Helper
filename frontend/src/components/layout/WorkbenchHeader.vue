<script setup lang="ts">
/**
 * Workbench header: the target, how it is entered, whether the workbench is
 * ready, and the primary run controls.
 *
 * Every control is a store action. The pre-flight badge opens the dialog; a
 * blocked injection raises the same dialog from the run store, so the header
 * never decides readiness on its own.
 */

import { computed, type Component } from "vue";
import {
  Command,
  History,
  Loader2,
  PanelBottom,
  Play,
  RotateCw,
  Save,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square
} from "@lucide/vue";
import { preflightBadge, type PreflightBadgeState } from "../../domain/preflight";
import type { InjectMode } from "../../ipc/types";
import { deviceSelectedSerial } from "../../stores/device";
import { preflightReportFor, preflightRunning } from "../../stores/preflight";
import { profileLastRun } from "../../stores/profiles";
import {
  inject,
  preflightContext,
  reinject,
  runCanInject,
  runInjecting,
  runLastProfile,
  runMode,
  runSession,
  runSessionLive,
  setRunMode,
  stopActiveRun
} from "../../stores/run";
import {
  openPreflight,
  openSaveProfile,
  togglePalette,
  toggleParameters,
  toggleTerminal,
  workbenchParametersOpen,
  workbenchSectionLabel,
  workbenchTerminalCollapsed
} from "../../stores/workbench";
import TargetPicker from "../targets/TargetPicker.vue";

const MODES: readonly { id: InjectMode; label: string }[] = [
  { id: "attach", label: "Attach" },
  { id: "spawn", label: "Spawn" }
];

const BADGE_CLASS: Record<PreflightBadgeState, string> = {
  idle: "border-border text-text-muted hover:text-text",
  running: "border-border text-text",
  ready: "border-success text-success",
  failing: "border-warning text-warning"
};

const BADGE_ICON: Record<PreflightBadgeState, Component> = {
  idle: ShieldCheck,
  running: Loader2,
  ready: ShieldCheck,
  failing: ShieldAlert
};

const currentReport = computed(() => {
  const report = preflightReportFor(preflightContext());
  return report !== null && report.deviceSerial === deviceSelectedSerial.value ? report : null;
});
const badge = computed(() => preflightBadge(currentReport.value, preflightRunning.value));
const badgeIcon = computed<Component>(() => BADGE_ICON[badge.value.state]);
const contextLabel = computed(() => workbenchSectionLabel.value);
const hasDevice = computed(() => deviceSelectedSerial.value !== null);
const hasRun = computed(() => runSession.value !== null);
const live = computed(() => runSessionLive.value);
const injecting = computed(() => runInjecting.value);
const canInject = computed(() => runCanInject.value);
const parametersOpen = computed(() => workbenchParametersOpen.value);
const terminalCollapsed = computed(() => workbenchTerminalCollapsed.value);
const lastProfile = computed(() => profileLastRun.value);
</script>

<template>
  <header class="flex h-12 shrink-0 items-center gap-1.5 border-b border-border bg-chrome px-2.5">
    <span
      class="hidden shrink-0 pr-1 text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase 2xl:inline"
    >
      {{ contextLabel }}
    </span>

    <TargetPicker class="w-[240px] shrink-0 xl:w-[280px]" />

    <div
      class="flex shrink-0 items-center rounded-md border border-border bg-surface p-0.5"
      role="group"
      aria-label="Injection mode"
    >
      <button
        v-for="option in MODES"
        :key="option.id"
        type="button"
        class="rounded px-2 py-1 text-[11.5px] transition-colors duration-150"
        :class="
          runMode === option.id
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:text-text'
        "
        :aria-pressed="runMode === option.id"
        @click="setRunMode(option.id)"
      >
        {{ option.label }}
      </button>
    </div>

    <button
      type="button"
      class="flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 text-[11.5px] transition-colors duration-150"
      :class="BADGE_CLASS[badge.state]"
      :title="badge.detail"
      aria-label="Open pre-flight checks"
      @click="openPreflight()"
    >
      <component
        :is="badgeIcon"
        :size="14"
        :stroke-width="1.5"
        :class="badge.state === 'running' ? 'animate-spin' : ''"
      />
      <span class="hidden md:inline">{{ badge.label }}</span>
    </button>

    <div class="ml-auto flex shrink-0 items-center gap-1">
      <button
        v-if="lastProfile !== null"
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="injecting"
        :title="`Run the last profile again · ${lastProfile.name} (same pre-flight gate as Inject)`"
        aria-label="Run last profile"
        @click="runLastProfile()"
      >
        <History :size="13" :stroke-width="1.5" />
        <span class="hidden xl:inline">Run last</span>
      </button>

      <button
        v-if="hasRun"
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="injecting"
        title="Re-inject the same target and script"
        aria-label="Re-inject"
        @click="reinject()"
      >
        <Loader2 v-if="injecting" :size="13" :stroke-width="1.5" class="animate-spin" />
        <RotateCw v-else :size="13" :stroke-width="1.5" />
        <span class="hidden xl:inline">Re-inject</span>
      </button>

      <button
        v-if="live"
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] text-destructive transition-colors duration-150 hover:bg-destructive-surface disabled:text-text-disabled"
        title="Stop the active session"
        aria-label="Stop session"
        @click="stopActiveRun()"
      >
        <Square :size="13" :stroke-width="1.5" />
        <span class="hidden xl:inline">Stop</span>
      </button>

      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-[12px] font-medium text-accent-foreground transition-opacity duration-150 disabled:opacity-45"
        :disabled="!canInject || injecting"
        :title="
          canInject
            ? 'Inject the current script into the target'
            : 'Select a device, a target, and any required parameters first'
        "
        @click="inject()"
      >
        <Loader2 v-if="injecting" :size="13" :stroke-width="1.5" class="animate-spin" />
        <Play v-else :size="13" :stroke-width="1.5" />
        {{ injecting ? "Injecting" : "Inject" }}
      </button>

      <span class="mx-0.5 h-4 w-px bg-border" />

      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!hasDevice"
        title="Save the current configuration as a run profile"
        aria-label="Save run profile"
        @click="openSaveProfile()"
      >
        <Save :size="15" :stroke-width="1.5" />
      </button>

      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md transition-colors duration-150"
        :class="
          parametersOpen
            ? 'bg-surface text-text'
            : 'text-text-muted hover:bg-surface hover:text-text'
        "
        :aria-pressed="parametersOpen"
        title="Toggle the @frida-gui parameter rail"
        aria-label="Toggle parameter rail"
        @click="toggleParameters()"
      >
        <SlidersHorizontal :size="15" :stroke-width="1.5" />
      </button>

      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md transition-colors duration-150"
        :class="
          terminalCollapsed
            ? 'text-text-muted hover:bg-surface hover:text-text'
            : 'bg-surface text-text'
        "
        :aria-pressed="!terminalCollapsed"
        title="Toggle the terminal drawer"
        aria-label="Toggle terminal drawer"
        @click="toggleTerminal()"
      >
        <PanelBottom :size="15" :stroke-width="1.5" />
      </button>

      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        title="Command palette (Ctrl+K)"
        aria-label="Command palette"
        @click="togglePalette()"
      >
        <Command :size="13" :stroke-width="1.5" />
        <kbd class="hidden font-mono text-[10.5px] 2xl:inline">Ctrl K</kbd>
      </button>
    </div>
  </header>
</template>
