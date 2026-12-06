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
  RefreshCw,
  RotateCw,
  Save,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square
} from "@lucide/vue";
import { preflightBadge, type PreflightBadgeState } from "../../domain/preflight";
import type { SectionId } from "../../domain/sections";
import type { InjectMode } from "../../ipc/types";
import { deviceSelectedSerial } from "../../stores/device";
import { t, type MessageKey } from "../../stores/locale";
import { preflightReportFor, preflightRunning } from "../../stores/preflight";
import { profileLastRun } from "../../stores/profiles";
import {
  inject,
  preflightContext,
  reinject,
  reinjectCurrentCode,
  runCanInject,
  runFridaReady,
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
  workbenchSection,
  workbenchTerminalCollapsed
} from "../../stores/workbench";
import { isGadgetConnection } from "../../stores/workspace";
import TargetPicker from "../targets/TargetPicker.vue";
import RunExtraArgsPopover from "./RunExtraArgsPopover.vue";

const MODES: readonly { id: InjectMode; labelKey: MessageKey }[] = [
  { id: "attach", labelKey: "header.mode.attach" },
  { id: "spawn", labelKey: "header.mode.spawn" }
];

const SECTION_LABEL_KEYS: Record<SectionId, MessageKey> = {
  profiles: "sidebar.section.profiles",
  targets: "sidebar.section.targets",
  scripts: "sidebar.section.scripts"
};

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
const rawBadge = computed(() => preflightBadge(currentReport.value, preflightRunning.value));
const badge = computed(() => {
  const report = currentReport.value;
  if (rawBadge.value.state === "running") {
    return {
      state: "running" as const,
      label: t("preflight.badge.running"),
      detail: t("preflight.badge.runningDetail")
    };
  }
  if (rawBadge.value.state === "idle" || report === null) {
    return {
      state: "idle" as const,
      label: t("preflight.badge.idle"),
      detail: t("preflight.badge.idleDetail")
    };
  }
  if (rawBadge.value.state === "ready") {
    return {
      state: "ready" as const,
      label: t("preflight.badge.ready", { count: report.checks.length }),
      detail: t("preflight.badge.readyDetail", {
        serial: report.deviceSerial,
        time: report.checkedAt
      })
    };
  }
  const failures = report.checks.filter((check) => check.status === "fail");
  return {
    state: "failing" as const,
    label:
      failures.length === 0
        ? t("preflight.badge.incomplete")
        : t("preflight.badge.failing", { count: failures.length }),
    detail:
      failures.length === 0
        ? t("preflight.badge.incompleteDetail")
        : t("preflight.badge.failingDetail", {
            names: failures.map((check) => check.label).join(", ")
          })
  };
});
const badgeIcon = computed<Component>(() => BADGE_ICON[badge.value.state]);
const contextLabel = computed(() =>
  workbenchSection.value === null ? "" : t(SECTION_LABEL_KEYS[workbenchSection.value])
);
const hasDevice = computed(() => deviceSelectedSerial.value !== null);
const hasRun = computed(() => runSession.value !== null);
const live = computed(() => runSessionLive.value);
const injecting = computed(() => runInjecting.value);
const canInject = computed(() => runCanInject.value);
/** A gadget is already loaded inside the app, so it can only be attached to. */
const gadgetMode = computed(() => isGadgetConnection.value);
const fridaReady = computed(() => runFridaReady.value);
const injectTitle = computed(() => {
  if (!canInject.value) {
    return t("header.injectTitleBlocked");
  }
  return fridaReady.value
    ? t("header.injectTitleReady")
    : t("header.injectTitleServerRequired");
});
const parametersOpen = computed(() => workbenchParametersOpen.value);
const terminalCollapsed = computed(() => workbenchTerminalCollapsed.value);
const lastProfile = computed(() => profileLastRun.value);
</script>

<template>
  <header class="flex h-12 shrink-0 items-center gap-1.5 border-b border-border bg-chrome px-2.5">
    <span
      v-if="contextLabel !== ''"
      class="hidden shrink-0 pr-1 text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase 2xl:inline"
    >
      {{ contextLabel }}
    </span>

    <TargetPicker class="w-[240px] shrink-0 xl:w-[280px]" />

    <div
      class="flex shrink-0 items-center rounded-md border border-border bg-surface p-0.5"
      role="group"
      :aria-label="t('header.modeAria')"
    >
      <button
        v-for="option in MODES"
        :key="option.id"
        type="button"
        class="rounded px-2 py-1 text-[11.5px] transition-colors duration-150 disabled:text-text-disabled"
        :class="
          runMode === option.id
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:text-text'
        "
        :disabled="gadgetMode && option.id === 'spawn'"
        :title="gadgetMode && option.id === 'spawn' ? t('run.gadgetSpawnBlocked') : undefined"
        :aria-pressed="runMode === option.id"
        @click="setRunMode(option.id)"
      >
        {{ t(option.labelKey) }}
      </button>
    </div>

    <RunExtraArgsPopover />

    <button
      type="button"
      class="flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 text-[11.5px] transition-colors duration-150"
      :class="BADGE_CLASS[badge.state]"
      :title="badge.detail"
      :aria-label="t('header.preflightAria')"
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
        :title="t('header.runLastTitle', { name: lastProfile.name })"
        :aria-label="t('header.runLastAria')"
        @click="runLastProfile()"
      >
        <History :size="13" :stroke-width="1.5" />
        <span class="hidden xl:inline">{{ t("header.runLast") }}</span>
      </button>

      <button
        v-if="hasRun"
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="injecting"
        :title="t('header.reinjectTitle')"
        :aria-label="t('header.reinject')"
        @click="reinject()"
      >
        <Loader2 v-if="injecting" :size="13" :stroke-width="1.5" class="animate-spin" />
        <RotateCw v-else :size="13" :stroke-width="1.5" />
        <span class="hidden xl:inline">{{ t("header.reinject") }}</span>
      </button>

      <button
        v-if="hasRun"
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="injecting"
        :title="t('header.reinjectCodeTitle')"
        :aria-label="t('header.reinjectCodeAria')"
        @click="reinjectCurrentCode()"
      >
        <RefreshCw :size="13" :stroke-width="1.5" />
        <span class="hidden 2xl:inline">{{ t("header.reinjectCode") }}</span>
      </button>

      <button
        v-if="live"
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] text-destructive transition-colors duration-150 hover:bg-destructive-surface disabled:text-text-disabled"
        :title="t('header.stopTitle')"
        :aria-label="t('header.stopAria')"
        @click="stopActiveRun()"
      >
        <Square :size="13" :stroke-width="1.5" />
        <span class="hidden xl:inline">{{ t("header.stop") }}</span>
      </button>

      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[12px] font-medium transition-opacity duration-150 disabled:opacity-45"
        :class="
          canInject && !fridaReady
            ? 'border border-warning bg-warning-surface text-warning hover:bg-surface'
            : 'bg-accent text-accent-foreground'
        "
        :disabled="!canInject || injecting"
        :aria-disabled="!canInject || !fridaReady || injecting"
        :title="injectTitle"
        @click="inject()"
      >
        <Loader2 v-if="injecting" :size="13" :stroke-width="1.5" class="animate-spin" />
        <ShieldAlert v-else-if="canInject && !fridaReady" :size="13" :stroke-width="1.5" />
        <Play v-else :size="13" :stroke-width="1.5" />
        {{ injecting ? t("header.injecting") : t("header.inject") }}
      </button>

      <span class="mx-0.5 h-4 w-px bg-border" />

      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!hasDevice"
        :title="t('header.saveProfileTitle')"
        :aria-label="t('header.saveProfileAria')"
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
        :title="t('header.toggleParamsTitle')"
        :aria-label="t('header.toggleParamsAria')"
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
        :title="t('header.toggleTerminalTitle')"
        :aria-label="t('header.toggleTerminalAria')"
        @click="toggleTerminal()"
      >
        <PanelBottom :size="15" :stroke-width="1.5" />
      </button>

      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :title="t('header.paletteTitle')"
        :aria-label="t('header.paletteAria')"
        @click="togglePalette()"
      >
        <Command :size="13" :stroke-width="1.5" />
        <kbd class="hidden font-mono text-[10.5px] 2xl:inline">Ctrl K</kbd>
      </button>
    </div>
  </header>
</template>
