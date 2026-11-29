<script setup lang="ts">
/**
 * Left rail: the device switcher, the context tree, the toolchain summary, and
 * the tri-state theme cycler.
 *
 * Collapsed it is a 56px icon strip; expanded it is 264px. Both states render
 * the same regions in the same order, so toggling changes labels, not structure.
 * Layout state lives in the workbench store; every fact comes from a store.
 */

import { computed, type Component } from "vue";
import {
  BookMarked,
  Folder,
  Loader2,
  Monitor,
  Moon,
  PanelLeft,
  RefreshCw,
  Settings,
  Sun,
  Target,
  Zap
} from "@lucide/vue";
import { SIDEBAR_SECTIONS, type SectionId } from "../../domain/sections";
import { toolVersion, toolchainBusy, toolchainState, refreshToolchain } from "../../stores/toolchain";
import { themeMode } from "../../stores/theme";
import { cycleThemeMode } from "../../stores/workspace";
import {
  openSettings,
  selectSection,
  toggleSidebar,
  workbenchHandshake,
  workbenchSection,
  workbenchSidebarCollapsed
} from "../../stores/workbench";
import DeviceSwitcher from "../device/DeviceSwitcher.vue";
import SidebarPanel from "./SidebarPanel.vue";

const SECTION_ICONS: Record<SectionId, Component> = {
  profiles: Folder,
  targets: Target,
  scripts: BookMarked
};

const THEME_ICONS = { dark: Moon, light: Sun, system: Monitor } as const;

const collapsed = computed(() => workbenchSidebarCollapsed.value);
const themeIcon = computed<Component>(() => THEME_ICONS[themeMode.value]);
const toggleTitle = computed(() => (collapsed.value ? "Expand sidebar" : "Collapse sidebar"));
const appInfo = computed(() => workbenchHandshake.value?.info ?? null);
const toolchainMode = computed(() => appInfo.value?.toolchainMode ?? "unresolved");
const adbVersion = computed(() => toolVersion("adb") ?? "missing");
const fridaVersion = computed(() => toolVersion("frida") ?? "missing");
const capturedAt = computed(() => toolchainState.value?.capturedAt ?? null);
</script>

<template>
  <aside
    class="flex h-full flex-col overflow-hidden border-r border-border bg-chrome transition-[width] duration-150"
    :class="collapsed ? 'w-14' : 'w-[264px]'"
  >
    <div class="flex h-12 shrink-0 items-center gap-2 border-b border-border px-2.5">
      <button
        v-if="collapsed"
        type="button"
        class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-accent-surface text-accent transition-colors duration-150 hover:bg-surface"
        :title="toggleTitle"
        :aria-label="toggleTitle"
        @click="toggleSidebar()"
      >
        <PanelLeft :size="15" :stroke-width="1.5" />
      </button>
      <div
        v-else
        class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-accent-surface text-accent"
      >
        <Zap :size="15" :stroke-width="1.5" />
      </div>
      <template v-if="!collapsed">
        <div class="min-w-0 flex-1">
          <p class="truncate text-[12.5px] leading-tight font-medium">Frida GUI Helper</p>
          <p class="truncate font-mono text-[10.5px] leading-tight text-text-muted">
            workbench {{ appInfo?.version ?? "2.0" }}
          </p>
        </div>
        <button
          type="button"
          class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          :aria-label="toggleTitle"
          :title="toggleTitle"
          @click="toggleSidebar()"
        >
          <PanelLeft :size="15" :stroke-width="1.5" />
        </button>
      </template>
    </div>

    <DeviceSwitcher :collapsed="collapsed" />

    <div v-if="collapsed" class="mt-3 flex shrink-0 flex-col items-center gap-1 px-1.5">
      <button
        v-for="item in SIDEBAR_SECTIONS"
        :key="item.id"
        type="button"
        class="flex h-8 w-8 items-center justify-center rounded-md transition-colors duration-150"
        :class="
          item.id === workbenchSection
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:bg-surface hover:text-text'
        "
        :title="`${item.label} — ${item.summary}`"
        :aria-label="item.label"
        @click="selectSection(item.id)"
      >
        <component :is="SECTION_ICONS[item.id]" :size="15" :stroke-width="1.5" />
      </button>
    </div>

    <div v-else class="mt-3 min-h-0 flex-1 overflow-y-auto">
      <SidebarPanel />
    </div>

    <div class="shrink-0 border-t border-border px-2.5 py-2">
      <div v-if="!collapsed" class="mb-1.5 rounded-md border border-border bg-surface px-2 py-1.5">
        <div class="flex items-center justify-between">
          <p class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            Toolchain
          </p>
          <button
            type="button"
            class="flex h-5 w-5 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text disabled:text-text-disabled"
            :disabled="toolchainBusy"
            title="Re-probe adb and frida"
            aria-label="Re-probe toolchain"
            @click="refreshToolchain()"
          >
            <Loader2 v-if="toolchainBusy" :size="11" :stroke-width="1.5" class="animate-spin" />
            <RefreshCw v-else :size="11" :stroke-width="1.5" />
          </button>
        </div>
        <p class="truncate font-mono text-[10.5px]">
          {{ toolchainMode }} · frida {{ appInfo?.fridaTargetVersion ?? "—" }}
        </p>
        <p class="truncate font-mono text-[10px] text-text-muted">
          adb {{ adbVersion }} · frida {{ fridaVersion }}
        </p>
        <p v-if="capturedAt !== null" class="truncate font-mono text-[9.5px] text-text-muted">
          probed {{ capturedAt }}
        </p>
      </div>

      <button
        type="button"
        class="flex w-full items-center gap-2 rounded-md px-1.5 py-1.5 text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :class="collapsed ? 'justify-center' : ''"
        :title="`Theme: ${themeMode} — click to cycle dark / light / system`"
        aria-label="Cycle theme preference"
        @click="cycleThemeMode()"
      >
        <component :is="themeIcon" :size="15" :stroke-width="1.5" class="shrink-0" />
        <template v-if="!collapsed">
          <span class="min-w-0 flex-1 text-left text-[12px]">Theme</span>
          <span class="font-mono text-[10px] tracking-[0.06em] uppercase">{{ themeMode }}</span>
        </template>
      </button>

      <button
        type="button"
        class="flex w-full items-center gap-2 rounded-md px-1.5 py-1.5 text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :class="collapsed ? 'justify-center' : ''"
        title="Settings — theme, toolchain, server cache, diagnostics"
        aria-label="Open settings"
        @click="openSettings()"
      >
        <Settings :size="15" :stroke-width="1.5" class="shrink-0" />
        <template v-if="!collapsed">
          <span class="min-w-0 flex-1 text-left text-[12px]">Settings</span>
          <span class="font-mono text-[10px] text-text-muted">ctrl+,</span>
        </template>
      </button>
    </div>
  </aside>
</template>
