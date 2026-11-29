<script setup lang="ts">
/**
 * Left rail: device status, workspace sections, toolchain capsule, theme cycler.
 * Collapsed it is an icon strip; expanded it is 248px wide. Both states keep the
 * same DOM order so nothing reflows on toggle but the labels.
 */

import { computed, type Component } from "vue";
import {
  BookMarked,
  ChevronRight,
  ChevronsUpDown,
  Folder,
  Monitor,
  Moon,
  PanelLeft,
  Sun,
  Target,
  Zap
} from "@lucide/vue";
import { SIDEBAR_SECTIONS, type SectionId } from "../../domain/sections";
import { themeMode } from "../../stores/theme";
import { cycleThemeMode } from "../../stores/workspace";
import type { AppInfo } from "../../ipc/types";

const props = defineProps<{
  collapsed: boolean;
  activeSection: SectionId;
  appInfo: AppInfo | null;
}>();

const emit = defineEmits<{
  "toggle-collapse": [];
  "select-section": [section: SectionId];
}>();

const SECTION_ICONS: Record<SectionId, Component> = {
  profiles: Folder,
  targets: Target,
  scripts: BookMarked
};

const THEME_ICONS = { dark: Moon, light: Sun, system: Monitor } as const;
const DEVICE_PILLS = ["root —", "abi —", "server off"] as const;

const themeIcon = computed<Component>(() => THEME_ICONS[themeMode.value]);
const toggleTitle = computed(() => (props.collapsed ? "Expand sidebar" : "Collapse sidebar"));
const toolchain = computed(() => props.appInfo?.toolchainMode ?? "unresolved");
</script>

<template>
  <aside
    class="flex h-full flex-col border-r border-border bg-chrome transition-[width] duration-150"
    :class="collapsed ? 'w-14' : 'w-[248px]'"
  >
    <div class="flex h-12 shrink-0 items-center gap-2.5 border-b border-border px-2.5">
      <div
        class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-accent-surface text-accent"
      >
        <Zap :size="15" :stroke-width="1.5" />
      </div>
      <div v-if="!collapsed" class="min-w-0 flex-1">
        <p class="truncate text-[12.5px] leading-tight font-medium">Frida GUI Helper</p>
        <p class="truncate font-mono text-[10.5px] leading-tight text-text-muted">
          workbench 2.0
        </p>
      </div>
      <button
        type="button"
        class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :aria-label="toggleTitle"
        :title="toggleTitle"
        @click="emit('toggle-collapse')"
      >
        <PanelLeft :size="15" :stroke-width="1.5" />
      </button>
    </div>

    <div v-if="!collapsed" class="shrink-0 px-2.5 pt-3">
      <p class="mb-1.5 text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase">
        Device
      </p>
      <button
        type="button"
        disabled
        class="flex w-full items-center gap-2 rounded-md border border-border bg-surface px-2.5 py-1.5 text-left"
        title="Device discovery lands with the ADB module (M1)"
      >
        <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-text-muted" />
        <span class="min-w-0 flex-1 truncate text-[12px] text-text-muted">No device</span>
        <ChevronsUpDown :size="13" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      </button>
      <div class="mt-1.5 flex flex-wrap gap-1">
        <span
          v-for="pill in DEVICE_PILLS"
          :key="pill"
          class="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-text-muted"
        >
          {{ pill }}
        </span>
      </div>
    </div>

    <nav class="mt-4 min-h-0 flex-1 overflow-y-auto px-1.5" aria-label="Workspace sections">
      <p
        v-if="!collapsed"
        class="px-1 pb-1.5 text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase"
      >
        Workspace
      </p>
      <button
        v-for="item in SIDEBAR_SECTIONS"
        :key="item.id"
        type="button"
        class="group mb-0.5 flex w-full items-center gap-2 rounded-md px-2 py-1.5 transition-colors duration-150"
        :class="[
          item.id === activeSection
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:bg-surface hover:text-text',
          collapsed ? 'justify-center' : ''
        ]"
        :aria-current="item.id === activeSection ? 'page' : undefined"
        :title="item.summary"
        @click="emit('select-section', item.id)"
      >
        <component :is="SECTION_ICONS[item.id]" :size="15" :stroke-width="1.5" class="shrink-0" />
        <template v-if="!collapsed">
          <span class="min-w-0 flex-1 truncate text-left text-[12.5px]">{{ item.label }}</span>
          <ChevronRight
            :size="13"
            :stroke-width="1.5"
            class="shrink-0 text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100"
          />
        </template>
      </button>
    </nav>

    <div class="shrink-0 border-t border-border px-1.5 py-1.5">
      <div
        v-if="!collapsed"
        class="mb-1.5 rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-[10.5px]"
      >
        <p class="tracking-[0.06em] text-text-muted uppercase">Toolchain</p>
        <p class="truncate">{{ toolchain }}</p>
        <p class="truncate text-text-muted">
          v{{ appInfo?.version ?? "—" }} · frida {{ appInfo?.fridaTargetVersion ?? "—" }}
        </p>
      </div>
      <button
        type="button"
        class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :class="collapsed ? 'justify-center' : ''"
        :title="`Theme: ${themeMode} — click to switch`"
        aria-label="Cycle theme preference"
        @click="cycleThemeMode()"
      >
        <component :is="themeIcon" :size="15" :stroke-width="1.5" class="shrink-0" />
        <template v-if="!collapsed">
          <span class="min-w-0 flex-1 text-left text-[12px]">Theme</span>
          <span class="font-mono text-[10px] tracking-[0.06em] uppercase">{{ themeMode }}</span>
        </template>
      </button>
    </div>
  </aside>
</template>
