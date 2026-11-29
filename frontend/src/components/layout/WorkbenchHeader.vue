<script setup lang="ts">
/**
 * Workbench header: target, run mode, pre-flight state, primary action, palette.
 * The target pill, pre-flight badge, and Inject button are inert in M0 — the
 * commands behind them land with the device, preflight, and session modules.
 */

import { computed, ref } from "vue";
import { ChevronDown, Command, PanelBottom, Play, ShieldCheck, Target } from "@lucide/vue";
import { sectionLabel, type SectionId } from "../../domain/sections";

const props = defineProps<{
  section: SectionId;
  terminalCollapsed: boolean;
}>();

const emit = defineEmits<{
  "toggle-terminal": [];
  "command-palette": [];
}>();

type RunMode = "attach" | "spawn";

const RUN_MODES: readonly { id: RunMode; label: string }[] = [
  { id: "attach", label: "Attach" },
  { id: "spawn", label: "Spawn" }
];

// Presentation state until the run profile supplies it (M1).
const mode = ref<RunMode>("attach");
const context = computed(() => sectionLabel(props.section));
</script>

<template>
  <header
    class="flex h-12 shrink-0 items-center gap-2 border-b border-border bg-chrome px-2.5"
  >
    <span
      class="hidden shrink-0 pr-1 text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase xl:inline"
    >
      {{ context }}
    </span>

    <button
      type="button"
      disabled
      class="flex min-w-0 items-center gap-2 rounded-md border border-border bg-surface px-2.5 py-1.5 text-[12px]"
      title="Target discovery lands with the device module (M1)"
    >
      <Target :size="14" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <span class="truncate text-text-muted">Select target</span>
      <ChevronDown :size="13" :stroke-width="1.5" class="shrink-0 text-text-muted" />
    </button>

    <div
      class="flex shrink-0 items-center rounded-md border border-border bg-surface p-0.5"
      role="group"
      aria-label="Run mode"
    >
      <button
        v-for="option in RUN_MODES"
        :key="option.id"
        type="button"
        class="rounded px-2 py-1 text-[11.5px] transition-colors duration-150"
        :class="
          mode === option.id
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:text-text'
        "
        :aria-pressed="mode === option.id"
        @click="mode = option.id"
      >
        {{ option.label }}
      </button>
    </div>

    <button
      type="button"
      disabled
      class="hidden shrink-0 items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] text-text-muted lg:flex"
      title="Seven pre-flight checks land with core/preflight (M1)"
    >
      <ShieldCheck :size="14" :stroke-width="1.5" />
      <span>Pre-flight not run</span>
    </button>

    <div class="ml-auto flex shrink-0 items-center gap-1.5">
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        title="Command palette (Ctrl+K) — catalog lands with M1"
        aria-label="Command palette"
        @click="emit('command-palette')"
      >
        <Command :size="13" :stroke-width="1.5" />
        <kbd class="font-mono text-[10.5px]">Ctrl K</kbd>
      </button>

      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :class="terminalCollapsed ? '' : 'bg-surface text-text'"
        :aria-pressed="!terminalCollapsed"
        aria-label="Toggle terminal drawer"
        title="Toggle terminal drawer"
        @click="emit('toggle-terminal')"
      >
        <PanelBottom :size="15" :stroke-width="1.5" />
      </button>

      <button
        type="button"
        disabled
        class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-[12px] font-medium text-accent-foreground opacity-45"
        title="Injection lands with the session engine (M1)"
      >
        <Play :size="13" :stroke-width="1.5" />
        Inject
      </button>
    </div>
  </header>
</template>
