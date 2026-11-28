<script setup lang="ts">
/**
 * Bottom terminal drawer: Session and System tabs over the same filter, plus the
 * live `get_app_info` handshake trace that proves the IPC seam for M0.
 *
 * Height is owned by AppShell; this component only reports drag intent, so the
 * layout stays in one place.
 */

import { computed, onBeforeUnmount, ref } from "vue";
import { ChevronDown, ChevronUp, Search } from "@lucide/vue";
import type { AppInfoHandshake } from "../../ipc/types";

type LogLevel = "info" | "warn" | "error";
type TabId = "session" | "system";

interface LogLine {
  id: string;
  level: LogLevel;
  text: string;
}

const props = defineProps<{
  collapsed: boolean;
  height: number;
  handshake: AppInfoHandshake | null;
  notes: readonly string[];
}>();

const emit = defineEmits<{ toggle: []; resize: [height: number] }>();

const TABS: readonly { id: TabId; label: string }[] = [
  { id: "session", label: "Session" },
  { id: "system", label: "System log" }
];

const LEVEL_DOT: Record<LogLevel, string> = {
  info: "bg-text-muted",
  warn: "bg-warning",
  error: "bg-destructive"
};

const LEVEL_TEXT: Record<LogLevel, string> = {
  info: "text-text",
  warn: "text-warning",
  error: "text-destructive"
};

const SESSION_LINES: readonly LogLine[] = [];

const activeTab = ref<TabId>("system");
const filter = ref("");

const systemLines = computed<LogLine[]>(() => {
  const lines: LogLine[] = [];
  const add = (level: LogLevel, text: string): void => {
    lines.push({ id: `s${lines.length}`, level, text });
  };

  add("info", "workbench shell ready — M0 tracer bullet");

  const payload = props.handshake;
  if (payload === null) {
    add("info", "get_app_info → awaiting host…");
  } else {
    add("info", `get_app_info → ${payload.origin} (${payload.latencyMs.toFixed(1)} ms)`);
    add(
      "info",
      `app ${payload.info.name} ${payload.info.version} · ${payload.info.platform}/${payload.info.arch}`
    );
    add(
      "info",
      `toolchain ${payload.info.toolchainMode} · frida ${payload.info.fridaTargetVersion}`
    );
    if (payload.fallbackReason !== undefined) {
      add("error", `ipc fallback: ${payload.fallbackReason}`);
    }
  }

  for (const note of props.notes) {
    add("warn", note);
  }

  return lines;
});

const sourceLines = computed<readonly LogLine[]>(() =>
  activeTab.value === "system" ? systemLines.value : SESSION_LINES
);

const visibleLines = computed<readonly LogLine[]>(() => {
  const needle = filter.value.trim().toLowerCase();
  if (needle === "") {
    return sourceLines.value;
  }
  return sourceLines.value.filter((line) => line.text.toLowerCase().includes(needle));
});

const emptyMessage = computed(() => {
  if (activeTab.value === "session") {
    return "No active session — the session engine lands with M1.";
  }
  return filter.value.trim() === "" ? "No system output yet." : "No line matches this filter.";
});

const panelStyle = computed(() => (props.collapsed ? {} : { height: `${props.height}px` }));

let dragOrigin: { y: number; height: number } | null = null;

function clampHeight(value: number): number {
  const max = Math.max(Math.round(window.innerHeight / 2), 120);
  return Math.min(Math.max(value, 120), max);
}

function onPointerMove(event: PointerEvent): void {
  if (dragOrigin !== null) {
    emit("resize", clampHeight(dragOrigin.height + (dragOrigin.y - event.clientY)));
  }
}

function onPointerUp(): void {
  dragOrigin = null;
  window.removeEventListener("pointermove", onPointerMove);
  window.removeEventListener("pointerup", onPointerUp);
}

function startResize(event: PointerEvent): void {
  if (props.collapsed) {
    return;
  }
  dragOrigin = { y: event.clientY, height: props.height };
  window.addEventListener("pointermove", onPointerMove);
  window.addEventListener("pointerup", onPointerUp);
  event.preventDefault();
}

onBeforeUnmount(onPointerUp);
</script>

<template>
  <section
    class="flex flex-col border-t border-border bg-terminal-background"
    :style="panelStyle"
  >
    <div
      v-if="!collapsed"
      class="group flex h-1.5 shrink-0 cursor-row-resize items-center justify-center"
      role="separator"
      aria-orientation="horizontal"
      :aria-valuenow="height"
      aria-label="Resize terminal drawer"
      @pointerdown="startResize"
    >
      <span class="h-px w-10 bg-border transition-colors duration-150 group-hover:bg-accent" />
    </div>

    <div class="flex h-9 shrink-0 items-center gap-1 px-2">
      <div class="flex items-center gap-0.5" role="tablist" aria-label="Terminal tabs">
        <button
          v-for="tab in TABS"
          :key="tab.id"
          type="button"
          role="tab"
          class="rounded px-2 py-1 text-[11.5px] transition-colors duration-150"
          :class="
            activeTab === tab.id
              ? 'bg-surface text-text'
              : 'text-text-muted hover:text-text'
          "
          :aria-selected="activeTab === tab.id"
          @click="activeTab = tab.id"
        >
          {{ tab.label }}
        </button>
      </div>

      <div class="ml-auto flex items-center gap-1.5">
        <label
          v-if="!collapsed"
          class="flex items-center gap-1.5 rounded border border-border bg-surface px-1.5 py-0.5"
        >
          <Search :size="12" :stroke-width="1.5" class="shrink-0 text-text-muted" />
          <input
            v-model="filter"
            type="search"
            placeholder="Filter output"
            aria-label="Filter terminal output"
            class="w-36 bg-transparent font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
          />
        </label>
        <span v-if="!collapsed" class="font-mono text-[10.5px] text-text-muted">
          {{ visibleLines.length }}
        </span>
        <button
          type="button"
          class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          :aria-expanded="!collapsed"
          aria-label="Toggle terminal drawer"
          :title="collapsed ? 'Expand terminal' : 'Collapse terminal'"
          @click="emit('toggle')"
        >
          <ChevronUp v-if="collapsed" :size="14" :stroke-width="1.5" />
          <ChevronDown v-else :size="14" :stroke-width="1.5" />
        </button>
      </div>
    </div>

    <div v-if="!collapsed" class="min-h-0 flex-1 overflow-y-auto py-1" aria-live="polite">
      <p v-if="visibleLines.length === 0" class="px-3 py-2 text-[11.5px] text-text-muted">
        {{ emptyMessage }}
      </p>
      <ul v-else class="space-y-px px-2">
        <li
          v-for="line in visibleLines"
          :key="line.id"
          class="flex items-start gap-2 rounded px-1 py-0.5 font-mono text-[11.5px] leading-relaxed hover:bg-surface"
        >
          <span
            class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full"
            :class="LEVEL_DOT[line.level]"
          />
          <span class="min-w-0 break-all whitespace-pre-wrap" :class="LEVEL_TEXT[line.level]">
            {{ line.text }}
          </span>
        </li>
      </ul>
    </div>
  </section>
</template>
