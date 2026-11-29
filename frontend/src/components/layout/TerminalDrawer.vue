<script setup lang="ts">
/**
 * Bottom terminal drawer: one tab per session plus the application log, a
 * level/keyword filter over both, and the live `get_app_info` handshake trace.
 *
 * The lines come from the session and workbench stores, already redacted by the
 * Rust side; this component decides presentation only. Height is owned by the
 * workspace store and written through AppShell, so a drag reports intent and the
 * layout stays in one place.
 */

import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ChevronDown, ChevronUp, Search } from "@lucide/vue";
import type { AppInfoHandshake, LogLevel, LogStream } from "../../ipc/types";
import type { WorkbenchLine } from "../../stores/workbench";
import {
  sessionActiveId,
  sessionListState,
  sessionLogsFor,
  sessionRunningCount,
  setActiveSession
} from "../../stores/sessions";

type TabId = "session" | "system";

interface LogLine {
  id: string;
  level: LogLevel;
  source: string;
  text: string;
}

const props = defineProps<{
  collapsed: boolean;
  height: number;
  handshake: AppInfoHandshake | null;
  lines: readonly WorkbenchLine[];
}>();

const emit = defineEmits<{ toggle: []; resize: [height: number] }>();

const TABS: readonly { id: TabId; label: string }[] = [
  { id: "session", label: "Session" },
  { id: "system", label: "System log" }
];

const LEVELS: readonly (LogLevel | "all")[] = ["all", "debug", "info", "warn", "error"];

const LEVEL_DOT: Record<LogLevel, string> = {
  debug: "bg-border",
  info: "bg-text-muted",
  warn: "bg-warning",
  error: "bg-destructive"
};

const LEVEL_TEXT: Record<LogLevel, string> = {
  debug: "text-text-muted",
  info: "text-text",
  warn: "text-warning",
  error: "text-destructive"
};

const STREAM_LABEL: Record<LogStream, string> = {
  stdout: "out",
  stderr: "err",
  system: "sys"
};

const activeTab = ref<TabId>("system");
const level = ref<LogLevel | "all">("all");
const filter = ref("");

const sessionLines = computed<LogLine[]>(() => {
  const id = sessionActiveId.value;
  if (id === null) {
    return [];
  }

  return sessionLogsFor(id).map((entry) => ({
    id: `${entry.sessionId}:${entry.sequence}`,
    level: entry.level,
    source: STREAM_LABEL[entry.stream],
    text: entry.message
  }));
});

/** The handshake trace, then every line the store retained, in arrival order. */
const systemLines = computed<LogLine[]>(() => {
  const lines: LogLine[] = [];
  const add = (levelName: LogLevel, source: string, text: string): void => {
    lines.push({ id: `s${lines.length}`, level: levelName, source, text });
  };

  add("info", "workbench", "workbench shell ready");

  const payload = props.handshake;
  if (payload === null) {
    add("info", "ipc", "get_app_info → awaiting host…");
  } else {
    add("info", "ipc", `get_app_info → ${payload.origin} (${payload.latencyMs.toFixed(1)} ms)`);
    add(
      "info",
      "ipc",
      `app ${payload.info.name} ${payload.info.version} · ${payload.info.platform}/${payload.info.arch}`
    );
    add(
      "info",
      "ipc",
      `toolchain ${payload.info.toolchainMode} · frida ${payload.info.fridaTargetVersion}`
    );
    if (payload.fallbackReason !== undefined) {
      add("error", "ipc", `fallback: ${payload.fallbackReason}`);
    }
  }

  for (const line of props.lines) {
    add(line.level, line.source, line.message);
  }

  return lines;
});

const sourceLines = computed<readonly LogLine[]>(() =>
  activeTab.value === "system" ? systemLines.value : sessionLines.value
);

const visibleLines = computed<readonly LogLine[]>(() => {
  const needle = filter.value.trim().toLowerCase();

  return sourceLines.value.filter((line) => {
    if (level.value !== "all" && line.level !== level.value) {
      return false;
    }

    return needle === "" || line.text.toLowerCase().includes(needle);
  });
});

const emptyMessage = computed(() => {
  if (activeTab.value === "session") {
    return sessionListState.value.length === 0
      ? "No session yet — set a target and inject to open one."
      : "This session has produced no output.";
  }

  return filter.value.trim() === "" && level.value === "all"
    ? "No system output yet."
    : "No line matches this filter.";
});

const panelStyle = computed(() => (props.collapsed ? {} : { height: `${props.height}px` }));

watch(
  () => sessionListState.value.length,
  (count, previous) => {
    if (count > (previous ?? 0)) {
      activeTab.value = "session";
    }
  }
);

let dragOrigin: { y: number; height: number } | null = null;

/**
 * Reports the height the pointer asks for; clamping belongs to
 * `workspace.setTerminalHeight`, the one owner of the persisted value.
 */
function onPointerMove(event: PointerEvent): void {
  if (dragOrigin !== null) {
    emit("resize", Math.round(dragOrigin.height + (dragOrigin.y - event.clientY)));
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
  <section class="flex flex-col border-t border-border bg-terminal-background" :style="panelStyle">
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
            activeTab === tab.id ? 'bg-surface text-text' : 'text-text-muted hover:text-text'
          "
          :aria-selected="activeTab === tab.id"
          @click="activeTab = tab.id"
        >
          {{ tab.label }}
          <span
            v-if="tab.id === 'session' && sessionListState.length > 0"
            class="ml-1 font-mono text-[10px]"
          >
            {{ sessionRunningCount }}/{{ sessionListState.length }}
          </span>
        </button>
      </div>

      <div class="ml-auto flex items-center gap-1.5">
        <label
          v-if="!collapsed"
          class="flex items-center gap-1.5 rounded border border-border bg-surface px-1.5 py-0.5"
        >
          <select
            v-model="level"
            aria-label="Filter by level"
            class="bg-surface font-mono text-[10.5px] text-text outline-none"
          >
            <option v-for="entry in LEVELS" :key="entry" :value="entry">
              {{ entry }}
            </option>
          </select>
        </label>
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
            class="w-36 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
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

    <div
      v-if="!collapsed && activeTab === 'session' && sessionListState.length > 0"
      class="flex shrink-0 items-center gap-0.5 overflow-x-auto border-t border-border px-2 py-1"
      role="tablist"
      aria-label="Sessions"
    >
      <button
        v-for="session in sessionListState"
        :key="session.sessionId"
        type="button"
        role="tab"
        class="flex max-w-[180px] shrink-0 items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-[10.5px] transition-colors duration-150"
        :class="
          session.sessionId === sessionActiveId
            ? 'bg-surface text-text'
            : 'text-text-muted hover:bg-surface hover:text-text'
        "
        :aria-selected="session.sessionId === sessionActiveId"
        :title="`${session.scriptName} → ${session.target}`"
        @click="setActiveSession(session.sessionId)"
      >
        <span
          class="h-1.5 w-1.5 shrink-0 rounded-full"
          :class="
            session.state === 'running'
              ? 'bg-success'
              : session.state === 'failed'
                ? 'bg-destructive'
                : 'bg-text-muted'
          "
        />
        <span class="truncate">{{ session.scriptName }}</span>
        <span class="shrink-0 text-text-muted">{{ session.state }}</span>
      </button>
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
          <span class="w-14 shrink-0 truncate text-[10.5px] text-text-muted">{{ line.source }}</span>
          <span class="min-w-0 break-all whitespace-pre-wrap" :class="LEVEL_TEXT[line.level]">
            {{ line.text }}
          </span>
        </li>
      </ul>
    </div>
  </section>
</template>
