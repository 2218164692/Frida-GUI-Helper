<script setup lang="ts">
/**
 * Bottom drawer: the region that composes the tab strip, the filter bar, the log
 * canvas, and the recovery bar.
 *
 * What it owns, and why:
 *
 * - **The filter and the follow flag.** Both are view state of this region, and
 *   the log list is evaluated with the filter here, so a second copy in a child
 *   would be the copy that drifts.
 * - **Which lines the active tab shows.** `stores/sessions.ts` retains per-session
 *   buffers merged by `sequence`; this component maps them, and the application
 *   log, into the pure view model in `domain/log-filter.ts` and caps the view at
 *   1,000 lines.
 * - **The drag.** The height is a preference: the drawer reports the clamp it
 *   applied and the shell persists it through `stores/workspace.ts`, which
 *   debounces the write.
 *
 * Collapsed, only the tab strip and the toggle remain, so the highlight is never
 * lost and re-expanding costs no re-hydration.
 */

import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ChevronDown, ChevronUp } from "@lucide/vue";
import {
  DEFAULT_LOG_FILTER,
  capLines,
  filterLines,
  filterPatternError,
  formatLinesForCopy,
  isFilterActive,
  type LogFilter,
  type ViewLine
} from "../../domain/log-filter";
import { normalizeError } from "../../lib/errors";
import { jumpToEditorLine } from "../../stores/editor";
import { t } from "../../stores/locale";
import { recoveryFinding } from "../../stores/recovery";
import {
  clearSessionLogs,
  dismissSession,
  exportSessionLogs,
  restartSession,
  selectSession,
  sessionActiveId,
  sessionListState,
  sessionLogsFor,
  sessionRunningCount,
  stopSession
} from "../../stores/sessions";
import {
  clearWorkbenchLines,
  recordNote,
  workbenchLines
} from "../../stores/workbench";
import { clampTerminalHeight } from "../../stores/workspace";
import ErrorRecoveryBar from "../terminal/ErrorRecoveryBar.vue";
import LogFilterBar from "../terminal/LogFilterBar.vue";
import LogStream from "../terminal/LogStream.vue";
import SessionReplBar from "../terminal/SessionReplBar.vue";
import SessionTabs from "../terminal/SessionTabs.vue";

const props = defineProps<{
  collapsed: boolean;
  height: number;
}>();

const emit = defineEmits<{ toggle: []; resize: [height: number] }>();

/** A session line, as the view model renders it. */
function sessionRows(): ViewLine[] {
  const id = sessionActiveId.value;
  if (id === null) {
    return [];
  }

  return sessionLogsFor(id).map((entry) => ({
    id: `${entry.sessionId}:${entry.sequence}`,
    timestamp: entry.timestamp,
    level: entry.level,
    stream: entry.stream,
    message: entry.message,
    ...(entry.eventType === undefined ? {} : { eventType: entry.eventType }),
    ...(entry.dataBase64 === undefined ? {} : { dataBase64: entry.dataBase64 }),
    ...(entry.lineNumber === undefined ? {} : { lineNumber: entry.lineNumber })
  }));
}

/** An application line; its stream is `system` by definition (§6.4). */
function systemRows(): ViewLine[] {
  return workbenchLines.value.map((line) => ({
    id: line.id,
    timestamp: line.at,
    level: line.level,
    stream: "system",
    source: line.source,
    message: line.message
  }));
}

const filter = ref<LogFilter>(DEFAULT_LOG_FILTER);
const follow = ref(true);

/** The tab whose console the REPL bar drives; `null` is the system log. */
const activeSession = computed(
  () => sessionListState.value.find((session) => session.sessionId === sessionActiveId.value) ?? null
);

const rows = computed<ViewLine[]>(() =>
  sessionActiveId.value === null ? systemRows() : sessionRows()
);

/** The retained view: bounded first, so filtering never holds more than the cap. */
const retained = computed<ViewLine[]>(() => capLines(rows.value));
const visible = computed<ViewLine[]>(() => filterLines(retained.value, filter.value));
/** The pattern errors the bar badges; a broken regex never throws in the filter. */
const patternError = computed(() => filterPatternError(filter.value));

const emptyMessage = computed(() => {
  if (isFilterActive(filter.value)) {
    return t("terminal.emptyFiltered");
  }

  return sessionActiveId.value === null
    ? t("terminal.emptySystem")
    : t("terminal.emptySession");
});

const panelStyle = computed(() => (props.collapsed ? {} : { height: `${props.height}px` }));

/** A new tab opens at its tail: the reason to switch is usually new output. */
watch(
  () => sessionActiveId.value,
  () => {
    follow.value = true;
  }
);

function setFilter(next: LogFilter): void {
  filter.value = next;
}

function setFollow(next: boolean): void {
  follow.value = next;
}

async function onSelect(sessionId: string | null): Promise<void> {
  await selectSession(sessionId);
}

async function onStop(sessionId: string): Promise<void> {
  await stopSession(sessionId);
}

async function onRestart(sessionId: string): Promise<void> {
  await restartSession(sessionId);
}

function onRemove(sessionId: string): void {
  if (!dismissSession(sessionId)) {
    recordNote("terminal: a live session keeps its tab", "warn", "terminal");
  }
}

async function copyVisible(): Promise<void> {
  const text = formatLinesForCopy(visible.value);
  if (text === "") {
    return;
  }

  try {
    await navigator.clipboard.writeText(text);
    recordNote(`terminal: copied ${visible.value.length} line(s)`, "info", "terminal");
  } catch (error) {
    recordNote(`terminal: copy failed — ${normalizeError(error).message}`, "error", "terminal");
  }
}

/** Clears the active tab only; the other tabs keep their own buffers. */
function clearActive(): void {
  const id = sessionActiveId.value;
  if (id === null) {
    clearWorkbenchLines();
    return;
  }

  clearSessionLogs(id);
}

/**
 * Writes the active tab's complete output to a file.
 *
 * The retained ring is capped, so this command is the only way to get a long run's
 * every line. The destination is left to the backend: it knows the configured log
 * directory, and a browser tab belongs to no directory at all.
 */
async function exportActiveLogs(): Promise<void> {
  const id = sessionActiveId.value;
  if (id === null) {
    return;
  }

  await exportSessionLogs(id);
}

let dragOrigin: { y: number; height: number } | null = null;

/**
 * Reports the clamped height the pointer asks for. Clamping through the store's
 * own function keeps one definition of the range (160px … 50% of the viewport).
 */
function onPointerMove(event: PointerEvent): void {
  if (dragOrigin !== null) {
    emit("resize", clampTerminalHeight(dragOrigin.height + (dragOrigin.y - event.clientY)));
  }
}

function onPointerUp(): void {
  dragOrigin = null;
  window.removeEventListener("pointermove", onPointerMove);
  window.removeEventListener("pointerup", onPointerUp);
  window.removeEventListener("pointercancel", onPointerUp);
}

function startResize(event: PointerEvent): void {
  if (props.collapsed) {
    return;
  }

  dragOrigin = { y: event.clientY, height: props.height };
  window.addEventListener("pointermove", onPointerMove);
  window.addEventListener("pointerup", onPointerUp);
  // A cancelled gesture — the window lost the pointer — must not leave the
  // drawer following it.
  window.addEventListener("pointercancel", onPointerUp);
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
      :aria-label="t('terminal.resizeAria')"
      :title="t('terminal.resizeTitle', { height })"
      @pointerdown="startResize"
    >
      <span class="h-px w-10 bg-border transition-colors duration-150 group-hover:bg-accent" />
    </div>

    <div class="flex h-8 shrink-0 items-center gap-1.5 border-b border-border px-2">
      <SessionTabs
        :sessions="sessionListState"
        :active-id="sessionActiveId"
        @select="onSelect"
        @stop="onStop"
        @restart="onRestart"
        @remove="onRemove"
      />

      <span
        class="shrink-0 font-mono text-[10px] text-text-muted"
        :title="
          t('terminal.sessionSummaryTitle', {
            live: sessionRunningCount,
            total: sessionListState.length
          })
        "
      >
        {{ sessionRunningCount }}/{{ sessionListState.length }}
      </span>

      <button
        type="button"
        class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :aria-expanded="!collapsed"
        :aria-label="t('terminal.toggleAria')"
        :title="collapsed ? t('terminal.expand') : t('terminal.collapse')"
        @click="emit('toggle')"
      >
        <ChevronUp v-if="collapsed" :size="14" :stroke-width="1.5" />
        <ChevronDown v-else :size="14" :stroke-width="1.5" />
      </button>
    </div>

    <template v-if="!collapsed">
      <LogFilterBar
        :filter="filter"
        :visible-count="visible.length"
        :total-count="retained.length"
        :follow="follow"
        :can-clear="retained.length > 0"
        :can-export="sessionActiveId !== null"
        :pattern-error="patternError"
        @update:filter="setFilter"
        @update:follow="setFollow"
        @copy="copyVisible"
        @clear="clearActive"
        @export="exportActiveLogs"
      />

      <ErrorRecoveryBar :finding="recoveryFinding" />

      <LogStream
        :lines="visible"
        :follow="follow"
        :empty-message="emptyMessage"
        @update:follow="setFollow"
        @jump-to-line="jumpToEditorLine"
      />

      <SessionReplBar :session="activeSession" />
    </template>
  </section>
</template>
