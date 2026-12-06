<script setup lang="ts">
/**
 * The log canvas: one row per line, auto-following the tail until the reader
 * scrolls up, plus a jump back to the tail.
 *
 * Follow is a *prop*, not local state, because the filter bar's toggle and the
 * reader's scroll gesture are the same switch — two copies would disagree the
 * first time either changes. The component owns only what the DOM knows: how far
 * the viewport is from the bottom, which payloads are expanded, and nothing else.
 *
 * Two affordances ride on a row and both are data, not policy:
 *
 * - a `L42` pill when the line names a script line, so an error jumps to the code
 *   that threw instead of being hunted for by eye;
 * - a `Hex (n B)` toggle when the line carries a base64 payload, so a `send()`
 *   with binary data is inspectable without leaving the terminal.
 *
 * Auto-follow never yanks the view: a reader who scrolls up pauses it, and it
 * resumes only when they scroll back to the tail or press the button. The
 * decision itself is `domain/follow-tail.ts`, because the interesting case is
 * a burst: output that grows `scrollHeight` while `scrollTop` stands still is
 * not the reader scrolling, and must not pause follow.
 */

import { computed, onMounted, ref, watch } from "vue";
import { ArrowDownToLine } from "@lucide/vue";
import { followAfterScroll, type ScrollMetrics } from "../../domain/follow-tail";
import {
  HEXDUMP_MAX_BYTES,
  extractErrorLineNumber,
  formatClock,
  formatHexdump,
  type ViewLine
} from "../../domain/log-filter";
import { t } from "../../stores/locale";
import { LEVEL_LABEL, LEVEL_TEXT, lineBadge } from "./level-style";

const props = defineProps<{
  lines: readonly ViewLine[];
  follow: boolean;
  emptyMessage: string;
}>();

const emit = defineEmits<{
  "update:follow": [follow: boolean];
  jumpToLine: [line: number];
}>();

const viewport = ref<HTMLElement | null>(null);

/** Rows whose hexdump is open; a payload is large, so it opens on request only. */
const expanded = ref<Set<string>>(new Set());

const lastId = computed(() => props.lines[props.lines.length - 1]?.id ?? "");

/**
 * The line a row can jump to.
 *
 * A runner that already named the line wins, because it knows which script the
 * message came from; otherwise a failure is mined for the line the runtime
 * reported. A plain `info` line is never mined: a number in ordinary output is
 * usually a pid or a port, and a clickable `L4242` there would be a lie.
 */
function errorLineOf(line: ViewLine): number | null {
  if (line.lineNumber !== undefined) {
    return line.lineNumber > 0 ? line.lineNumber : null;
  }

  if (line.level !== "error" && line.eventType !== "error") {
    return null;
  }

  return extractErrorLineNumber(line.message);
}

/** Decoded sizes and rows, memoised by payload: a re-render must not re-decode. */
const hexCache = new Map<string, ReturnType<typeof formatHexdump>>();

/** A payload is cached while it is on screen; this is the bound that keeps it so. */
const HEX_CACHE_LIMIT = 40;

function hexdumpOf(base64: string): ReturnType<typeof formatHexdump> {
  const cached = hexCache.get(base64);
  if (cached !== undefined) {
    return cached;
  }

  const dump = formatHexdump(base64);
  if (hexCache.size >= HEX_CACHE_LIMIT) {
    const oldest = hexCache.keys().next().value;
    if (oldest !== undefined) {
      hexCache.delete(oldest);
    }
  }

  hexCache.set(base64, dump);
  return dump;
}

function isExpanded(id: string): boolean {
  return expanded.value.has(id);
}

function toggleHex(id: string): void {
  const next = new Set(expanded.value);
  if (next.has(id)) {
    next.delete(id);
  } else {
    next.add(id);
  }
  expanded.value = next;
}

function truncationNote(base64: string): string {
  const dump = hexdumpOf(base64);
  return t("terminal.hexTruncated", {
    shown: Math.min(dump.totalBytes, HEXDUMP_MAX_BYTES),
    total: dump.totalBytes
  });
}

/** The last position read from the DOM; movement is what a gesture looks like. */
let lastMetrics: ScrollMetrics | null = null;

function metricsOf(element: HTMLElement): ScrollMetrics {
  return {
    scrollTop: element.scrollTop,
    scrollHeight: element.scrollHeight,
    clientHeight: element.clientHeight
  };
}

function scrollToTail(): void {
  const element = viewport.value;
  if (element === null) {
    return;
  }

  element.scrollTop = element.scrollHeight;

  // Record where we landed: the scroll event this produces moved the viewport
  // down, so it can never read as a reader scrolling up.
  lastMetrics = metricsOf(element);
}

/** A scroll gesture decides follow; arriving output never does. */
function onScroll(): void {
  const element = viewport.value;
  if (element === null) {
    return;
  }

  const current = metricsOf(element);
  const next = followAfterScroll(lastMetrics, current, props.follow);
  lastMetrics = current;

  if (next !== null) {
    emit("update:follow", next);
  }
}

/**
 * A fresh mount is a collapsed drawer being expanded: land on the newest line
 * instead of line 1, which is what the bottom of the scroll box would show.
 */
onMounted(() => {
  lastMetrics = null;
  if (props.follow) {
    scrollToTail();
  }
});

/**
 * `flush: "post"` runs after the rows are in the DOM, so the scroll can use the
 * real `scrollHeight` without a second tick.
 */
watch(
  [lastId, () => props.lines.length, () => props.follow],
  () => {
    if (props.follow) {
      scrollToTail();
    }
  },
  { flush: "post" }
);
</script>

<template>
  <div class="relative flex min-h-0 flex-1 flex-col">
    <div
      ref="viewport"
      class="min-h-0 flex-1 overflow-y-auto overflow-x-hidden"
      role="log"
      aria-live="polite"
      :aria-label="t('terminal.outputAria')"
      tabindex="0"
      @scroll.passive="onScroll"
    >
      <p v-if="lines.length === 0" class="px-3 py-2 text-[11.5px] text-text-muted">
        {{ emptyMessage }}
      </p>

      <ul v-else class="py-1">
        <li
          v-for="line in lines"
          :key="line.id"
          class="px-2 py-px font-mono text-[11px] leading-[1.5] hover:bg-surface"
        >
          <div class="flex items-start gap-2">
            <span class="w-[88px] shrink-0 select-none text-text-disabled">
              {{ formatClock(line.timestamp) }}
            </span>
            <span
              class="w-[40px] shrink-0 text-[10px] font-semibold uppercase tracking-wide"
              :class="LEVEL_TEXT[line.level]"
            >
              {{ LEVEL_LABEL[line.level] }}
            </span>
            <span class="w-[46px] shrink-0 truncate text-text-muted" :title="line.source">
              {{ lineBadge(line) }}
            </span>
            <span
              class="min-w-0 flex-1 whitespace-pre-wrap break-all"
              :class="LEVEL_TEXT[line.level]"
            >
              {{ line.message }}
            </span>

            <button
              v-if="errorLineOf(line) !== null"
              type="button"
              class="shrink-0 rounded border border-border px-1 text-[10px] text-warning transition-colors duration-150 hover:text-accent"
              :title="t('terminal.jumpToLineTitle', { line: errorLineOf(line) ?? 0 })"
              @click="emit('jumpToLine', errorLineOf(line) as number)"
            >
              L{{ errorLineOf(line) }}
            </button>

            <button
              v-if="line.dataBase64 !== undefined"
              type="button"
              class="shrink-0 rounded border border-border px-1 text-[10px] transition-colors duration-150"
              :class="isExpanded(line.id) ? 'text-accent' : 'text-text-muted hover:text-text'"
              :title="
                isExpanded(line.id)
                  ? t('terminal.hexHideTitle')
                  : t('terminal.hexShowTitle', { bytes: hexdumpOf(line.dataBase64).totalBytes })
              "
              :aria-expanded="isExpanded(line.id)"
              @click="toggleHex(line.id)"
            >
              {{ t("terminal.hexShow", { bytes: hexdumpOf(line.dataBase64).totalBytes }) }}
            </button>
          </div>

          <pre
            v-if="line.dataBase64 !== undefined && isExpanded(line.id)"
            class="mb-1 mt-1 max-h-40 overflow-auto rounded border border-border bg-code-background px-2 py-1 text-[10.5px] leading-[1.45] text-text"
          >{{ hexdumpOf(line.dataBase64).rows.join("\n") }}</pre>
          <p
            v-if="
              line.dataBase64 !== undefined &&
              isExpanded(line.id) &&
              hexdumpOf(line.dataBase64).truncated
            "
            class="mb-1 font-mono text-[10px] text-warning"
          >
            {{ truncationNote(line.dataBase64) }}
          </p>
        </li>
      </ul>
    </div>

    <button
      v-if="!follow"
      type="button"
      class="absolute bottom-2 right-3 flex items-center gap-1.5 rounded border border-border bg-surface-raised px-2 py-1 font-mono text-[10.5px] text-text-muted transition-colors duration-150 hover:text-text"
      :title="t('terminal.jumpToTailTitle')"
      @click="emit('update:follow', true)"
    >
      <ArrowDownToLine :size="12" :stroke-width="1.5" />
      {{ t("terminal.jumpToTail") }}
    </button>
  </div>
</template>
