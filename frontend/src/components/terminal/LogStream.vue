<script setup lang="ts">
/**
 * The log canvas: one row per line, auto-following the tail until the reader
 * scrolls up, plus a jump back to the tail.
 *
 * Follow is a *prop*, not local state, because the filter bar's toggle and the
 * reader's scroll gesture are the same switch — two copies would disagree the
 * first time either changes. The component owns only what the DOM knows: how far
 * the viewport is from the bottom.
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
import { formatClock, type ViewLine } from "../../domain/log-filter";
import { t } from "../../stores/locale";
import { LEVEL_LABEL, LEVEL_TEXT, lineBadge } from "./level-style";

const props = defineProps<{
  lines: readonly ViewLine[];
  follow: boolean;
  emptyMessage: string;
}>();

const emit = defineEmits<{ "update:follow": [follow: boolean] }>();

const viewport = ref<HTMLElement | null>(null);

const lastId = computed(() => props.lines[props.lines.length - 1]?.id ?? "");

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
          class="flex items-start gap-2 px-2 py-px font-mono text-[11px] leading-[1.5] hover:bg-surface"
        >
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
