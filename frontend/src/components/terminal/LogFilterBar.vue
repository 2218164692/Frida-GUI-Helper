<script setup lang="ts">
/**
 * Filter bar: level chips, a keyword box with an optional regex mode, an
 * exclusion box, follow, copy, export, and clear.
 *
 * The filter is a prop, not local state: the drawer owns it because it is the
 * same object the log list is evaluated with, and a second copy inside this bar
 * would drift the moment a keyboard shortcut changes it. Every control emits the
 * next filter value; none of them mutates a store.
 *
 * An invalid pattern is reported, never thrown: `patternError` comes from
 * `domain/log-filter.ts`, and the field it belongs to is badged with it so the
 * user sees which of the two boxes to fix.
 */

import { computed } from "vue";
import { ArrowDownToLine, Ban, Copy, Download, Eraser, Search, X } from "@lucide/vue";
import {
  LOG_LEVELS,
  LOG_STREAMS,
  isFilterActive,
  toggleLevel,
  toggleStream,
  withExclude,
  withKeyword,
  withUseRegex,
  type LogFilter
} from "../../domain/log-filter";
import { LEVEL_DOT, STREAM_LABEL } from "./level-style";
import type { LogLevel, LogStream } from "../../ipc/types";
import { t } from "../../stores/locale";

const props = defineProps<{
  filter: LogFilter;
  visibleCount: number;
  totalCount: number;
  follow: boolean;
  canClear: boolean;
  canExport: boolean;
  patternError: { keyword?: string; exclude?: string } | null;
}>();

const emit = defineEmits<{
  "update:filter": [filter: LogFilter];
  "update:follow": [follow: boolean];
  copy: [];
  clear: [];
  export: [];
}>();

const filtering = computed(() => isFilterActive(props.filter));
const regexOn = computed(() => props.filter.useRegex === true);
const keywordError = computed(() => props.patternError?.keyword ?? null);
const excludeError = computed(() => props.patternError?.exclude ?? null);

/** Every chip is lit while no level restriction is set. */
function levelActive(level: LogLevel): boolean {
  return props.filter.levels.length === 0 || props.filter.levels.includes(level);
}

/** Same rule for streams: an empty selection means every stream. */
function streamActive(stream: LogStream): boolean {
  return props.filter.streams.length === 0 || props.filter.streams.includes(stream);
}

function toggle(level: LogLevel): void {
  emit("update:filter", toggleLevel(props.filter, level));
}

function toggleStreamChip(stream: LogStream): void {
  emit("update:filter", toggleStream(props.filter, stream));
}

function onKeyword(event: Event): void {
  emit("update:filter", withKeyword(props.filter, (event.target as HTMLInputElement).value));
}

function clearKeyword(): void {
  emit("update:filter", withKeyword(props.filter, ""));
}

function onExclude(event: Event): void {
  emit("update:filter", withExclude(props.filter, (event.target as HTMLInputElement).value));
}

function clearExclude(): void {
  emit("update:filter", withExclude(props.filter, ""));
}

function toggleRegex(): void {
  emit("update:filter", withUseRegex(props.filter, !regexOn.value));
}
</script>

<template>
  <div class="flex flex-wrap items-center gap-1.5 border-t border-border px-2 py-1">
    <div class="flex items-center gap-1" role="group" :aria-label="t('terminal.filterLevelAria')">
      <button
        v-for="level in LOG_LEVELS"
        :key="level"
        type="button"
        class="flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide transition-colors duration-150"
        :class="
          levelActive(level)
            ? 'border-border bg-surface text-text'
            : 'border-transparent text-text-disabled hover:text-text-muted'
        "
        :aria-pressed="levelActive(level)"
        :title="t('terminal.filterLevelTitle', { level })"
        @click="toggle(level)"
      >
        <span class="h-1.5 w-1.5 shrink-0 rounded-full" :class="LEVEL_DOT[level]" />
        {{ level }}
      </button>
    </div>

    <div
      class="flex items-center gap-1 border-l border-border pl-1.5"
      role="group"
      :aria-label="t('terminal.filterStreamAria')"
    >
      <button
        v-for="stream in LOG_STREAMS"
        :key="stream"
        type="button"
        class="rounded border px-1.5 py-0.5 font-mono text-[10px] transition-colors duration-150"
        :class="
          streamActive(stream)
            ? 'border-border bg-surface text-text'
            : 'border-transparent text-text-disabled hover:text-text-muted'
        "
        :aria-pressed="streamActive(stream)"
        :title="t('terminal.filterStreamTitle', { stream })"
        @click="toggleStreamChip(stream)"
      >
        {{ STREAM_LABEL[stream] }}
      </button>
    </div>

    <label
      class="flex min-w-0 items-center gap-1 rounded border bg-surface px-1.5 py-0.5"
      :class="keywordError !== null ? 'border-destructive' : 'border-border'"
      :title="keywordError ?? t('terminal.filterAria')"
    >
      <Search :size="12" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <input
        :value="filter.keyword"
        type="search"
        :placeholder="t('terminal.filterPlaceholder')"
        :aria-label="t('terminal.filterAria')"
        class="w-32 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
        @input="onKeyword"
      />
      <button
        type="button"
        class="shrink-0 rounded border px-0.5 font-mono text-[11px] transition-colors duration-150"
        :class="
          keywordError !== null
            ? 'border-destructive text-destructive'
            : regexOn
              ? 'border-transparent bg-surface-raised text-accent'
              : 'border-transparent text-text-muted hover:text-text'
        "
        :aria-pressed="regexOn"
        :title="keywordError ?? t('terminal.regexTitle')"
        :aria-label="t('terminal.regexAria')"
        @click="toggleRegex"
      >
        .*
      </button>
      <button
        v-if="filter.keyword !== ''"
        type="button"
        class="shrink-0 text-text-muted transition-colors duration-150 hover:text-text"
        :aria-label="t('terminal.clearKeywordAria')"
        @click="clearKeyword"
      >
        <X :size="11" :stroke-width="1.5" />
      </button>
    </label>

    <label
      class="flex min-w-0 items-center gap-1 rounded border bg-surface px-1.5 py-0.5"
      :class="excludeError !== null ? 'border-destructive' : 'border-border'"
      :title="excludeError ?? t('terminal.excludeAria')"
    >
      <Ban :size="12" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <input
        :value="filter.exclude ?? ''"
        type="search"
        :placeholder="t('terminal.excludePlaceholder')"
        :aria-label="t('terminal.excludeAria')"
        class="w-24 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-muted"
        @input="onExclude"
      />
      <button
        v-if="(filter.exclude ?? '') !== ''"
        type="button"
        class="shrink-0 text-text-muted transition-colors duration-150 hover:text-text"
        :aria-label="t('terminal.clearExcludeAria')"
        @click="clearExclude"
      >
        <X :size="11" :stroke-width="1.5" />
      </button>
    </label>

    <span
      class="font-mono text-[10.5px]"
      :class="filtering ? 'text-accent' : 'text-text-muted'"
      :title="filtering ? t('terminal.countFiltered') : t('terminal.countAll')"
    >
      {{ visibleCount }}/{{ totalCount }}
    </span>

    <div class="ml-auto flex items-center gap-1">
      <button
        type="button"
        class="flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10.5px] transition-colors duration-150 disabled:text-text-disabled"
        :class="canExport ? 'text-text-muted hover:text-text' : 'text-text-disabled'"
        :disabled="!canExport"
        :title="canExport ? t('terminal.exportTitle') : t('terminal.exportBlockedTitle')"
        @click="emit('export')"
      >
        <Download :size="12" :stroke-width="1.5" />
        {{ t("terminal.export") }}
      </button>
      <button
        type="button"
        class="flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10.5px] transition-colors duration-150"
        :class="follow ? 'bg-surface text-text' : 'text-text-muted hover:text-text'"
        :aria-pressed="follow"
        :title="t('terminal.followTitle')"
        @click="emit('update:follow', !follow)"
      >
        <ArrowDownToLine :size="12" :stroke-width="1.5" />
        {{ t("terminal.follow") }}
      </button>
      <button
        type="button"
        class="flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10.5px] text-text-muted transition-colors duration-150 hover:text-text disabled:text-text-disabled"
        :disabled="visibleCount === 0"
        :title="t('terminal.copyTitle')"
        @click="emit('copy')"
      >
        <Copy :size="12" :stroke-width="1.5" />
        {{ t("terminal.copy") }}
      </button>
      <button
        type="button"
        class="flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10.5px] text-text-muted transition-colors duration-150 hover:text-text disabled:text-text-disabled"
        :disabled="!canClear"
        :title="t('terminal.clearTitle')"
        @click="emit('clear')"
      >
        <Eraser :size="12" :stroke-width="1.5" />
        {{ t("terminal.clear") }}
      </button>
    </div>
  </div>
</template>
