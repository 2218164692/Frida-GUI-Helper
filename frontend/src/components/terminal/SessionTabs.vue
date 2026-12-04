<script setup lang="ts">
/**
 * Session tabs: the System tab, then one tab per live and recent session.
 *
 * Presentational on purpose. A tab reports what the user wants — select, stop,
 * re-inject, remove — and the drawer, which owns the region, turns that into a
 * store action. That keeps every rule about a session in `stores/sessions.ts`
 * and every rule about layout in one place.
 *
 * The System tab is the `null` selection: "no session" is the application log,
 * so the tab strip needs no separate boolean.
 */

import { SquareTerminal, RotateCw, Square, X } from "@lucide/vue";
import type { SessionInfo } from "../../ipc/types";
import {
  sessionIsFinished,
  sessionIsLive,
  sessionOutcome,
  sessionTitle
} from "../../domain/session-summary";
import { t } from "../../stores/locale";

defineProps<{
  sessions: readonly SessionInfo[];
  activeId: string | null;
}>();

const emit = defineEmits<{
  select: [sessionId: string | null];
  stop: [sessionId: string];
  restart: [sessionId: string];
  remove: [sessionId: string];
}>();

/** Green while the process lives, red when it failed, grey once it ended. */
function stateDot(session: SessionInfo): string {
  if (session.state === "failed") {
    return "bg-destructive";
  }

  if (sessionIsLive(session)) {
    return "bg-success";
  }

  return "bg-text-muted";
}

/** Reveal the row's actions on the active tab and on hover. */
function actionVisibility(active: boolean): string {
  return active
    ? "opacity-100"
    : "opacity-0 group-hover:opacity-100 group-focus-within:opacity-100";
}
</script>

<template>
  <div
    class="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto"
    role="tablist"
    :aria-label="t('terminal.tabsAria')"
  >
    <button
      type="button"
      role="tab"
      class="flex shrink-0 items-center gap-1.5 rounded px-2 py-1 text-[11.5px] transition-colors duration-150"
      :class="
        activeId === null
          ? 'bg-surface text-text'
          : 'text-text-muted hover:bg-surface hover:text-text'
      "
      :aria-selected="activeId === null"
      :title="t('terminal.systemTabTitle')"
      @click="emit('select', null)"
    >
      <SquareTerminal :size="13" :stroke-width="1.5" class="shrink-0" />
      {{ t("terminal.systemTab") }}
    </button>

    <div
      v-for="session in sessions"
      :key="session.sessionId"
      role="tab"
      tabindex="0"
      class="group flex max-w-[260px] shrink-0 items-center gap-1.5 rounded px-2 py-1 font-mono text-[10.5px] transition-colors duration-150"
      :class="
        session.sessionId === activeId
          ? 'bg-surface text-text'
          : 'text-text-muted hover:bg-surface hover:text-text'
      "
      :aria-selected="session.sessionId === activeId"
      :title="sessionTitle(session)"
      @click="emit('select', session.sessionId)"
      @keydown.self.enter.prevent="emit('select', session.sessionId)"
      @keydown.self.space.prevent="emit('select', session.sessionId)"
    >
      <span class="h-1.5 w-1.5 shrink-0 rounded-full" :class="stateDot(session)" />
      <span class="truncate">{{ session.scriptName }}</span>
      <span class="shrink-0 text-[10px] text-text-muted">{{ sessionOutcome(session) }}</span>

      <span
        class="flex shrink-0 items-center gap-0.5 transition-opacity duration-150"
        :class="actionVisibility(session.sessionId === activeId)"
      >
        <button
          v-if="sessionIsLive(session)"
          type="button"
          class="rounded p-0.5 text-text-muted transition-colors duration-150 hover:text-destructive"
          :title="t('terminal.stopSession')"
          :aria-label="`${t('terminal.stopSession')} ${session.scriptName}`"
          @click.stop="emit('stop', session.sessionId)"
        >
          <Square :size="11" :stroke-width="1.5" />
        </button>
        <button
          v-if="sessionIsFinished(session)"
          type="button"
          class="rounded p-0.5 text-text-muted transition-colors duration-150 hover:text-text"
          :title="t('terminal.reinjectSession')"
          :aria-label="`${t('header.reinject')} ${session.scriptName}`"
          @click.stop="emit('restart', session.sessionId)"
        >
          <RotateCw :size="11" :stroke-width="1.5" />
        </button>
        <button
          v-if="sessionIsFinished(session)"
          type="button"
          class="rounded p-0.5 text-text-muted transition-colors duration-150 hover:text-text"
          :title="t('terminal.removeTab')"
          :aria-label="`${t('terminal.removeTab')} ${session.scriptName}`"
          @click.stop="emit('remove', session.sessionId)"
        >
          <X :size="11" :stroke-width="1.5" />
        </button>
      </span>
    </div>

    <p v-if="sessions.length === 0" class="shrink-0 px-1 font-mono text-[10.5px] text-text-muted">
      {{ t("terminal.noSessionYet") }}
    </p>
  </div>
</template>
