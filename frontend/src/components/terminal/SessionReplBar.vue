<script setup lang="ts">
/**
 * The live-script console: `rpc.exports` chips, an Eval/RPC input, and history.
 *
 * It only exists on the Python bridge runner: the CLI runner owns a child
 * process, not a live script object, so there is nothing to call. The grammar of
 * a typed line lives in `domain/repl-input.ts` and the answer strip is its own
 * component, so this file owns only the DOM and the store calls.
 */

import { computed, nextTick, onMounted, ref, watch } from "vue";
import { Loader2, Play, RefreshCw } from "@lucide/vue";
import type { SessionInfo } from "../../ipc/types";
import {
  formatReplValue,
  parseReplCommand,
  recallReplHistory,
  type ReplMode,
  type ReplOutcome
} from "../../domain/repl-input";
import { normalizeError } from "../../lib/errors";
import { t } from "../../stores/locale";
import { callSessionRpc, evalSessionCode, fetchSessionRpcExports } from "../../stores/sessions";
import SessionReplResult from "./SessionReplResult.vue";

const props = defineProps<{ session: SessionInfo | null }>();

/** Entries the ↑/↓ keys walk; a console is a scratch space, not a transcript. */
const MAX_HISTORY = 50;

const MODES: readonly ReplMode[] = ["eval", "rpc"];

const mode = ref<ReplMode>("eval");
const input = ref("");
const field = ref<HTMLInputElement | null>(null);
const exportsList = ref<string[]>([]);
const loadingExports = ref(false);
const running = ref(false);
const outcome = ref<ReplOutcome | null>(null);
const history = ref<string[]>([]);
const cursor = ref<number | null>(null);

const visible = computed(() => props.session !== null && props.session.state === "running");
const bridge = computed(() => props.session?.runner === "bridge");
const sessionId = computed(() => props.session?.sessionId ?? null);
const placeholder = computed(() =>
  mode.value === "rpc"
    ? t("terminal.replRpcHint", { method: "method" })
    : t("terminal.replPlaceholder", { mode: t("terminal.replEval") })
);

async function loadExports(): Promise<void> {
  const id = sessionId.value;
  if (id === null) return;

  loadingExports.value = true;
  try {
    exportsList.value = await fetchSessionRpcExports(id);
  } finally {
    loadingExports.value = false;
  }
}

/** Fills the field with a ready-to-edit call and focuses it; nothing runs yet. */
async function prefill(method: string): Promise<void> {
  input.value = `rpc.${method}()`;
  await nextTick();
  field.value?.focus();
}

async function run(): Promise<void> {
  const id = sessionId.value;
  const text = input.value.trim();
  if (id === null || text === "" || running.value) {
    return;
  }

  history.value = [...history.value, text].slice(-MAX_HISTORY);
  cursor.value = null;
  running.value = true;

  try {
    const command = parseReplCommand(text, mode.value);
    if (command.kind === "invalid") {
      outcome.value = { kind: "error", text: t("terminal.replBadArgs") };
      return;
    }

    const answer =
      command.kind === "call"
        ? await callSessionRpc(id, command.method, command.args)
        : await evalSessionCode(id, command.code);

    outcome.value = answer.ok
      ? { kind: "value", text: formatReplValue(answer.value) }
      : { kind: "error", text: answer.error };
  } catch (error) {
    outcome.value = { kind: "error", text: normalizeError(error).message };
  } finally {
    running.value = false;
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === "Enter") {
    event.preventDefault();
    void run();
    return;
  }

  if (event.key !== "ArrowUp" && event.key !== "ArrowDown") {
    return;
  }

  const step = recallReplHistory(history.value, cursor.value, event.key === "ArrowUp" ? -1 : 1);
  if (step !== null) {
    event.preventDefault();
    cursor.value = step.cursor;
    input.value = step.input;
  }
}

onMounted(() => {
  if (visible.value && bridge.value) {
    void loadExports();
  }
});

watch(sessionId, () => {
  exportsList.value = [];
  outcome.value = null;
  history.value = [];
  cursor.value = null;
  if (visible.value && bridge.value) {
    void loadExports();
  }
});
</script>

<template>
  <div v-if="visible" class="shrink-0 border-t border-border bg-terminal-background px-2 py-1">
    <p v-if="!bridge" class="font-mono text-[10.5px] text-text-muted">
      {{ t("terminal.replBridgeOnly") }}
    </p>

    <template v-else>
      <div class="flex flex-wrap items-center gap-1">
        <div
          class="flex items-center rounded border border-border bg-surface p-0.5"
          role="group"
          :aria-label="t('terminal.replModeAria')"
        >
          <button
            v-for="option in MODES"
            :key="option"
            type="button"
            class="rounded px-1.5 py-0.5 font-mono text-[10px] transition-colors duration-150"
            :class="
              mode === option ? 'bg-surface-raised text-text' : 'text-text-muted hover:text-text'
            "
            :aria-pressed="mode === option"
            @click="mode = option"
          >
            {{ option === "eval" ? t("terminal.replEval") : t("terminal.replRpc") }}
          </button>
        </div>

        <span class="font-mono text-[10px] text-text-disabled">rpc.exports</span>
        <button
          v-for="name in exportsList"
          :key="name"
          type="button"
          class="rounded border border-border px-1 py-0.5 font-mono text-[10px] text-text-muted transition-colors duration-150 hover:text-accent"
          :title="t('terminal.replExportsAria')"
          @click="prefill(name)"
        >
          {{ name }}()
        </button>
        <button
          type="button"
          class="flex h-5 w-5 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          :title="t('terminal.replRefreshTitle')"
          :aria-label="t('terminal.replRefreshTitle')"
          :aria-busy="loadingExports"
          @click="loadExports()"
        >
          <Loader2 v-if="loadingExports" :size="11" :stroke-width="1.5" class="animate-spin" />
          <RefreshCw v-else :size="11" :stroke-width="1.5" />
        </button>
      </div>

      <div class="mt-1 flex items-center gap-1.5">
        <input
          ref="field"
          v-model="input"
          type="text"
          spellcheck="false"
          :placeholder="placeholder"
          :aria-label="placeholder"
          class="h-6 min-w-0 flex-1 rounded border border-border bg-surface px-1.5 font-mono text-[11px] text-text outline-none placeholder:text-text-disabled focus-visible:border-accent"
          @keydown="onKeydown"
        />
        <button
          type="button"
          class="flex items-center gap-1 rounded border border-border px-2 py-0.5 font-mono text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
          :disabled="running || input.trim() === ''"
          @click="run()"
        >
          <Loader2 v-if="running" :size="11" :stroke-width="1.5" class="animate-spin" />
          <Play v-else :size="11" :stroke-width="1.5" />
          {{ running ? t("terminal.replRunning") : t("terminal.replRun") }}
        </button>
      </div>

      <SessionReplResult :outcome="outcome" @clear="outcome = null" />
    </template>
  </div>
</template>
