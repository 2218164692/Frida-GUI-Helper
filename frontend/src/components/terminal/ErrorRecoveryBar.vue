<script setup lang="ts">
/**
 * Recovery bar: the newest diagnosis, its cause, and one click to act on it.
 *
 * The Rust classifier already decided what is wrong and what could fix it
 * (`DiagnosticFinding`), so this bar never re-derives a cause from log text. The
 * button dispatches through `stores/recovery.ts`, which registers the handlers
 * with `lib/errors.ts` — a kind the workbench cannot honour is reported as
 * unavailable rather than silently doing nothing.
 *
 * Dismissal is local: it hides the bar for the finding it was showing, and the
 * next finding brings it back.
 */

import { computed, ref, watch } from "vue";
import { CircleAlert, Loader2, X } from "@lucide/vue";
import type { DiagnosticFinding } from "../../ipc/types";
import { t } from "../../stores/locale";
import {
  clearRecoveryOutcome,
  recoveryMessage,
  recoveryPending,
  runRecovery
} from "../../stores/recovery";

const props = defineProps<{ finding: DiagnosticFinding | null }>();

const dismissed = ref(false);

/** A new diagnosis is news again, even if the last one was dismissed. */
watch(
  () => props.finding,
  () => {
    dismissed.value = false;
    clearRecoveryOutcome();
  }
);

const visible = computed(() => props.finding !== null && !dismissed.value);
const pending = computed(() => recoveryPending.value);
const message = computed(() => recoveryMessage.value);

async function recover(): Promise<void> {
  const action = props.finding?.recovery;
  if (action === undefined) {
    return;
  }

  await runRecovery(action);
}

function dismiss(): void {
  dismissed.value = true;
  clearRecoveryOutcome();
}
</script>

<template>
  <section
    v-if="visible && finding !== null"
    class="flex shrink-0 items-start gap-2 border-t border-border bg-warning-surface px-2 py-1.5"
    aria-live="polite"
    :aria-label="t('recovery.aria')"
  >
    <CircleAlert :size="14" :stroke-width="1.5" class="mt-0.5 shrink-0 text-warning" />

    <div class="min-w-0 flex-1">
      <p class="flex items-baseline gap-2">
        <span class="shrink-0 font-mono text-[10px] uppercase tracking-wide text-warning">
          {{ finding.code }}
        </span>
        <span class="truncate text-[11.5px] text-text">{{ finding.title }}</span>
      </p>
      <p class="text-[10.5px] leading-relaxed text-text-muted">
        {{ finding.reason }}
        <span class="text-text-disabled">·</span>
        {{ finding.action }}
      </p>
      <p v-if="message !== null" class="font-mono text-[10px] text-text-muted">
        {{ message }}
      </p>
    </div>

    <button
      type="button"
      class="flex shrink-0 items-center gap-1.5 rounded border border-border bg-surface-raised px-2 py-1 text-[10.5px] text-text transition-colors duration-150 hover:bg-surface-active disabled:text-text-disabled"
      :disabled="pending"
      :title="finding.recoverable ? finding.action : t('recovery.manualReview')"
      @click="recover"
    >
      <Loader2 v-if="pending" :size="12" :stroke-width="1.5" class="animate-spin" />
      {{ finding.recovery.label }}
    </button>

    <button
      type="button"
      class="shrink-0 rounded p-0.5 text-text-muted transition-colors duration-150 hover:text-text"
      :aria-label="t('recovery.dismissAria')"
      :title="t('common.dismiss')"
      @click="dismiss"
    >
      <X :size="12" :stroke-width="1.5" />
    </button>
  </section>
</template>
