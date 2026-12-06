<script setup lang="ts">
/**
 * The console's last answer: a value in the text colour, a failure in the
 * destructive one, with copy and dismiss.
 *
 * It is its own component because a result is a small, self-contained surface
 * with two affordances, and the console around it already carries the mode, the
 * exports, and history. Copying is a real action here: an answer can be twenty
 * lines of JSON, and the interesting next step is usually to paste it somewhere.
 */

import { Copy, Trash2 } from "@lucide/vue";
import type { ReplOutcome } from "../../domain/repl-input";
import { t } from "../../stores/locale";

const props = defineProps<{ outcome: ReplOutcome | null }>();

const emit = defineEmits<{ clear: [] }>();

async function copy(): Promise<void> {
  if (props.outcome === null) {
    return;
  }

  try {
    await navigator.clipboard.writeText(props.outcome.text);
  } catch {
    // A clipboard without permission is not worth a banner; the text stays visible.
  }
}
</script>

<template>
  <div
    v-if="outcome !== null"
    class="mt-1 flex items-start gap-1.5 rounded border border-border bg-surface px-1.5 py-1"
  >
    <span class="shrink-0 font-mono text-[9.5px] uppercase tracking-wide text-text-muted">
      {{ outcome.kind === "error" ? t("terminal.replError") : t("terminal.replResult") }}
    </span>
    <pre
      class="max-h-24 min-w-0 flex-1 overflow-auto whitespace-pre-wrap break-all font-mono text-[10.5px] leading-[1.45]"
      :class="outcome.kind === 'error' ? 'text-destructive' : 'text-text'"
    >{{ outcome.text }}</pre>
    <button
      type="button"
      class="shrink-0 text-text-muted transition-colors duration-150 hover:text-text"
      :title="t('terminal.replCopyResult')"
      :aria-label="t('terminal.replCopyResult')"
      @click="copy()"
    >
      <Copy :size="11" :stroke-width="1.5" />
    </button>
    <button
      type="button"
      class="shrink-0 text-text-muted transition-colors duration-150 hover:text-text"
      :title="t('terminal.replClearResult')"
      :aria-label="t('terminal.replClearResult')"
      @click="emit('clear')"
    >
      <Trash2 :size="11" :stroke-width="1.5" />
    </button>
  </div>
</template>
