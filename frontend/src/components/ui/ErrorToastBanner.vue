<script setup lang="ts">
/**
 * Global error banner: the shell's own failures, with the recovery the backend
 * already classified.
 *
 * A store action that fails writes to its region (the terminal, the pre-flight
 * dialog); some failures have no region to land in — a handshake that never
 * resolved, a settings file that could not be read. Those surface here, once,
 * over whatever the user is looking at, and the button dispatches the same
 * `RecoveryAction` the terminal bar uses, so there is one recovery path and not
 * a second one for toasts.
 *
 * Dismissal lives in `stores/alert.ts` and is keyed on the error object: the
 * next failure raises the banner again.
 */

import { computed } from "vue";
import { CircleAlert, Loader2, X } from "@lucide/vue";
import { dismissAlert, globalAlert } from "../../stores/alert";
import { t, type MessageKey } from "../../stores/locale";
import { recoveryMessage, recoveryPending, runRecovery } from "../../stores/recovery";

const alert = computed(() => globalAlert.value);
const error = computed(() => alert.value?.error ?? null);
const source = computed(() => alert.value?.source ?? null);
const recovery = computed(() => error.value?.recovery ?? null);
const pending = computed(() => recoveryPending.value);
const outcome = computed(() => recoveryMessage.value);

const SOURCE_LABEL_KEYS: Record<"boot" | "device" | "toolchain" | "settings", MessageKey> = {
  boot: "toast.source.boot",
  device: "toast.source.device",
  toolchain: "toast.source.toolchain",
  settings: "toast.source.settings"
};

async function recover(): Promise<void> {
  const action = recovery.value;
  if (action === null) {
    return;
  }

  await runRecovery(action);
}
</script>

<template>
  <div
    v-if="alert !== null && error !== null && source !== null"
    class="pointer-events-none fixed inset-x-0 bottom-3 z-40 flex justify-center px-4"
  >
    <section
      role="alert"
      aria-live="assertive"
      :aria-label="t('toast.aria')"
      class="pointer-events-auto flex w-full max-w-[640px] items-start gap-2 rounded-lg border border-destructive bg-surface-raised px-3 py-2"
    >
      <CircleAlert :size="15" :stroke-width="1.5" class="mt-0.5 shrink-0 text-destructive" />

      <div class="min-w-0 flex-1">
        <p class="flex items-baseline gap-2">
          <span class="shrink-0 font-mono text-[10px] uppercase tracking-wide text-destructive">
            {{ t(SOURCE_LABEL_KEYS[source]) }}
          </span>
          <span class="shrink-0 font-mono text-[10px] text-text-disabled">
            {{ error.code }}
          </span>
          <span class="truncate text-[11.5px] text-text">{{ error.message }}</span>
        </p>

        <p
          v-if="error.detail !== null"
          class="line-clamp-2 font-mono text-[10px] leading-relaxed text-text-muted"
          :title="error.detail"
        >
          {{ error.detail }}
        </p>

        <p v-if="outcome !== null" class="font-mono text-[10px] text-text-muted">
          {{ outcome }}
        </p>
      </div>

      <button
        v-if="recovery !== null"
        type="button"
        class="flex shrink-0 items-center gap-1.5 rounded border border-border bg-surface px-2 py-1 text-[10.5px] text-text transition-colors duration-150 hover:bg-surface-active disabled:text-text-disabled"
        :disabled="pending"
        :title="recovery.label"
        @click="recover"
      >
        <Loader2 v-if="pending" :size="12" :stroke-width="1.5" class="animate-spin" />
        {{ recovery.label }}
      </button>

      <button
        type="button"
        class="shrink-0 rounded p-0.5 text-text-muted transition-colors duration-150 hover:text-text"
        :aria-label="t('toast.dismissAria')"
        :title="t('common.dismiss')"
        @click="dismissAlert()"
      >
        <X :size="12" :stroke-width="1.5" />
      </button>
    </section>
  </div>
</template>
