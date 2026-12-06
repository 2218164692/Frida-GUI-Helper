<script setup lang="ts">
/**
 * Logging settings: whether a session's output is also written to a file.
 *
 * The controls are a draft and Save is the only writer: a half-typed directory is
 * not a place to write logs. The draft is re-seeded whenever the persisted block
 * changes, so a refused save shows the values that actually survived.
 */

import { ref, watch } from "vue";
import { Check, Loader2, Save } from "@lucide/vue";
import type { LogSaveMode } from "../../ipc/types";
import { t, type MessageKey } from "../../stores/locale";
import {
  MAX_MAX_LOG_FILE_MB,
  MIN_MAX_LOG_FILE_MB,
  updateLoggingSettings,
  workspaceLogging
} from "../../stores/workspace";

const MODES: readonly { id: LogSaveMode; labelKey: MessageKey }[] = [
  { id: "off", labelKey: "settings.loggingOff" },
  { id: "app_dir", labelKey: "settings.loggingAppDir" },
  { id: "custom_dir", labelKey: "settings.loggingCustomDir" }
];

const mode = ref<LogSaveMode>("off");
const customDir = ref("");
const maxFileMb = ref(50);
const saving = ref(false);
const saved = ref(false);
const failed = ref(false);

/** Re-seeds the draft from the document: hydration, a save, or a refusal. */
function reseed(): void {
  const current = workspaceLogging.value;
  mode.value = current.mode;
  customDir.value = current.customDir;
  maxFileMb.value = current.maxFileMb;
}

watch(workspaceLogging, reseed, { immediate: true });

/** Any edit clears the last outcome, so a stale "saved" cannot describe it. */
function edit(): void {
  saved.value = false;
  failed.value = false;
}

function choose(next: LogSaveMode): void {
  mode.value = next;
  edit();
}

function onDir(event: Event): void {
  customDir.value = (event.target as HTMLInputElement).value;
  edit();
}

function onCap(event: Event): void {
  const parsed = Number.parseInt((event.target as HTMLInputElement).value, 10);
  if (Number.isInteger(parsed)) maxFileMb.value = parsed;
  edit();
}

async function save(): Promise<void> {
  saving.value = true;
  try {
    const kept = await updateLoggingSettings({
      mode: mode.value,
      customDir: customDir.value,
      maxFileMb: maxFileMb.value
    });

    saved.value = kept;
    failed.value = !kept;
    if (kept) reseed();
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <section class="space-y-2 border-t border-border pt-3">
    <h3 class="text-[12.5px] font-medium">{{ t("settings.logging") }}</h3>

    <div class="flex items-center gap-1.5" role="group" :aria-label="t('settings.loggingModeAria')">
      <button
        v-for="choice in MODES"
        :key="choice.id"
        type="button"
        class="rounded-md border px-2.5 py-1 text-[11.5px] transition-colors duration-150"
        :class="
          choice.id === mode
            ? 'border-accent bg-accent-surface text-accent'
            : 'border-border text-text-muted hover:bg-surface hover:text-text'
        "
        :aria-pressed="choice.id === mode"
        @click="choose(choice.id)"
      >
        {{ t(choice.labelKey) }}
      </button>
    </div>

    <p class="text-[11.5px] leading-relaxed text-text-muted">{{ t("settings.loggingHint") }}</p>
    <label v-if="mode === 'custom_dir'" class="flex flex-col gap-1">
      <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">{{
        t("settings.loggingDirLabel")
      }}</span>
      <input
        :value="customDir"
        type="text"
        spellcheck="false"
        :placeholder="t('settings.loggingDirPlaceholder')"
        class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
        @input="onDir"
      />
      <span class="font-mono text-[9.5px] text-text-muted">{{ t("settings.loggingDirHint") }}</span>
    </label>
    <label v-if="mode !== 'off'" class="flex items-center gap-2">
      <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">{{
        t("settings.loggingMaxLabel")
      }}</span>
      <input
        :value="maxFileMb"
        type="number"
        :min="MIN_MAX_LOG_FILE_MB"
        :max="MAX_MAX_LOG_FILE_MB"
        class="h-7 w-20 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none focus-visible:border-accent"
        @input="onCap"
      />
      <span class="text-[10px] text-text-muted">{{ t("settings.loggingMaxHint") }}</span>
    </label>

    <div class="flex items-center gap-2">
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
        :disabled="saving"
        @click="save()"
      >
        <Loader2 v-if="saving" :size="12" :stroke-width="1.5" class="animate-spin" />
        <Save v-else :size="12" :stroke-width="1.5" />
        {{ t("settings.loggingSave") }}
      </button>
      <span v-if="saved" class="flex items-center gap-1 font-mono text-[10px] text-success">
        <Check :size="11" :stroke-width="1.5" />
        {{ t("settings.loggingSaved") }}
      </span>
      <span v-else-if="failed" class="font-mono text-[10px] text-destructive">{{
        t("settings.loggingFailed")
      }}</span>
    </div>
  </section>
</template>
