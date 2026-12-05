<script setup lang="ts">
/**
 * Connection panel: USB through `adb` (`-D`) or a remote `frida-server` (`-H`).
 *
 * v1.0.9 assumed a cable. A remote endpoint is the same product with a different
 * address: a server on another port, a renamed binary, or an `adb`-forwarded one.
 * The saved block lives in `settings.json` and every command resolves it
 * (`ConnectionSettings::resolve`), so this panel writes it once instead of
 * threading a host through every call.
 *
 * Two rules matter here:
 *
 * - **The save is explicit.** Nothing applies on blur; the toggle selects what
 *   the form describes, and Save sends one whole block, because half an endpoint
 *   would be an address the user never typed.
 * - **A saved connection is visible immediately.** The sidebar's server strip and
 *   the process list are re-read after the write, so a remote endpoint does not
 *   appear to do nothing until the next manual refresh.
 */

import { computed, ref, watch, type Component } from "vue";
import { Eye, EyeOff, Link2, Loader2, Save, Usb } from "@lucide/vue";
import type { ConnectionMode } from "../../ipc/types";
import { refreshProcesses, refreshServerStatus } from "../../stores/device";
import { t, type MessageKey } from "../../stores/locale";
import { updateSettings, workspaceConnection } from "../../stores/workspace";

interface ModeChoice {
  id: ConnectionMode;
  labelKey: MessageKey;
  icon: Component;
}

const MODES: readonly ModeChoice[] = [
  { id: "usb", labelKey: "settings.connection.modeUsb", icon: Usb },
  { id: "remote", labelKey: "settings.connection.modeRemote", icon: Link2 }
];

const mode = ref<ConnectionMode>(workspaceConnection.value.mode);
const remoteHost = ref(workspaceConnection.value.remoteHost);
const token = ref(workspaceConnection.value.token);
const tokenVisible = ref(false);
const saving = ref(false);
const saved = ref(false);
const error = ref<string | null>(null);

/** Set by the first edit, so a hydration that lands afterwards cannot clobber it. */
let touched = false;

watch(
  workspaceConnection,
  () => {
    if (!touched) {
      mode.value = workspaceConnection.value.mode;
      remoteHost.value = workspaceConnection.value.remoteHost;
      token.value = workspaceConnection.value.token;
    }
  },
  { deep: true }
);

const remote = computed(() => mode.value === "remote");
const canSave = computed(() => !saving.value && (!remote.value || remoteHost.value.trim() !== ""));
const tokenToggleLabel = computed(() =>
  tokenVisible.value ? t("settings.connection.hideToken") : t("settings.connection.showToken")
);
const savedMode = computed(() =>
  workspaceConnection.value.mode === "remote"
    ? t("settings.connection.remoteSaved")
    : t("settings.connection.usbSaved")
);

function chooseMode(next: ConnectionMode): void {
  touched = true;
  mode.value = next;
  saved.value = false;
  error.value = null;
}

function onHost(event: Event): void {
  touched = true;
  remoteHost.value = (event.target as HTMLInputElement).value;
  saved.value = false;
}

function onToken(event: Event): void {
  touched = true;
  token.value = (event.target as HTMLInputElement).value;
  saved.value = false;
}

async function save(): Promise<void> {
  saving.value = true;
  saved.value = false;
  error.value = null;

  try {
    const outcome = await updateSettings({
      connection: { mode: mode.value, remoteHost: remoteHost.value, token: token.value }
    });

    if (outcome.status === "saved") {
      saved.value = true;
      // The sidebar and the target list read these two stores, so a saved
      // endpoint shows up without a second click.
      void refreshServerStatus();
      void refreshProcesses();
    } else {
      error.value = outcome.error.message;
    }
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <section class="space-y-2.5">
    <div class="flex items-center gap-2">
      <Link2 :size="14" :stroke-width="1.5" class="shrink-0 text-accent" />
      <h3 class="text-[12.5px] font-medium">{{ t("settings.connection.heading") }}</h3>
    </div>

    <p class="text-[11.5px] leading-relaxed text-text-muted">
      {{ t("settings.connection.desc") }}
    </p>

    <div class="flex items-center gap-1" role="group" :aria-label="t('settings.connection.modeAria')">
      <button
        v-for="choice in MODES"
        :key="choice.id"
        type="button"
        class="flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11.5px] transition-colors duration-150"
        :class="
          mode === choice.id
            ? 'border-accent bg-accent-surface text-accent'
            : 'border-border text-text-muted hover:bg-surface hover:text-text'
        "
        :aria-pressed="mode === choice.id"
        @click="chooseMode(choice.id)"
      >
        <component :is="choice.icon" :size="12" :stroke-width="1.5" />
        {{ t(choice.labelKey) }}
      </button>
    </div>

    <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
      <label class="flex flex-col gap-1">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.connection.host") }}
        </span>
        <input
          :value="remoteHost"
          type="text"
          spellcheck="false"
          autocomplete="off"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent disabled:text-text-disabled"
          :disabled="!remote"
          :placeholder="t('settings.connection.hostPlaceholder')"
          @input="onHost"
        />
      </label>

      <label class="flex flex-col gap-1">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.connection.token") }}
        </span>
        <span class="flex items-center gap-1">
          <input
            :value="token"
            :type="tokenVisible ? 'text' : 'password'"
            spellcheck="false"
            autocomplete="off"
            class="h-7 min-w-0 flex-1 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent disabled:text-text-disabled"
            :disabled="!remote"
            :placeholder="t('settings.connection.tokenPlaceholder')"
            @input="onToken"
          />
          <button
            type="button"
            class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
            :disabled="!remote"
            :aria-label="tokenToggleLabel"
            :title="tokenToggleLabel"
            @click="tokenVisible = !tokenVisible"
          >
            <EyeOff v-if="tokenVisible" :size="12" :stroke-width="1.5" />
            <Eye v-else :size="12" :stroke-width="1.5" />
          </button>
        </span>
      </label>
    </div>

    <p class="text-[11px] leading-relaxed text-text-muted">{{ t("settings.connection.hint") }}</p>

    <div class="flex flex-wrap items-center gap-2">
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
        :disabled="!canSave"
        @click="save()"
      >
        <Loader2 v-if="saving" :size="12" :stroke-width="1.5" class="animate-spin" />
        <Save v-else :size="12" :stroke-width="1.5" />
        {{ t("settings.connection.save") }}
      </button>

      <p v-if="saved" class="font-mono text-[10.5px] text-success">
        {{ t("settings.connection.saved", { mode: savedMode }) }}
      </p>
    </div>

    <p
      v-if="error !== null"
      class="rounded-md border border-destructive bg-destructive-surface px-2.5 py-1.5 text-[11.5px] text-destructive"
    >
      {{ t("settings.connection.failed") }} — {{ error }}
    </p>
  </section>
</template>
