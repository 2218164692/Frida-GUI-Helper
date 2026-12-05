<script setup lang="ts">
/**
 * Connection panel: USB through `adb` (`-D`), a remote `frida-server` (`-H`), or a
 * `frida-gadget` endpoint embedded in the app itself.
 *
 * v1.0.9 assumed a cable. A remote endpoint is the same product with a different
 * address: a server on another port, a renamed binary, or an `adb`-forwarded one.
 * A Gadget is that idea taken one step further — the endpoint lives inside the
 * app, so there is no `adb`, no root, and no `frida-server` binary, which is the
 * only option a non-root Android app or a sideloaded iOS IPA offers.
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
 *   both target lists are re-read after the write, so an endpoint does not appear
 *   to do nothing until the next manual refresh.
 *
 * Gadget mode is attach-only, so the panel offers the one target it can inject
 * into (`Gadget`) as a button rather than making the user type a magic name.
 */

import { computed, ref, watch, type Component } from "vue";
import { Cpu, Eye, EyeOff, Link2, Loader2, Save, Usb } from "@lucide/vue";
import type { ConnectionMode } from "../../ipc/types";
import { refreshApps, refreshProcesses, refreshServerStatus } from "../../stores/device";
import { t, type MessageKey } from "../../stores/locale";
import { applyGadgetTarget } from "../../stores/run";
import { updateSettings, workspaceConnection } from "../../stores/workspace";

interface ModeChoice {
  id: ConnectionMode;
  labelKey: MessageKey;
  icon: Component;
}

const MODES: readonly ModeChoice[] = [
  { id: "usb", labelKey: "settings.connection.modeUsb", icon: Usb },
  { id: "remote", labelKey: "settings.connection.modeRemote", icon: Link2 },
  { id: "gadget", labelKey: "settings.connection.modeGadget", icon: Cpu }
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

/** True for both networked modes: an endpoint field is meaningful in each. */
const networked = computed(() => mode.value !== "usb");
const gadget = computed(() => mode.value === "gadget");
const canSave = computed(
  () => !saving.value && !(mode.value === "remote" && remoteHost.value.trim() === "")
);
const hostPlaceholder = computed(() =>
  gadget.value
    ? t("settings.connection.gadgetHostPlaceholder")
    : t("settings.connection.hostPlaceholder")
);
const tokenToggleLabel = computed(() =>
  tokenVisible.value ? t("settings.connection.hideToken") : t("settings.connection.showToken")
);
const savedMode = computed(() => {
  const keys: Record<ConnectionMode, MessageKey> = {
    usb: "settings.connection.usbSaved",
    remote: "settings.connection.remoteSaved",
    gadget: "settings.connection.gadgetSaved"
  };
  return t(keys[workspaceConnection.value.mode]);
});

function chooseMode(next: ConnectionMode): void {
  touched = true;
  mode.value = next;
  saved.value = false;
  error.value = null;
}

function useGadgetTarget(): void {
  applyGadgetTarget();
  saved.value = false;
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
      // The sidebar and the two target lists read these stores, so a saved
      // endpoint shows up without a second click. `device_apps` answers for a
      // remote endpoint and a Gadget too, hence the app list is refreshed here.
      void refreshServerStatus();
      void refreshProcesses();
      void refreshApps();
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
          :disabled="!networked"
          :placeholder="hostPlaceholder"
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
            :disabled="!networked"
            :placeholder="t('settings.connection.tokenPlaceholder')"
            @input="onToken"
          />
          <button
            type="button"
            class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
            :disabled="!networked"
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

    <div
      v-if="gadget"
      class="space-y-1.5 rounded-md border border-border bg-surface px-2.5 py-1.5"
    >
      <p class="text-[11px] leading-relaxed text-text-muted">
        {{ t("settings.connection.gadgetHint") }}
      </p>
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2 py-0.5 text-[11px] transition-colors duration-150 hover:bg-surface-hover hover:text-text"
        :title="t('settings.connection.useGadgetTargetTitle')"
        @click="useGadgetTarget()"
      >
        <Cpu :size="11" :stroke-width="1.5" />
        {{ t("settings.connection.useGadgetTarget") }}
      </button>
    </div>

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
