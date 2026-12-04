<script setup lang="ts">
/**
 * Actionable banner shown when an injection attempt was blocked because the
 * device or its `frida-server` is not ready.
 *
 * Offers a one-click fix (start/restart server or refresh devices) plus direct
 * access to the seven pre-flight checks, and disappears automatically once
 * `runFridaReady` turns true.
 */

import { computed } from "vue";
import { Loader2, Play, RefreshCw, RotateCw, ShieldAlert, ShieldCheck, X } from "@lucide/vue";
import { deviceBusy, refreshDevices, startServer } from "../../stores/device";
import { t } from "../../stores/locale";
import { clearRunGuard, runGuard } from "../../stores/run";
import { openPreflight } from "../../stores/workbench";

const guard = computed(() => runGuard.value);
const busy = computed(() => deviceBusy.value);

const message = computed(() => {
  const current = guard.value;
  if (current === null) {
    return "";
  }
  switch (current.kind) {
    case "no-device":
      return t("runGuard.noDevice");
    case "device-unauthorized":
      return t("runGuard.deviceUnauthorized");
    case "server-stopped":
      return t("runGuard.serverStopped");
    case "server-mismatch":
      return t("runGuard.serverMismatch", {
        server: current.serverVersion ?? "?",
        cli: current.cliVersion ?? "?"
      });
    case "server-unavailable":
      return t("runGuard.serverUnavailable");
  }
});

async function runPrimaryAction(): Promise<void> {
  const current = guard.value;
  if (current === null) {
    return;
  }

  if (current.kind === "no-device" || current.kind === "device-unauthorized") {
    await refreshDevices();
    return;
  }

  const started = await startServer({ forceRestart: current.kind === "server-mismatch" });
  if (started === null || started.state !== "running" || !started.versionMatch) {
    openPreflight();
  }
}
</script>

<template>
  <div
    v-if="guard !== null"
    role="alert"
    :aria-label="t('runGuard.aria')"
    class="flex shrink-0 flex-wrap items-center gap-2 border-b border-warning bg-warning-surface px-3 py-1.5 text-[11.5px] text-warning"
  >
    <ShieldAlert :size="14" :stroke-width="1.5" class="shrink-0" />
    <span class="min-w-0 flex-1 leading-snug">
      {{ message }}
    </span>

    <div class="flex shrink-0 items-center gap-1.5">
      <button
        type="button"
        class="flex items-center gap-1 rounded border border-warning bg-surface px-2 py-0.5 text-[11px] font-medium text-text transition-colors duration-150 hover:bg-surface-hover disabled:text-text-disabled"
        :disabled="busy"
        @click="runPrimaryAction()"
      >
        <Loader2 v-if="busy" :size="11" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw
          v-else-if="guard.kind === 'no-device' || guard.kind === 'device-unauthorized'"
          :size="11"
          :stroke-width="1.5"
        />
        <RotateCw v-else-if="guard.kind === 'server-mismatch'" :size="11" :stroke-width="1.5" />
        <Play v-else :size="11" :stroke-width="1.5" />
        {{
          guard.kind === "no-device" || guard.kind === "device-unauthorized"
            ? t("runGuard.actionRefreshDevices")
            : guard.kind === "server-mismatch"
              ? t("runGuard.actionRestartServer")
              : t("runGuard.actionStartServer")
        }}
      </button>

      <button
        type="button"
        class="flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5 text-[11px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
        @click="openPreflight()"
      >
        <ShieldCheck :size="11" :stroke-width="1.5" />
        {{ t("runGuard.actionOpenPreflight") }}
      </button>

      <button
        type="button"
        class="flex h-5 w-5 items-center justify-center rounded text-warning transition-colors duration-150 hover:bg-surface"
        :aria-label="t('runGuard.dismissAria')"
        :title="t('common.close')"
        @click="clearRunGuard()"
      >
        <X :size="12" :stroke-width="1.5" />
      </button>
    </div>
  </div>
</template>
