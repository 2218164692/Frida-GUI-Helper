<script setup lang="ts">
/**
 * Remote badge: the endpoint the workbench is talking to, and its refresh.
 *
 * A remote connection has no USB device, so the device switcher has nothing to
 * select and its actions stay disabled — correctly, because there is no device to
 * start a server on. What the user still needs is the address and its state, so
 * this badge names both and re-probes them without requiring a selection.
 *
 * Every fact comes from the device store, which reads `frida-ps -H <host>` in
 * remote mode; the badge never calls a command itself.
 */

import { computed } from "vue";
import { Loader2, RefreshCw, Wifi } from "@lucide/vue";
import {
  deviceBusy,
  deviceServer,
  refreshProcesses,
  refreshServerStatus
} from "../../stores/device";
import { t } from "../../stores/locale";
import { isRemoteConnection, remoteHostLabel } from "../../stores/workspace";

defineProps<{ collapsed?: boolean }>();

/** The dot: nothing known, running and matched, or a state that needs a look. */
const tone = computed(() => {
  const status = deviceServer.value;
  if (status === null) {
    return "bg-text-disabled";
  }
  if (status.state === "running") {
    return status.versionMatch ? "bg-success" : "bg-warning";
  }

  return status.state === "stopped" ? "bg-warning" : "bg-text-disabled";
});

async function refresh(): Promise<void> {
  await refreshServerStatus();
  await refreshProcesses();
}
</script>

<template>
  <div v-if="isRemoteConnection && collapsed" class="mt-2 flex shrink-0 justify-center px-1.5">
    <button
      type="button"
      class="flex h-8 w-8 items-center justify-center rounded-md border border-border bg-surface text-accent transition-colors duration-150 hover:bg-surface-hover disabled:text-text-disabled"
      :disabled="deviceBusy"
      :title="t('settings.connection.badgeTitle', { host: remoteHostLabel })"
      :aria-label="t('settings.connection.refreshAria')"
      @click="refresh()"
    >
      <Loader2 v-if="deviceBusy" :size="14" :stroke-width="1.5" class="animate-spin" />
      <Wifi v-else :size="14" :stroke-width="1.5" />
    </button>
  </div>

  <div v-else-if="isRemoteConnection" class="shrink-0 px-2.5 pt-2">
    <div class="flex items-center gap-1.5 rounded-md border border-border bg-surface px-2 py-1">
      <span class="h-1.5 w-1.5 shrink-0 rounded-full" :class="tone" />
      <Wifi :size="11" :stroke-width="1.5" class="shrink-0 text-accent" />
      <span class="min-w-0 flex-1 truncate font-mono text-[10px]">
        {{ t("settings.connection.badge") }} · {{ remoteHostLabel }}
      </span>
      <button
        type="button"
        class="flex h-5 w-5 shrink-0 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text disabled:text-text-disabled"
        :disabled="deviceBusy"
        :title="t('settings.connection.badgeTitle', { host: remoteHostLabel })"
        :aria-label="t('settings.connection.refreshAria')"
        @click="refresh()"
      >
        <Loader2 v-if="deviceBusy" :size="11" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw v-else :size="11" :stroke-width="1.5" />
      </button>
    </div>
  </div>
</template>
