<script setup lang="ts">
/**
 * Device switcher: the picker, the transport and authorization marker, the
 * root/ABI/server capsules, and the one-click server actions.
 *
 * Every fact comes from the device store; root and ABI come from the last
 * pre-flight report, which the sidebar refreshes once per selected device. The
 * component never probes a device itself.
 */

import { computed, ref, watch } from "vue";
import { ChevronDown, Loader2, Play, RefreshCw, RotateCw, Server, Smartphone, Square, Usb, Wifi } from "@lucide/vue";
import { abiCapsule, deviceDisplayName, deviceSubtitle, deviceTransport, isIosDevice, rootCapsule, serverCapsule, type StatusTone } from "../../domain/device";
import type { Device } from "../../ipc/types";
import { deviceBusy, deviceError, deviceListState, deviceSelected, deviceSelectedSerial, deviceServer, deviceServerRunning, refreshDevices, refreshServerStatus, selectDevice, startServer, stopServer } from "../../stores/device";
import { t } from "../../stores/locale";
import { ensurePreflight, preflightReport, preflightRunning, runPreflight } from "../../stores/preflight";
import { preflightContext } from "../../stores/run";
import { openPreflight, recordNote, toggleSidebar } from "../../stores/workbench";
import { isGadgetConnection, isRemoteConnection, remoteHostLabel } from "../../stores/workspace";

defineProps<{ collapsed: boolean }>();

const pickerOpen = ref(false);
const autoStartedSerials = new Set<string>();

const DOT: Record<StatusTone, string> = {
  success: "bg-success",
  warning: "bg-warning",
  destructive: "bg-destructive",
  muted: "bg-text-disabled"
};

const CAPSULE_TEXT: Record<StatusTone, string> = {
  success: "text-success",
  warning: "text-warning",
  destructive: "text-destructive",
  muted: "text-text-muted"
};

function localizedDeviceName(device: Device | null): string {
  if (device !== null) return deviceDisplayName(device);
  if (!isRemoteConnection.value) return t("device.none");
  const mode = t(isGadgetConnection.value ? "settings.connection.gadgetBadge" : "settings.connection.badge");
  return `${mode} · ${remoteHostLabel.value}`;
}

function localizedDeviceSubtitle(device: Device | null): string {
  if (device === null) {
    return isRemoteConnection.value
      ? t(isGadgetConnection.value ? "settings.connection.gadgetBadgeTitle" : "settings.connection.badgeTitle", { host: remoteHostLabel.value })
      : t("device.noneSubtitle");
  }
  return device.isAuthorized ? deviceSubtitle(device) : t("device.unauthorized", { serial: device.serial });
}

const deviceIconClass = computed(() => {
  if (deviceSelected.value !== null) {
    return deviceSelected.value.isAuthorized ? "text-success" : "text-warning";
  }
  return isRemoteConnection.value ? (deviceServerRunning.value ? "text-success" : "text-accent") : "text-text-muted";
});

const currentReport = computed(() => {
  const report = preflightReport.value;
  return report !== null && report.deviceSerial === deviceSelectedSerial.value ? report : null;
});
const root = computed(() => {
  const base = rootCapsule(currentReport.value);
  const label =
    base.tone === "muted"
      ? t("device.rootUnknown")
      : base.tone === "success"
        ? t("device.rootOk")
        : t("device.rootMissing");
  return { ...base, label };
});
const abi = computed(() => {
  const base = abiCapsule(currentReport.value);
  return base.tone === "muted" ? { ...base, label: t("device.abiUnknown") } : base;
});
const server = computed(() => {
  const status = deviceServer.value;
  const base = serverCapsule(status);
  if (status === null) {
    return { ...base, label: t("device.serverUnknown") };
  }
  if (status.state === "running") {
    return {
      ...base,
      label: status.versionMatch ? t("device.serverRunning") : t("device.serverMismatch")
    };
  }
  const map = {
    stopped: "device.serverStopped",
    mismatch: "device.serverMismatch",
    degraded: "device.serverDegraded",
    unavailable: "device.serverUnavailable"
  } as const;
  return { ...base, label: t(map[status.state] ?? "device.serverUnknown") };
});
const transport = computed(() => deviceTransport(deviceSelected.value));
const hasDevice = computed(() => deviceSelectedSerial.value !== null);
/** An iPhone is driven by Frida itself: no `adb`, so no `frida-server` to start. */
const iosDevice = computed(() => isIosDevice(deviceSelected.value));
const canStop = computed(
  () =>
    hasDevice.value &&
    !deviceBusy.value &&
    !iosDevice.value &&
    deviceServer.value !== null &&
    deviceServer.value.state !== "stopped"
);

/** Re-reads the server state, probes root/ABI, and auto-starts on rooted devices once. */
async function syncDevice(): Promise<void> {
  const serial = deviceSelectedSerial.value;
  if (serial === null) {
    if (isRemoteConnection.value) {
      await refreshServerStatus();
    }
    return;
  }

  await refreshServerStatus();

  const context = preflightContext();
  if (context === null || deviceSelected.value?.isAuthorized !== true || preflightRunning.value) {
    return;
  }

  const report = await ensurePreflight(context);
  if (
    iosDevice.value ||
    report === null ||
    deviceSelectedSerial.value !== serial ||
    deviceServer.value?.state !== "stopped" ||
    autoStartedSerials.has(serial)
  ) {
    return;
  }

  const rooted = report.checks.some((check) => check.id === "root" && check.status === "pass");
  if (!rooted) {
    return;
  }

  autoStartedSerials.add(serial);
  const started = await startServer({ silent: true });
  if (started !== null && deviceSelectedSerial.value === serial) {
    const version = started.serverVersion === null ? "" : ` · ${started.serverVersion}`;
    recordNote(`frida-server auto-started${version}`, "info", "server");
    const freshContext = preflightContext();
    if (freshContext !== null) {
      void runPreflight(freshContext);
    }
  }
}

async function refresh(): Promise<void> {
  await refreshDevices();
  await syncDevice();
  recordNote(`device_list · ${deviceListState.value.length} device(s)`, "debug", "device");
}

function choose(device: Device): void {
  selectDevice(device.serial);
  pickerOpen.value = false;
}

function reportFailure(prefix: string): void {
  const error = deviceError.value;
  recordNote(`${prefix}: ${error?.message ?? "unknown failure"}`, "error", "server");

  // A missing or unverifiable device binary is repaired from the pre-flight
  // dialog, so open it rather than leaving the failure only in the terminal.
  if (error?.code === "server_not_running" || error?.code === "server_push_failed") {
    openPreflight();
  }
}

async function start(forceRestart: boolean): Promise<void> {
  const status = await startServer({ forceRestart });
  if (status === null) {
    reportFailure(forceRestart ? "server restart failed" : "server start failed");
    return;
  }

  const version = status.serverVersion === null ? "" : ` · ${status.serverVersion}`;
  recordNote(`frida-server ${server.value.label}${version}`, "info", "server");
}

async function stop(): Promise<void> {
  const wasRunning = await stopServer();
  if (deviceError.value !== null) {
    reportFailure("server stop failed");
    return;
  }

  recordNote(
    wasRunning ? "frida-server stopped" : "no frida-server process was running",
    "info",
    "server"
  );
}

watch(
  () => deviceSelectedSerial.value,
  () => {
    pickerOpen.value = false;
    void syncDevice();
  },
  { immediate: true }
);
</script>

<template>
  <div v-if="collapsed" class="flex shrink-0 justify-center px-1.5 pt-3">
    <button
      type="button"
      class="relative flex h-9 w-9 items-center justify-center rounded-md border border-border bg-surface text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
      :title="t('device.expandToSwitch', { name: localizedDeviceName(deviceSelected) })"
      :aria-label="t('device.expandAria')"
      @click="toggleSidebar(false)"
    >
      <Smartphone :size="15" :stroke-width="1.5" />
      <span
        class="absolute right-1 bottom-1 h-1.5 w-1.5 rounded-full"
        :class="DOT[server.tone]"
      />
    </button>
  </div>

  <div v-else class="shrink-0 px-2.5 pt-3">
    <div class="mb-1.5 flex items-center justify-between">
      <p class="text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase">
        {{ t("device.heading") }}
      </p>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="deviceBusy"
        :title="t('device.refreshTitle')"
        :aria-label="t('device.refreshAria')"
        @click="refresh()"
      >
        <Loader2 v-if="deviceBusy" :size="13" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw v-else :size="13" :stroke-width="1.5" />
      </button>
    </div>

    <div class="relative">
      <button
        type="button"
        class="flex w-full items-center gap-2 rounded-md border border-border bg-surface px-2 py-1.5 text-left transition-colors duration-150 hover:bg-surface-hover"
        :aria-expanded="pickerOpen"
        :aria-label="t('device.chooseAria')"
        @click="pickerOpen = !pickerOpen"
      >
        <component
          :is="transport === 'wifi' || (deviceSelected === null && isRemoteConnection) ? Wifi : Usb"
          :size="13"
          :stroke-width="1.5"
          class="shrink-0"
          :class="deviceIconClass"
        />
        <span class="min-w-0 flex-1">
          <span class="block truncate text-[12px] leading-tight">
            {{ localizedDeviceName(deviceSelected) }}
          </span>
          <span class="block truncate font-mono text-[10px] leading-tight text-text-muted">
            {{ localizedDeviceSubtitle(deviceSelected) }}
          </span>
        </span>
        <ChevronDown
          :size="13"
          :stroke-width="1.5"
          class="shrink-0 text-text-muted transition-transform duration-150"
          :class="pickerOpen ? 'rotate-180' : ''"
        />
      </button>

      <div v-if="pickerOpen" class="fixed inset-0 z-10" @click="pickerOpen = false" />

      <div
        v-if="pickerOpen"
        class="absolute inset-x-0 top-full z-20 mt-1 overflow-hidden rounded-md border border-border bg-surface-raised"
      >
        <p v-if="deviceListState.length === 0" class="px-2.5 py-2 text-[11.5px] text-text-muted">
          {{ t("device.empty") }}
        </p>
        <div class="max-h-56 overflow-y-auto">
          <button
            v-for="device in deviceListState"
            :key="device.serial"
            type="button"
            class="flex w-full items-start gap-2 border-b border-border px-2.5 py-1.5 text-left last:border-b-0 transition-colors duration-150 hover:bg-surface-hover"
            :class="device.serial === deviceSelectedSerial ? 'bg-surface' : ''"
            @click="choose(device)"
          >
            <component
              :is="deviceTransport(device) === 'wifi' ? Wifi : Usb"
              :size="13"
              :stroke-width="1.5"
              class="mt-0.5 shrink-0"
              :class="device.isAuthorized ? 'text-success' : 'text-warning'"
            />
            <span class="min-w-0 flex-1">
              <span class="block truncate text-[12px]">{{ localizedDeviceName(device) }}</span>
              <span class="block truncate font-mono text-[10px] text-text-muted">
                {{ localizedDeviceSubtitle(device) }}
              </span>
            </span>
          </button>
        </div>
      </div>
    </div>

    <div class="mt-1.5 flex flex-wrap items-center gap-1">
      <button
        type="button"
        class="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] transition-colors duration-150 hover:bg-surface"
        :class="CAPSULE_TEXT[root.tone]"
        :title="t('device.rootTitle')"
        @click="openPreflight()"
      >
        {{ root.label }}
      </button>
      <button
        type="button"
        class="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] transition-colors duration-150 hover:bg-surface"
        :class="CAPSULE_TEXT[abi.tone]"
        :title="t('device.abiTitle')"
        @click="openPreflight()"
      >
        {{ abi.label }}
      </button>
      <span
        class="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 font-mono text-[10px]"
        :class="CAPSULE_TEXT[server.tone]"
        :title="deviceServer?.error ?? t('device.serverTitle')"
      >
        <Server :size="10" :stroke-width="1.5" />
        {{ server.label }}
      </span>
    </div>

    <div class="mt-1.5 flex items-center gap-1">
      <button
        type="button"
        class="flex flex-1 items-center justify-center gap-1 rounded border border-border px-1 py-1 text-[10.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!hasDevice || deviceBusy || iosDevice"
        :title="iosDevice ? t('device.iosServerManaged') : t('device.serverStartTitle')"
        @click="start(false)"
      >
        <Play :size="11" :stroke-width="1.5" />
        {{ t("device.serverStart") }}
      </button>
      <button
        type="button"
        class="flex flex-1 items-center justify-center gap-1 rounded border border-border px-1 py-1 text-[10.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!hasDevice || deviceBusy || iosDevice"
        :title="iosDevice ? t('device.iosServerManaged') : t('device.serverRestartTitle')"
        @click="start(true)"
      >
        <RotateCw :size="11" :stroke-width="1.5" />
        {{ t("device.serverRestart") }}
      </button>
      <button
        type="button"
        class="flex flex-1 items-center justify-center gap-1 rounded border border-border px-1 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-destructive-surface hover:text-destructive disabled:text-text-disabled"
        :disabled="!canStop"
        :title="iosDevice ? t('device.iosServerManaged') : t('device.serverStopTitle')"
        @click="stop()"
      >
        <Square :size="11" :stroke-width="1.5" />
        {{ t("device.serverStop") }}
      </button>
    </div>

    <p
      v-if="deviceServerRunning && deviceServer !== null && !deviceServer.versionMatch"
      class="mt-1.5 rounded border border-border bg-warning-surface px-1.5 py-1 font-mono text-[10px] text-warning"
    >
      {{
        t("device.versionMismatch", {
          server: deviceServer.serverVersion ?? "?",
          cli: deviceServer.cliVersion ?? "?"
        })
      }}
    </p>

    <p
      v-if="deviceError !== null"
      class="mt-1.5 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10px] text-destructive"
    >
      {{ deviceError.message }}
    </p>
  </div>
</template>
