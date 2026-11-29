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
import {
  ChevronDown,
  Loader2,
  Play,
  RefreshCw,
  RotateCw,
  Server,
  Smartphone,
  Square,
  Usb,
  Wifi
} from "@lucide/vue";
import {
  abiCapsule,
  deviceDisplayName,
  deviceSubtitle,
  deviceTransport,
  rootCapsule,
  serverCapsule,
  type StatusTone
} from "../../domain/device";
import type { Device } from "../../ipc/types";
import {
  deviceBusy,
  deviceError,
  deviceListState,
  deviceSelected,
  deviceSelectedSerial,
  deviceServer,
  deviceServerRunning,
  refreshDevices,
  refreshServerStatus,
  selectDevice,
  startServer,
  stopServer
} from "../../stores/device";
import {
  ensurePreflight,
  preflightReport,
  preflightRunning
} from "../../stores/preflight";
import { preflightContext } from "../../stores/run";
import { openPreflight, recordNote, toggleSidebar } from "../../stores/workbench";

defineProps<{ collapsed: boolean }>();

const pickerOpen = ref(false);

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

const currentReport = computed(() => {
  const report = preflightReport.value;
  return report !== null && report.deviceSerial === deviceSelectedSerial.value ? report : null;
});
const root = computed(() => rootCapsule(currentReport.value));
const abi = computed(() => abiCapsule(currentReport.value));
const server = computed(() => serverCapsule(deviceServer.value));
const transport = computed(() => deviceTransport(deviceSelected.value));
const hasDevice = computed(() => deviceSelectedSerial.value !== null);
const canStop = computed(
  () =>
    hasDevice.value &&
    !deviceBusy.value &&
    deviceServer.value !== null &&
    deviceServer.value.state !== "stopped"
);

/** Re-reads the server state and, once per device, the root/ABI facts. */
async function syncDevice(): Promise<void> {
  if (deviceSelectedSerial.value === null) {
    return;
  }

  await refreshServerStatus();

  // Root and ABI come from a pre-flight report, so one is requested only when
  // there is a target to validate; with none, the header badge honestly says
  // "not run" and the capsules say "—" until the user runs the checks.
  const context = preflightContext();
  if (context !== null && context.target !== null && !preflightRunning.value) {
    void ensurePreflight(context);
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
      :title="`${deviceDisplayName(deviceSelected)} — expand to switch device`"
      aria-label="Expand sidebar to switch device"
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
      <p class="text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase">Device</p>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="deviceBusy"
        title="Refresh devices and server state"
        aria-label="Refresh devices"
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
        aria-label="Choose device"
        @click="pickerOpen = !pickerOpen"
      >
        <component
          :is="transport === 'wifi' ? Wifi : Usb"
          :size="13"
          :stroke-width="1.5"
          class="shrink-0"
          :class="
            deviceSelected === null
              ? 'text-text-muted'
              : deviceSelected.isAuthorized
                ? 'text-success'
                : 'text-warning'
          "
        />
        <span class="min-w-0 flex-1">
          <span class="block truncate text-[12px] leading-tight">
            {{ deviceDisplayName(deviceSelected) }}
          </span>
          <span class="block truncate font-mono text-[10px] leading-tight text-text-muted">
            {{ deviceSubtitle(deviceSelected) }}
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
          No device attached. Connect over USB or Wi-Fi, then refresh.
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
              <span class="block truncate text-[12px]">{{ deviceDisplayName(device) }}</span>
              <span class="block truncate font-mono text-[10px] text-text-muted">
                {{ deviceSubtitle(device) }}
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
        title="Root state from the last pre-flight report — open pre-flight"
        @click="openPreflight()"
      >
        {{ root.label }}
      </button>
      <button
        type="button"
        class="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] transition-colors duration-150 hover:bg-surface"
        :class="CAPSULE_TEXT[abi.tone]"
        title="Device ABI from the last pre-flight report — open pre-flight"
        @click="openPreflight()"
      >
        {{ abi.label }}
      </button>
      <span
        class="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 font-mono text-[10px]"
        :class="CAPSULE_TEXT[server.tone]"
        :title="deviceServer?.error ?? 'frida-server state on the selected device'"
      >
        <Server :size="10" :stroke-width="1.5" />
        {{ server.label }}
      </span>
    </div>

    <div class="mt-1.5 flex items-center gap-1">
      <button
        type="button"
        class="flex flex-1 items-center justify-center gap-1 rounded border border-border px-1 py-1 text-[10.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!hasDevice || deviceBusy"
        title="Start frida-server with the binary already on the device"
        @click="start(false)"
      >
        <Play :size="11" :stroke-width="1.5" />
        Start
      </button>
      <button
        type="button"
        class="flex flex-1 items-center justify-center gap-1 rounded border border-border px-1 py-1 text-[10.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!hasDevice || deviceBusy"
        title="Force-restart frida-server"
        @click="start(true)"
      >
        <RotateCw :size="11" :stroke-width="1.5" />
        Restart
      </button>
      <button
        type="button"
        class="flex flex-1 items-center justify-center gap-1 rounded border border-border px-1 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-destructive-surface hover:text-destructive disabled:text-text-disabled"
        :disabled="!canStop"
        title="Stop every frida-server process on the device"
        @click="stop()"
      >
        <Square :size="11" :stroke-width="1.5" />
        Stop
      </button>
    </div>

    <p
      v-if="deviceServerRunning && deviceServer !== null && !deviceServer.versionMatch"
      class="mt-1.5 rounded border border-border bg-warning-surface px-1.5 py-1 font-mono text-[10px] text-warning"
    >
      server {{ deviceServer.serverVersion ?? "?" }} ≠ cli {{ deviceServer.cliVersion ?? "?" }}
    </p>

    <p
      v-if="deviceError !== null"
      class="mt-1.5 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10px] text-destructive"
    >
      {{ deviceError.message }}
    </p>
  </div>
</template>
