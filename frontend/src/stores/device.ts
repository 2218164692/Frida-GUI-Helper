/**
 * Device store: discovery, selection, the installed-app and process lists, and
 * the `frida-server` state for the selected device.
 *
 * One copy of every fact. The header, the sidebar, and pre-flight all read this
 * store; none of them re-reads the device (docs/ARCHITECTURE.md §7.1).
 */

import { computed, ref } from "vue";

import {
  deviceApps,
  deviceList,
  deviceProcesses,
  serverStart,
  serverStatus,
  serverStop
} from "../ipc/client";
import { normalizeError } from "../lib/errors";
import type { AppEntry, AppError, Device, ProcessInfo, ServerStatus } from "../ipc/types";

const devices = ref<Device[]>([]);
const selectedSerial = ref<string | null>(null);
const apps = ref<AppEntry[]>([]);
const processes = ref<ProcessInfo[]>([]);
const server = ref<ServerStatus | null>(null);
const appsIncludeSystem = ref(false);
const pending = ref(0);
const lastError = ref<AppError | null>(null);

const selectedDevice = computed<Device | null>(
  () => devices.value.find((device) => device.serial === selectedSerial.value) ?? null
);

const onlineDevices = computed(() => devices.value.filter((device) => device.isAuthorized));

const connected = computed(() => selectedDevice.value?.state === "device");

const busy = computed(() => pending.value > 0);

const serverRunning = computed(() => server.value?.state === "running");

async function track<T>(task: () => Promise<T>): Promise<T | null> {
  pending.value += 1;
  try {
    const value = await task();
    lastError.value = null;
    return value;
  } catch (error) {
    lastError.value = normalizeError(error);
    return null;
  } finally {
    pending.value -= 1;
  }
}

function clearDeviceFacts(): void {
  apps.value = [];
  processes.value = [];
  server.value = null;
}

/**
 * Re-reads the device list and keeps the selection sensible: a still-present
 * device stays selected, otherwise the first authorized device wins.
 */
export async function refreshDevices(): Promise<Device[]> {
  const list = await track(deviceList);
  if (list === null) {
    return devices.value;
  }

  devices.value = list;

  const stillThere = list.some((device) => device.serial === selectedSerial.value);
  if (!stillThere) {
    const fallback = list.find((device) => device.isAuthorized) ?? list[0] ?? null;
    if (fallback?.serial !== selectedSerial.value) {
      selectedSerial.value = fallback?.serial ?? null;
      clearDeviceFacts();
    }
  }

  return list;
}

/** Selects a device and drops facts that belonged to the previous one. */
export function selectDevice(serial: string | null): void {
  if (serial === selectedSerial.value) {
    return;
  }

  selectedSerial.value = serial;
  clearDeviceFacts();
}

/** Loads installed packages for the selected device. */
export async function refreshApps(includeSystem = appsIncludeSystem.value): Promise<AppEntry[]> {
  const serial = selectedSerial.value;
  if (serial === null) {
    return [];
  }

  appsIncludeSystem.value = includeSystem;
  const list = await track(() => deviceApps({ serial, includeSystem }));
  if (list !== null && selectedSerial.value === serial) {
    apps.value = list;
  }

  return apps.value;
}

/** Loads attachable processes for the selected device. */
export async function refreshProcesses(): Promise<ProcessInfo[]> {
  const serial = selectedSerial.value;
  if (serial === null) {
    return [];
  }

  const list = await track(() => deviceProcesses({ serial }));
  if (list !== null && selectedSerial.value === serial) {
    processes.value = list;
  }

  return processes.value;
}

/** Reads `frida-server` state without changing the device. */
export async function refreshServerStatus(
  remotePath: string | null = null
): Promise<ServerStatus | null> {
  const serial = selectedSerial.value;
  if (serial === null) {
    return null;
  }

  const status = await track(() => serverStatus({ serial, remotePath }));
  if (status !== null && selectedSerial.value === serial) {
    server.value = status;
  }

  return server.value;
}

/** Pushes when needed, launches, and stores the re-probe the command returns. */
export async function startServer(options: {
  localPath?: string | null;
  remotePath?: string | null;
  forceRestart?: boolean;
  silent?: boolean;
} = {}): Promise<ServerStatus | null> {
  const serial = selectedSerial.value;
  if (serial === null) {
    return null;
  }

  pending.value += 1;
  try {
    const status = await serverStart({
      serial,
      localPath: options.localPath ?? null,
      remotePath: options.remotePath ?? null,
      forceRestart: options.forceRestart ?? false
    });
    lastError.value = null;
    if (selectedSerial.value === serial) {
      server.value = status;
    }
    return selectedSerial.value === serial ? server.value : null;
  } catch (error) {
    if (options.silent !== true) {
      lastError.value = normalizeError(error);
    }
    return null;
  } finally {
    pending.value -= 1;
  }
}

/** Stops every server process, then re-reads the state rather than guessing it. */
export async function stopServer(): Promise<boolean> {
  const serial = selectedSerial.value;
  if (serial === null) {
    return false;
  }

  const outcome = await track(() => serverStop({ serial }));
  if (outcome === null || selectedSerial.value !== serial) {
    return false;
  }

  await refreshServerStatus();
  return outcome.wasRunning;
}

/** Drops everything, for a teardown or a transport reset. */
export function clearDevices(): void {
  devices.value = [];
  selectedSerial.value = null;
  clearDeviceFacts();
  lastError.value = null;
}

export const deviceListState = computed(() => devices.value);
export const deviceOnline = onlineDevices;
export const deviceSelectedSerial = computed(() => selectedSerial.value);
export const deviceSelected = selectedDevice;
export const deviceConnected = connected;
export const deviceAppsState = computed(() => apps.value);
export const deviceAppsIncludeSystem = computed(() => appsIncludeSystem.value);
export const deviceProcessesState = computed(() => processes.value);
export const deviceServer = computed(() => server.value);
export const deviceServerRunning = serverRunning;
export const deviceBusy = busy;
export const deviceError = computed(() => lastError.value);
