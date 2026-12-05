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
import { isRemoteConnection } from "./workspace";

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
 * What an answer has to still match to be adopted.
 *
 * A remote request carries `serial: ""` because the endpoint, not the serial, is
 * the address — and "no device selected" is then the same selection as "remote".
 * Comparing `null` with `""` here would throw every remote answer away.
 */
function selectionKey(): string {
  return selectedSerial.value ?? "";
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
    const nextSerial = fallback?.serial ?? null;
    if (nextSerial !== selectedSerial.value) {
      selectedSerial.value = nextSerial;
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

/**
 * Loads installed packages for the selected device, or for the endpoint.
 *
 * A remote `frida-server`, a Gadget, and a USB iPhone all answer through
 * `frida-ps -ai`, so a blank serial is the correct payload there rather than a
 * missing one — the same rule `refreshProcesses` follows. The staleness check
 * keys on `serial ?? ""` for the same reason: "no device selected" and "remote"
 * are one selection.
 */
export async function refreshApps(includeSystem = appsIncludeSystem.value): Promise<AppEntry[]> {
  const serial = selectedSerial.value;
  if (serial === null && !isRemoteConnection.value) {
    return [];
  }

  appsIncludeSystem.value = includeSystem;
  const key = selectionKey();
  const list = await track(() =>
    deviceApps({ serial: serial ?? "", includeSystem })
  );
  if (list !== null && selectionKey() === key) {
    apps.value = list;
  }

  return apps.value;
}

/**
 * Loads attachable processes for the selected device, or for the remote endpoint.
 *
 * Remote mode needs no USB device: the backend resolves the saved connection and
 * asks `frida-ps -H <host>` for the list, so a blank serial is the correct payload
 * rather than a missing one.
 */
export async function refreshProcesses(): Promise<ProcessInfo[]> {
  const serial = selectedSerial.value;
  if (serial === null && !isRemoteConnection.value) {
    return [];
  }

  const key = selectionKey();
  const list = await track(() =>
    deviceProcesses({ serial: selectedSerial.value ?? "" })
  );
  if (list !== null && selectionKey() === key) {
    processes.value = list;
  }

  return processes.value;
}

/**
 * Reads `frida-server` state without changing the device.
 *
 * In remote mode there is no device to read, so the backend reports the endpoint's
 * own state (a `frida-ps` connection attempt) instead of an `adb` probe.
 */
export async function refreshServerStatus(
  remotePath: string | null = null
): Promise<ServerStatus | null> {
  const serial = selectedSerial.value;
  if (serial === null && !isRemoteConnection.value) {
    return null;
  }

  const key = selectionKey();
  const status = await track(() =>
    serverStatus({ serial: selectedSerial.value ?? "", remotePath })
  );
  if (status !== null && selectionKey() === key) {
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
export const deviceIsIos = computed(() => selectedDevice.value?.platform === "ios");
export const deviceConnected = connected;
export const deviceAppsState = computed(() => apps.value);
export const deviceAppsIncludeSystem = computed(() => appsIncludeSystem.value);
export const deviceProcessesState = computed(() => processes.value);
export const deviceServer = computed(() => server.value);
export const deviceServerRunning = serverRunning;
export const deviceBusy = busy;
export const deviceError = computed(() => lastError.value);
