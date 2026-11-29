/**
 * Device presentation rules: the words and tones the sidebar uses for a device,
 * its transport, root, ABI, and server state.
 *
 * The Rust DTOs carry state strings; this module maps them to a small closed set
 * of tones so every component renders the same state the same way. Tones are not
 * colours — the component maps a tone onto token utilities, so no colour value
 * leaves `styles/tokens.css`.
 *
 * Pure: no Vue import, no `ipc/` import.
 */

import type { Device, PreflightReport, ServerState, ServerStatus } from "../ipc/types";

/** The closed set of semantic states any capsule can render. */
export type StatusTone = "success" | "warning" | "destructive" | "muted";

export interface StatusCapsule {
  label: string;
  tone: StatusTone;
}

/** `usb` or `wifi`, from the serial's shape; an emulator counts as USB. */
export function deviceTransport(device: Device | null): "usb" | "wifi" | "none" {
  if (device === null) {
    return "none";
  }

  return device.serial.includes(":") ? "wifi" : "usb";
}

/** What the picker shows for a device: model when known, serial otherwise. */
export function deviceDisplayName(device: Device | null): string {
  if (device === null) {
    return "No device";
  }

  const model = device.model?.trim() ?? "";
  return model === "" ? device.serial : model;
}

/** The secondary line under the device name. */
export function deviceSubtitle(device: Device | null): string {
  if (device === null) {
    return "Connect a device over USB or Wi-Fi";
  }

  if (!device.isAuthorized) {
    return `${device.serial} · unauthorized`;
  }

  if (device.state !== "device") {
    return `${device.serial} · ${device.state}`;
  }

  return device.serial;
}

/** The server state's word, without the word "server" repeated in a capsule. */
export function serverStateLabel(state: ServerState | null): string {
  switch (state) {
    case "running":
      return "running";
    case "stopped":
      return "stopped";
    case "mismatch":
      return "version mismatch";
    case "degraded":
      return "degraded";
    case "unavailable":
      return "unavailable";
    default:
      return "—";
  }
}

/** The whole server capsule, tone included. */
export function serverCapsule(status: ServerStatus | null): StatusCapsule {
  if (status === null) {
    return { label: "server —", tone: "muted" };
  }

  if (status.state === "running") {
    return {
      label: status.versionMatch ? "server running" : "server mismatch",
      tone: status.versionMatch ? "success" : "warning"
    };
  }

  return {
    label: `server ${serverStateLabel(status.state)}`,
    tone: status.state === "unavailable" ? "destructive" : "warning"
  };
}

/** The root capsule, read from the last report for this device. */
export function rootCapsule(report: PreflightReport | null): StatusCapsule {
  const check = report?.checks.find((entry) => entry.id === "root") ?? null;

  if (check === null) {
    return { label: "root —", tone: "muted" };
  }

  return check.status === "pass"
    ? { label: "root", tone: "success" }
    : { label: "no root", tone: "warning" };
}

/** The ABI capsule, read from the last report's resolved ABI. */
export function abiCapsule(report: PreflightReport | null): StatusCapsule {
  const abi = report?.abi?.trim() ?? "";
  if (abi === "") {
    return { label: "abi —", tone: "muted" };
  }

  return { label: abi, tone: "success" };
}
