/**
 * Device presentation: transport, root, ABI, and server capsules map a DTO to
 * one label and one tone, and no component invents its own wording.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  abiCapsule,
  deviceDisplayName,
  deviceSubtitle,
  deviceTransport,
  isIosDevice,
  rootCapsule,
  serverCapsule,
  serverStateLabel
} from "./device.ts";
import type { Device, PreflightCheck, PreflightReport, ServerStatus } from "../ipc/types.ts";

function device(overrides: Partial<Device> = {}): Device {
  return {
    serial: "SERIAL",
    state: "device",
    model: "Pixel",
    product: null,
    transportId: null,
    isAuthorized: true,
    ...overrides
  };
}

function server(overrides: Partial<ServerStatus> = {}): ServerStatus {
  return {
    state: "running",
    pid: "42",
    path: "/data/local/tmp/frida-server",
    serverVersion: "17.2.17",
    cliVersion: "17.2.17",
    versionMatch: true,
    error: null,
    ...overrides
  };
}

function rootCheck(status: PreflightCheck["status"]): PreflightCheck {
  return {
    id: "root",
    label: "Root access",
    status,
    message: "uid=0",
    action: null
  };
}

function report(
  checks: PreflightCheck[],
  overrides: Partial<PreflightReport> = {}
): PreflightReport {
  return {
    ready: false,
    deviceSerial: "SERIAL",
    abi: "arm64-v8a",
    cliVersion: "17.2.17",
    serverVersion: null,
    serverPath: null,
    targetAvailable: true,
    checkedAt: "2025-01-01T00:00:00.000Z",
    checks,
    ...overrides
  };
}

describe("device labels", () => {
  it("reads the transport from the serial's shape", () => {
    assert.equal(deviceTransport(device()), "usb");
    assert.equal(deviceTransport(device({ serial: "192.168.1.5:5555" })), "wifi");
    assert.equal(deviceTransport(null), "none");
  });

  it("names a device by model, then serial, and explains its state", () => {
    assert.equal(deviceDisplayName(null), "No device");
    assert.equal(deviceDisplayName(device()), "Pixel");
    assert.equal(deviceDisplayName(device({ model: null })), "SERIAL");
    assert.match(deviceSubtitle(device({ isAuthorized: false })), /unauthorized/);
    assert.match(deviceSubtitle(device({ state: "offline" })), /offline/);
  });

  it("recognises an iOS device from its platform, and treats an absent one as Android", () => {
    assert.equal(isIosDevice(null), false);
    assert.equal(isIosDevice(device()), false);
    assert.equal(isIosDevice(device({ platform: "android" })), false);
    assert.equal(isIosDevice(device({ platform: "ios" })), true);
  });

  it("leads the subtitle with the OS version the transport reported", () => {
    assert.equal(
      deviceSubtitle(device({ platform: "ios", osVersion: "iPhone OS 16.3.1" })),
      "iPhone OS 16.3.1 · SERIAL"
    );
    assert.equal(
      deviceSubtitle(device({ platform: "ios", osVersion: "iPhone OS 16.3.1", isAuthorized: false })),
      "iPhone OS 16.3.1 · SERIAL · unauthorized"
    );
    assert.equal(deviceSubtitle(device({ osVersion: "   " })), "SERIAL");
  });
});

describe("server capsule", () => {
  it("is muted before the first probe", () => {
    assert.deepEqual(serverCapsule(null), { label: "server —", tone: "muted" });
  });

  it("is a success only when the running version matches", () => {
    assert.deepEqual(serverCapsule(server()), { label: "server running", tone: "success" });
    assert.deepEqual(serverCapsule(server({ versionMatch: false })), {
      label: "server mismatch",
      tone: "warning"
    });
  });

  it("warns for degraded states and fails for unavailable", () => {
    assert.deepEqual(serverCapsule(server({ state: "stopped" })), {
      label: "server stopped",
      tone: "warning"
    });
    assert.deepEqual(serverCapsule(server({ state: "unavailable" })), {
      label: "server unavailable",
      tone: "destructive"
    });
  });

  it("labels every state, including the empty one", () => {
    assert.equal(serverStateLabel("mismatch"), "version mismatch");
    assert.equal(serverStateLabel("degraded"), "degraded");
    assert.equal(serverStateLabel(null), "—");
  });
});

describe("root and ABI capsules", () => {
  it("is muted until a report exists", () => {
    assert.deepEqual(rootCapsule(null), { label: "root —", tone: "muted" });
    assert.deepEqual(abiCapsule(null), { label: "abi —", tone: "muted" });
  });

  it("reads root and ABI from the report", () => {
    assert.deepEqual(rootCapsule(report([rootCheck("pass")])), {
      label: "root",
      tone: "success"
    });
    assert.deepEqual(rootCapsule(report([rootCheck("fail")])), {
      label: "no root",
      tone: "warning"
    });
    assert.deepEqual(abiCapsule(report([], { abi: "x86_64" })), {
      label: "x86_64",
      tone: "success"
    });
    assert.deepEqual(abiCapsule(report([], { abi: null })), {
      label: "abi —",
      tone: "muted"
    });
  });
});
