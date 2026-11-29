/**
 * Global alert rules: the priority order, dismissal by error identity, and the
 * requirement that dismissing one failure never hides the next.
 *
 * The four sources are mounted as refs, so a test drives the same objects the
 * real stores would hold.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";
import { ref } from "vue";

import type { AppError } from "../ipc/types.ts";

/** One realistic code per source, so a test reads by source and the type holds. */
const CODES = {
  boot: "internal",
  device: "device_not_found",
  toolchain: "toolchain_missing",
  settings: "storage_io"
} as const satisfies Record<string, AppError["code"]>;

function failure(source: keyof typeof CODES, message: string = source): AppError {
  return {
    code: CODES[source],
    message,
    detail: null,
    recovery: null,
    retryable: false
  };
}

const boot = ref<AppError | null>(null);
const device = ref<AppError | null>(null);
const toolchain = ref<AppError | null>(null);
const settings = ref<AppError | null>(null);

mock.module("./workbench.ts", {
  namedExports: { workbenchBootError: boot }
});

mock.module("./device.ts", {
  namedExports: { deviceError: device }
});

mock.module("./toolchain.ts", {
  namedExports: { toolchainError: toolchain }
});

mock.module("./workspace.ts", {
  namedExports: { workspaceError: settings }
});

const alert = await import("./alert.ts");

beforeEach(() => {
  boot.value = null;
  device.value = null;
  toolchain.value = null;
  settings.value = null;
});

describe("priority", () => {
  it("shows nothing while every source is healthy", () => {
    assert.equal(alert.globalAlert.value, null);
  });

  it("orders boot over device over toolchain over settings", () => {
    settings.value = failure("settings");
    assert.equal(alert.globalAlert.value?.source, "settings");

    toolchain.value = failure("toolchain");
    assert.equal(alert.globalAlert.value?.source, "toolchain");

    device.value = failure("device");
    assert.equal(alert.globalAlert.value?.source, "device");

    boot.value = failure("boot");
    assert.equal(alert.globalAlert.value?.source, "boot");

    boot.value = null;
    assert.equal(alert.globalAlert.value?.source, "device");

    device.value = null;
    assert.equal(alert.globalAlert.value?.source, "toolchain");

    toolchain.value = null;
    assert.equal(alert.globalAlert.value?.source, "settings");
  });
});

describe("dismissal", () => {
  it("hides the dismissed error while its store still holds it", () => {
    const error = failure("device");
    device.value = error;

    alert.dismissAlert();

    assert.equal(alert.globalAlert.value, null);
    // The owning store keeps its error; only the banner forgets it. A ref hands
    // back a reactive proxy, so the comparison is on the data, not the identity.
    assert.equal(device.value?.message, error.message);
  });

  it("does nothing when there is no alert to dismiss", () => {
    assert.doesNotThrow(() => alert.dismissAlert());
    assert.equal(alert.globalAlert.value, null);
  });

  it("surfaces the next failure after the top one is dismissed", () => {
    boot.value = failure("boot");
    device.value = failure("device");

    alert.dismissAlert();
    assert.equal(alert.globalAlert.value?.source, "device");

    alert.dismissAlert();
    assert.equal(alert.globalAlert.value, null);
  });

  it("still shows a lower-priority error that arrives after a dismissal", () => {
    boot.value = failure("boot");
    alert.dismissAlert();

    const dismissed = alert.globalAlert.value;
    assert.equal(dismissed, null);

    toolchain.value = failure("toolchain");
    assert.equal(alert.globalAlert.value?.source, "toolchain");
  });

  it("re-raises a source whose failure object changed", () => {
    device.value = failure("device", "socket closed");
    alert.dismissAlert();

    const dismissed = alert.globalAlert.value;
    assert.equal(dismissed, null);

    device.value = failure("device", "device went away");

    assert.equal(alert.globalAlert.value?.error.message, "device went away");
  });
});
