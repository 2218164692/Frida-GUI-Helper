/**
 * Preview fixtures: the IPC contract from the browser side.
 *
 * Two things are pinned here. First the count: the frontend answers exactly the
 * 52 commands `docs/ARCHITECTURE.md` §6.2 registers, so a command that is added to
 * `Commands` without a fixture (or the reverse) fails this file rather than
 * failing a reviewer's `npm run dev`. Second the shape of the newest group: the
 * live-session commands, the updater, and the connection and logging blocks must
 * arrive camelCase, because the panels read them field for field.
 *
 * The Vite build-time constants are not defined under `node --test`, so they are
 * installed before the module is imported.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { CommandName } from "./types.ts";

(globalThis as unknown as Record<string, string>).__APP_VERSION__ = "2.0.0";
(globalThis as unknown as Record<string, string>).__FRIDA_VERSION__ = "17.2.17";

const { previewResponse, isPreviewCommand } = await import("./preview-mock.ts");

/** Every registered command, in `lib.rs` registration order. */
const COMMAND_NAMES: readonly CommandName[] = [
  "get_app_info",
  "app_open_url",
  "update_check",
  "update_install",
  "toolchain_snapshot",
  "toolchain_set_override",
  "toolchain_prepare",
  "server_ensure",
  "device_list",
  "device_apps",
  "device_processes",
  "server_status",
  "server_start",
  "server_stop",
  "session_start",
  "session_stop",
  "session_restart",
  "session_list",
  "session_logs",
  "session_call_rpc",
  "session_eval",
  "session_rpc_exports",
  "session_export_logs",
  "preflight_run",
  "preflight_repair",
  "script_parse",
  "script_hub_list",
  "script_local_list",
  "script_local_save",
  "script_local_delete",
  "script_local_record_run",
  "script_import",
  "profile_list",
  "profile_get",
  "profile_save",
  "profile_delete",
  "profile_last",
  "profile_mark_run",
  "settings_get",
  "settings_save",
  "mcp_status",
  "mcp_start",
  "mcp_stop",
  "mcp_rotate_token",
  "codeshare_search",
  "codeshare_project",
  "codeshare_trust",
  "diagnostics_classify",
  "diagnostics_run_operation",
  "diagnostics_bundle",
  "log_list",
  "log_clear"
];

/** The commands whose request really is `null` on the wire. */
const NULL_REQUEST: readonly CommandName[] = [
  "get_app_info",
  "update_check",
  "toolchain_snapshot",
  "device_list",
  "session_list",
  "script_hub_list",
  "script_local_list",
  "profile_list",
  "profile_last",
  "settings_get",
  "mcp_status",
  "mcp_stop",
  "mcp_rotate_token",
  "log_list",
  "log_clear"
];

describe("preview contract", () => {
  it("answers exactly the 52 registered commands, each once", () => {
    assert.equal(COMMAND_NAMES.length, 52);
    assert.equal(new Set(COMMAND_NAMES).size, 52);

    for (const name of COMMAND_NAMES) {
      assert.equal(isPreviewCommand(name), true, `no fixture for ${name}`);
    }
  });

  it("resolves every command to a defined payload", () => {
    for (const name of COMMAND_NAMES) {
      const request = NULL_REQUEST.includes(name) ? null : {};
      const answer = previewResponse(name, request as never);

      assert.notEqual(answer, undefined, `${name} resolved to undefined`);
    }
  });

  it("refuses a name outside the contract", () => {
    assert.equal(isPreviewCommand("not_a_command"), false);
    assert.equal(isPreviewCommand("update_check "), false);
  });
});

describe("preview updater fixtures", () => {
  it("reports a newer release with every camelCase field", () => {
    const result = previewResponse("update_check", null);

    assert.equal(result.currentVersion, "2.0.0");
    assert.equal(result.updateAvailable, true);
    assert.equal(typeof result.installerSize, "number");
    assert.equal(typeof result.releaseName, "string");
    assert.equal(typeof result.publishedAt, "string");
    assert.equal(typeof result.notes, "string");
    assert.ok(result.installerName.endsWith("-setup.exe"));
    assert.ok(result.sha256SumsUrl.endsWith("/SHA256SUMS"));
  });

  it("echoes the version an install asked for", () => {
    const outcome = previewResponse("update_install", {
      version: "2.0.1",
      installerName: "setup.exe",
      installerUrl: "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/setup.exe",
      sha256SumsUrl: "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/SHA256SUMS",
      releaseUrl: "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1"
    });

    assert.equal(outcome.version, "2.0.1");
    assert.equal(outcome.launched, false);
    assert.equal(outcome.sha256.length, 64);
  });
});

describe("preview settings fixture", () => {
  it("carries the USB connection block the panels read", () => {
    const settings = previewResponse("settings_get", null);

    assert.deepEqual(settings.connection, {
      mode: "usb",
      remoteHost: "",
      token: ""
    });
  });

  it("carries the default logging block and persists a saved one", () => {
    const settings = previewResponse("settings_get", null);
    assert.deepEqual(settings.logging, { mode: "off", customDir: "", maxFileMb: 50 });

    previewResponse("settings_save", {
      ...settings,
      logging: { mode: "custom_dir", customDir: "D:/frida/logs", maxFileMb: 20 }
    });

    assert.deepEqual(previewResponse("settings_get", null).logging, {
      mode: "custom_dir",
      customDir: "D:/frida/logs",
      maxFileMb: 20
    });
  });
});

describe("preview live-session fixtures", () => {
  it("answers every rpc, eval, export, and log-export command", () => {
    const call = previewResponse("session_call_rpc", {
      sessionId: "preview-session-1",
      method: "ping",
      args: [1]
    });
    assert.equal(typeof call, "string");
    assert.ok(String(call).includes("ping"));

    const evaluated = previewResponse("session_eval", {
      sessionId: "preview-session-1",
      code: "1 + 1"
    });
    assert.equal(typeof evaluated, "string");
    assert.ok(String(evaluated).includes("1 + 1"));

    const exports = previewResponse("session_rpc_exports", {
      sessionId: "preview-session-1"
    });
    assert.equal(exports.length, 2);
    assert.ok(exports.every((name) => name.includes("preview")));

    const auto = previewResponse("session_export_logs", { sessionId: "preview-session-1" });
    assert.ok(auto.path.endsWith(".log"));
    assert.equal(typeof auto.lines, "number");
    assert.equal(typeof auto.bytes, "number");

    const explicit = previewResponse("session_export_logs", {
      sessionId: "preview-session-1",
      destination: "D:/frida/session.log"
    });
    assert.equal(explicit.path, "D:/frida/session.log");
  });

  it("persists the extra CLI flags a profile save carried", () => {
    const saved = previewResponse("profile_save", {
      name: "Preview profile",
      extraArgs: ["--runtime=v8", "-o", "out.log"]
    });

    assert.deepEqual(saved.extraArgs, ["--runtime=v8", "-o", "out.log"]);
    assert.deepEqual(
      previewResponse("profile_list", null)[0]?.extraArgs,
      ["--runtime=v8", "-o", "out.log"]
    );
  });

  it("mints a new session id on restart, as the bridge does", () => {
    const restarted = previewResponse("session_restart", { sessionId: "preview-session-1" });

    assert.notEqual(restarted.sessionId, "preview-session-1");
  });
});

/** Saves a connection and leaves the fixture in that mode for the next call. */
function saveConnection(mode: "usb" | "remote" | "gadget", remoteHost = ""): void {
  const settings = previewResponse("settings_get", null);
  previewResponse("settings_save", { ...settings, connection: { mode, remoteHost, token: "" } });
}

describe("preview remote and gadget fixtures", () => {
  it("answers device_apps for an endpoint with no serial", () => {
    saveConnection("remote", "10.0.0.5:7891");

    const apps = previewResponse("device_apps", { serial: "", includeSystem: false });

    assert.equal(apps.length, 2);
    assert.ok(apps.every((entry) => entry.package.startsWith("com.example.")));
    assert.equal(
      previewResponse("server_status", { serial: "" }).path,
      "remote://10.0.0.5:7891"
    );
  });

  it("answers device_apps for a named endpoint even in USB mode", () => {
    saveConnection("usb");

    const apps = previewResponse("device_apps", {
      serial: "",
      remoteHost: "10.0.0.5:7891"
    });

    assert.equal(apps.length, 2);
  });

  it("still answers no device for a serial-less USB request", () => {
    saveConnection("usb");

    assert.deepEqual(previewResponse("device_apps", { serial: "" }), []);
    assert.equal(previewResponse("device_apps", { serial: "PREVIEW0001" }).length, 2);
  });

  it("reports a saved gadget endpoint, its one process, and a gadget pre-flight", () => {
    saveConnection("gadget");

    const status = previewResponse("server_status", { serial: "" });
    assert.equal(status.state, "running");
    assert.equal(status.path, "gadget://127.0.0.1:27042");

    const session = previewResponse("session_start", {
      isGadget: true,
      mode: "attach",
      targetKind: "name",
      target: "",
      scriptSource: "console.log(1);\n"
    });
    assert.equal(session.serial, "gadget:127.0.0.1:27042");
    assert.equal(session.mode, "attach");
    assert.equal(session.target, "Gadget");

    const report = previewResponse("preflight_run", { isGadget: true });
    assert.equal(report.deviceSerial, "gadget:127.0.0.1:27042");
    assert.ok(report.checks.some((check) => check.id === "device" && check.status === "pass"));
  });

  it("accepts an explicit gadget request without saving the mode", () => {
    saveConnection("usb");

    // An explicit `isGadget` is enough for the calls that carry one, and the
    // endpoint falls back to the loopback port Frida's Gadget names.
    const report = previewResponse("preflight_run", { isGadget: true });
    assert.equal(report.deviceSerial, "gadget:127.0.0.1:27042");

    const session = previewResponse("session_start", {
      isGadget: true,
      mode: "attach",
      targetKind: "name",
      target: "Gadget",
      scriptSource: "console.log(1);\n"
    });
    assert.equal(session.serial, "gadget:127.0.0.1:27042");

    // USB mode still answers as a device, so the gadget branch stays opt-in.
    assert.equal(
      previewResponse("server_status", { serial: "" }).path,
      "/data/local/tmp/frida-server"
    );
  });
});
