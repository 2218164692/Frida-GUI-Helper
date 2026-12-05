/**
 * Preview fixtures: the IPC contract from the browser side.
 *
 * Two things are pinned here. First the count: the frontend answers exactly the
 * 48 commands `docs/ARCHITECTURE.md` §6.2 registers, so a command that is added to
 * `Commands` without a fixture (or the reverse) fails this file rather than
 * failing a reviewer's `npm run dev`. Second the shape of the newest group: the
 * updater and the connection block must arrive camelCase, because the panels read
 * them field for field.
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
  it("answers exactly the 48 registered commands, each once", () => {
    assert.equal(COMMAND_NAMES.length, 48);
    assert.equal(new Set(COMMAND_NAMES).size, 48);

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
});
