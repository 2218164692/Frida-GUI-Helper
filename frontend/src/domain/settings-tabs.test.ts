/**
 * Settings tab catalog: six tabs in a fixed order, and the mapping a recovery
 * action uses to land on the right one.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  DEFAULT_SETTINGS_TAB,
  SETTINGS_TABS,
  isSettingsTab,
  settingsTabForTarget,
  settingsTabLabel
} from "./settings-tabs.ts";

describe("settings tabs", () => {
  it("lists the six tabs in rendering order, About last", () => {
    assert.deepEqual(
      SETTINGS_TABS.map((tab) => tab.id),
      ["general", "toolchain", "server", "mcp", "diagnostics", "about"]
    );
    assert.equal(SETTINGS_TABS.length, 6);
    assert.equal(SETTINGS_TABS[SETTINGS_TABS.length - 1]?.id, "about");
  });

  it("gives every tab a non-empty label and summary", () => {
    for (const tab of SETTINGS_TABS) {
      assert.ok(tab.label.trim().length > 0, `empty label for ${tab.id}`);
      assert.ok(tab.summary.trim().length > 0, `empty summary for ${tab.id}`);
    }
  });

  it("opens on General when nothing asks for a tab", () => {
    assert.equal(DEFAULT_SETTINGS_TAB, "general");
  });

  it("recognises the About tab as a catalog id", () => {
    assert.equal(isSettingsTab("about"), true);
    assert.equal(isSettingsTab("nope"), false);
    assert.equal(settingsTabLabel("about"), "About");
  });
});

describe("settingsTabForTarget", () => {
  it("reads a tab id directly", () => {
    assert.equal(settingsTabForTarget("diagnostics"), "diagnostics");
    assert.equal(settingsTabForTarget("about"), "about");
    assert.equal(settingsTabForTarget(" ABOUt "), "about");
  });

  it("reads a tool name as the toolchain tab", () => {
    for (const tool of ["adb", "frida", "frida-ps", "frida_ps", "FRIDA"]) {
      assert.equal(settingsTabForTarget(tool), "toolchain");
    }
  });

  it("falls back to General for a serial or an unknown subject", () => {
    assert.equal(settingsTabForTarget("PREVIEW0001"), "general");
    assert.equal(settingsTabForTarget(null), "general");
    assert.equal(settingsTabForTarget("   "), "general");
  });
});
