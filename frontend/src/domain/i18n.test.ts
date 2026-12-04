/**
 * Localization catalog & resolver tests.
 *
 * Guarantees key parity, placeholder parity, and deterministic host-locale
 * fallback without Vue or a browser DOM.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  formatMessage,
  parseLocaleMode,
  resolveLocale,
  translate,
  type MessageKey
} from "./i18n.ts";
import { MESSAGES_EN } from "./messages-en.ts";
import { MESSAGES_ZH } from "./messages-zh.ts";

function placeholdersOf(text: string): string[] {
  const names = new Set<string>();
  for (const match of text.matchAll(/\{([a-zA-Z0-9_]+)\}/g)) {
    if (match[1] !== undefined) {
      names.add(match[1]);
    }
  }
  return [...names].sort();
}

describe("resolveLocale", () => {
  it("resolves explicit modes without inspecting host languages", () => {
    assert.equal(resolveLocale("zh-CN", ["en-US"]), "zh-CN");
    assert.equal(resolveLocale("en", ["zh-CN"]), "en");
  });

  it("maps zh* host tags to zh-CN and others to en under system mode", () => {
    assert.equal(resolveLocale("system", ["zh-CN", "en-US"]), "zh-CN");
    assert.equal(resolveLocale("system", ["zh-Hans-CN"]), "zh-CN");
    assert.equal(resolveLocale("system", ["zh"]), "zh-CN");
    assert.equal(resolveLocale("system", ["en-US", "zh-CN"]), "en");
    assert.equal(resolveLocale("system", []), "en");
  });

  it("falls back to system for unknown stored values", () => {
    assert.equal(parseLocaleMode("zh-CN"), "zh-CN");
    assert.equal(parseLocaleMode("en"), "en");
    assert.equal(parseLocaleMode("system"), "system");
    assert.equal(parseLocaleMode("fr-FR"), "system");
    assert.equal(parseLocaleMode(null), "system");
  });
});

describe("message catalogs", () => {
  it("keeps identical keys, non-empty strings, and matching placeholders across en and zh-CN", () => {
    const enKeys = Object.keys(MESSAGES_EN).sort() as MessageKey[];
    const zhKeys = Object.keys(MESSAGES_ZH).sort() as MessageKey[];

    assert.deepEqual(zhKeys, enKeys);

    for (const key of enKeys) {
      const en = MESSAGES_EN[key];
      const zh = MESSAGES_ZH[key];
      assert.ok(en.trim().length > 0, `empty en copy for ${key}`);
      assert.ok(zh.trim().length > 0, `empty zh-CN copy for ${key}`);
      assert.deepEqual(
        placeholdersOf(zh),
        placeholdersOf(en),
        `placeholder mismatch for ${key}: en=${en} zh=${zh}`
      );
    }
  });

  it("interpolates named placeholders cleanly", () => {
    assert.equal(formatMessage("hello {name}", { name: "frida" }), "hello frida");
    assert.equal(
      translate("zh-CN", "preflight.badge.ready", { count: 7 }),
      "预检就绪 · 7/7"
    );
    assert.equal(
      translate("en", "preflight.badge.ready", { count: 7 }),
      "Pre-flight ready · 7/7"
    );
  });
});
