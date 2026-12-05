import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import {
  cycleLocale,
  initLocale,
  localeMode,
  resolvedLocale,
  setLocale,
  t,
  tDynamic
} from "./locale.ts";

describe("locale store", () => {
  beforeEach(() => {
    setLocale("system");
  });

  it("switches reactively between Simplified Chinese and English", () => {
    setLocale("zh-CN");
    assert.equal(localeMode.value, "zh-CN");
    assert.equal(resolvedLocale.value, "zh-CN");
    assert.equal(t("settings.title"), "设置");
    assert.equal(t("settings.language"), "界面语言");

    setLocale("en");
    assert.equal(localeMode.value, "en");
    assert.equal(resolvedLocale.value, "en");
    assert.equal(t("settings.title"), "Settings");
    assert.equal(t("settings.language"), "Language");
  });

  it("cycles through system, zh-CN, and en in order", () => {
    setLocale("system");
    assert.equal(cycleLocale(), "zh-CN");
    assert.equal(cycleLocale(), "en");
    assert.equal(cycleLocale(), "system");
  });

  it("falls back cleanly for unknown dynamic keys", () => {
    setLocale("zh-CN");
    assert.equal(tDynamic("settings.title", "Fallback"), "设置");
    assert.equal(tDynamic("does.not.exist", "Fallback"), "Fallback");
  });

  it("translates the About and connection copy in both languages", () => {
    setLocale("zh-CN");
    assert.equal(t("settings.tab.about"), "关于");
    assert.equal(t("settings.connection.save"), "保存连接");
    assert.equal(t("settings.about.check"), "检查更新");

    setLocale("en");
    assert.equal(t("settings.tab.about"), "About");
    assert.equal(t("settings.connection.save"), "Save connection");
    assert.equal(t("settings.about.check"), "Check for updates");
  });

  it("initialises safely in a headless test environment", () => {
    assert.doesNotThrow(() => initLocale());
    assert.ok(resolvedLocale.value === "zh-CN" || resolvedLocale.value === "en");
  });
});
