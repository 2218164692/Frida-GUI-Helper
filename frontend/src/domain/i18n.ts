/**
 * Pure localization primitives: locale resolution, message lookup, and
 * `{placeholder}` interpolation.
 *
 * Pure module — imports no Vue and no browser globals, so every rule is unit
 * tested directly and zero third-party i18n dependencies are needed.
 */

import { MESSAGES_EN, type MessageKey } from "./messages-en";
import { MESSAGES_ZH } from "./messages-zh";

export type { MessageKey };

/** User-selectable language preference; `system` follows the host locale. */
export type LocaleMode = "system" | "zh-CN" | "en";

/** Concrete dictionary language actually rendered on screen. */
export type ResolvedLocale = "zh-CN" | "en";

export const LOCALE_MODES: readonly LocaleMode[] = ["system", "zh-CN", "en"];

const CATALOGS: Record<ResolvedLocale, Record<MessageKey, string>> = {
  en: MESSAGES_EN,
  "zh-CN": MESSAGES_ZH
};

/** Parses a persisted string into a supported preference, falling back to `system`. */
export function parseLocaleMode(raw: string | null | undefined): LocaleMode {
  return LOCALE_MODES.find((candidate) => candidate === raw) ?? "system";
}

/**
 * Resolves `system` against the host's language tags (`navigator.languages` /
 * `navigator.language`). Any `zh*` tag resolves to `zh-CN`; everything else
 * resolves to `en`.
 */
export function resolveLocale(
  mode: LocaleMode,
  hostLanguages: readonly string[] = []
): ResolvedLocale {
  if (mode !== "system") {
    return mode;
  }

  for (const tag of hostLanguages) {
    const normalized = tag.trim().toLowerCase();
    if (normalized === "") {
      continue;
    }
    if (normalized === "zh" || normalized.startsWith("zh-")) {
      return "zh-CN";
    }
    return "en";
  }

  return "en";
}

/** Replaces `{name}` placeholders without evaluating or escaping HTML. */
export function formatMessage(
  template: string,
  params?: Record<string, string | number>
): string {
  if (params === undefined) {
    return template;
  }

  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
}

/** Looks up one key in `locale` and formats any `{placeholder}` arguments. */
export function translate(
  locale: ResolvedLocale,
  key: MessageKey,
  params?: Record<string, string | number>
): string {
  const template = CATALOGS[locale][key] ?? MESSAGES_EN[key];
  return formatMessage(template, params);
}

/** True when `key` exists in the catalog (useful for dynamic id lookups). */
export function hasMessageKey(key: string): key is MessageKey {
  return Object.prototype.hasOwnProperty.call(MESSAGES_EN, key);
}
