/**
 * Tri-state locale store: `system` (default), `zh-CN`, `en`.
 *
 * Mirrors `stores/theme.ts`: owns the single reactive copy of the preference,
 * persists it best-effort to `localStorage`, updates `<html lang="...">`, and
 * exposes `t(key, params)` for immediate reactive re-rendering with zero reload.
 */

import { computed, readonly, ref } from "vue";
import {
  LOCALE_MODES,
  hasMessageKey,
  parseLocaleMode,
  resolveLocale,
  translate,
  type LocaleMode,
  type MessageKey,
  type ResolvedLocale
} from "../domain/i18n";

const STORAGE_KEY = "frida-gui.locale";

function readHostLanguages(): string[] {
  if (typeof navigator === "undefined") {
    return [];
  }

  if (Array.isArray(navigator.languages) && navigator.languages.length > 0) {
    return [...navigator.languages];
  }

  return typeof navigator.language === "string" ? [navigator.language] : [];
}

function readStoredMode(): LocaleMode {
  if (typeof window === "undefined") {
    return "system";
  }

  try {
    return parseLocaleMode(window.localStorage.getItem(STORAGE_KEY));
  } catch {
    return "system";
  }
}

const mode = ref<LocaleMode>(readStoredMode());
const hostLanguages = ref<string[]>(readHostLanguages());

const resolved = computed<ResolvedLocale>(() => resolveLocale(mode.value, hostLanguages.value));

function apply(): void {
  if (typeof document === "undefined") {
    return;
  }

  document.documentElement.lang = resolved.value;
}

/** Applies the stored locale preference to `<html lang>` on boot. */
export function initLocale(): void {
  hostLanguages.value = readHostLanguages();
  apply();
}

/** Sets and persists the language preference; repaints immediately. */
export function setLocale(next: LocaleMode): void {
  mode.value = next;
  apply();

  if (typeof window === "undefined") {
    return;
  }

  try {
    window.localStorage.setItem(STORAGE_KEY, next);
  } catch {
    // Persistence is best-effort; the active session still switches cleanly.
  }
}

/** Advances system → zh-CN → en → system. */
export function cycleLocale(): LocaleMode {
  const next = LOCALE_MODES[(LOCALE_MODES.indexOf(mode.value) + 1) % LOCALE_MODES.length] ?? "system";
  setLocale(next);
  return next;
}

/** Translates a typed key against the active reactive locale. */
export function t(key: MessageKey, params?: Record<string, string | number>): string {
  return translate(resolved.value, key, params);
}

/** Looks up a dynamic key with a fallback string when absent from the catalog. */
export function tDynamic(
  key: string,
  fallback: string,
  params?: Record<string, string | number>
): string {
  return hasMessageKey(key) ? translate(resolved.value, key, params) : fallback;
}

export const localeMode = readonly(mode);
export const resolvedLocale = readonly(resolved);
export type { LocaleMode, MessageKey, ResolvedLocale };
