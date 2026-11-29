/**
 * Tri-state theme store: `dark` (default), `light`, `system`.
 *
 * The store owns the only copy of the preference. It writes `data-theme` on
 * <html>, which is exactly what `styles/tokens.css` keys off; components never
 * branch on the theme and never carry colour values.
 */

import { computed, readonly, ref } from "vue";

export type ThemeMode = "dark" | "light" | "system";
export type ResolvedTheme = "dark" | "light";

const STORAGE_KEY = "frida-gui.theme";
const DARK_QUERY = "(prefers-color-scheme: dark)";
const MODES: readonly ThemeMode[] = ["dark", "light", "system"];

const media = typeof window === "undefined" ? null : window.matchMedia(DARK_QUERY);

function readStoredMode(): ThemeMode {
  if (typeof window === "undefined") {
    return "dark";
  }

  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    return MODES.find((candidate) => candidate === stored) ?? "dark";
  } catch {
    // Private mode or storage disabled: the in-memory preference still works.
    return "dark";
  }
}

const mode = ref<ThemeMode>(readStoredMode());
const systemPrefersDark = ref(media?.matches ?? true);

const resolved = computed<ResolvedTheme>(() =>
  mode.value === "system" ? (systemPrefersDark.value ? "dark" : "light") : mode.value
);

let listening = false;

function apply(): void {
  if (typeof document === "undefined") {
    // No document (a headless test, a non-DOM runner): the preference still
    // resolves, so a store test can assert on `themeMode` without a browser.
    return;
  }

  const root = document.documentElement;
  root.dataset.theme = resolved.value;
  root.style.colorScheme = resolved.value;
}

/** Applies the stored preference and starts following the OS setting. */
export function initTheme(): void {
  apply();

  if (listening || media === null) {
    return;
  }

  listening = true;
  media.addEventListener("change", (event) => {
    systemPrefersDark.value = event.matches;
    apply();
  });
}

/** Sets and persists the preference. */
export function setTheme(next: ThemeMode): void {
  mode.value = next;
  apply();

  try {
    window.localStorage.setItem(STORAGE_KEY, next);
  } catch {
    // Persistence is best-effort; the session still switches correctly.
  }
}

/** Advances dark → light → system → dark. */
export function cycleTheme(): ThemeMode {
  const next = MODES[(MODES.indexOf(mode.value) + 1) % MODES.length] ?? "dark";
  setTheme(next);
  return next;
}

export const themeMode = readonly(mode);
export const resolvedTheme = readonly(resolved);
