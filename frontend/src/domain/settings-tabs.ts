/**
 * Settings dialog tabs, as data.
 *
 * The dialog renders the list; the workbench store owns which one is selected,
 * so a recovery action ("fetch the server artifact") can open the dialog on the
 * right tab without the store importing a component. Same shape as
 * `sections.ts`, because it is the same kind of catalog.
 */

export type SettingsTabId =
  | "general"
  | "toolchain"
  | "server"
  | "mcp"
  | "diagnostics"
  | "about";

export interface SettingsTab {
  id: SettingsTabId;
  label: string;
  summary: string;
}

/** The tab the dialog opens on when nothing asks for a specific one. */
export const DEFAULT_SETTINGS_TAB: SettingsTabId = "general";

export const SETTINGS_TABS: readonly SettingsTab[] = [
  {
    id: "general",
    label: "General",
    summary: "Theme and the pre-inject gate"
  },
  {
    id: "toolchain",
    label: "Toolchain",
    summary: "Where adb and frida resolve from, and managed installs"
  },
  {
    id: "server",
    label: "Server cache",
    summary: "One verified frida-server ABI, fetched on demand"
  },
  {
    id: "mcp",
    label: "MCP",
    summary: "Built-in MCP server for external AI agents"
  },
  {
    id: "diagnostics",
    label: "Diagnostics",
    summary: "Export a redacted support bundle"
  },
  {
    id: "about",
    label: "About",
    summary: "Version, software update, and the project's links"
  }
];

/** True for a value a caller may have received from outside the catalog. */
export function isSettingsTab(value: string): value is SettingsTabId {
  return SETTINGS_TABS.some((tab) => tab.id === value);
}

/**
 * Tool names a recovery action may carry as its subject.
 *
 * `core/toolchain.rs` attaches `with_target(tool.name())` to every `OpenSettings`
 * action a toolchain failure offers, and `Tool::name` is `adb`, `frida`, or
 * `frida-ps`; the store spelling `frida_ps` is accepted beside it so the mapping
 * does not depend on which side named the tool. None of these is a tab id, so
 * without this list the button would land on General and the user would have to
 * find the toolchain panel themselves.
 */
const TOOL_TARGETS: readonly string[] = ["adb", "frida", "frida-ps", "frida_ps"];

/**
 * The tab an `open_settings` recovery target asks for.
 *
 * Accepts a tab id directly (a caller may name `diagnostics`), reads a tool name
 * as the toolchain tab, and falls back to the default tab for a missing or
 * unrecognised subject — a serial, an unknown id — because opening Settings on
 * General is still an improvement over a dead button.
 */
export function settingsTabForTarget(target: string | null): SettingsTabId {
  if (target === null) {
    return DEFAULT_SETTINGS_TAB;
  }

  const normalized = target.trim().toLowerCase();
  if (normalized === "") {
    return DEFAULT_SETTINGS_TAB;
  }

  if (isSettingsTab(normalized)) {
    return normalized;
  }

  return TOOL_TARGETS.includes(normalized) ? "toolchain" : DEFAULT_SETTINGS_TAB;
}

/** The label a tab renders, falling back to General for an unknown id. */
export function settingsTabLabel(id: SettingsTabId): string {
  return SETTINGS_TABS.find((tab) => tab.id === id)?.label ?? "General";
}
