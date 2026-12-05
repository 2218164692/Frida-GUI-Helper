/**
 * Ctrl+K catalog: the eighteen allowlisted operations plus the navigation
 * actions, as one ordered list of rows (docs/ARCHITECTURE.md §7.5).
 *
 * Three rules keep the palette honest:
 *
 * - **The ids are the wire form.** Every operation row carries one of the
 *   eighteen `OperationId` values, so a typo is a type error rather than a
 *   `params_invalid` at runtime. The list is the same order the Rust
 *   `OperationId::ALL` uses, and `command-catalog.test.ts` pins the coverage.
 * - **Availability is a predicate, not a toast.** `enabled(state)` answers
 *   whether the backend would accept the call: a device-bound operation needs a
 *   serial, exactly as `operations::run` refuses one without it. The three
 *   device-free ids — `toolchain-report`, `frida-devices`, `frida-smoke-usb` —
 *   stay enabled with no device selected.
 * - **Pure.** `run(context)` receives the two effects it may perform — run an
 *   operation, run a navigation action — so the catalog never imports a store,
 *   `ipc/client.ts`, or Vue, and is unit tested with plain fakes.
 */

import type { OperationId, OperationOutput } from "../ipc/types";

/** Groups in rendering order; `Navigation` always renders last. */
export const PALETTE_GROUPS = [
  "Diagnostics",
  "Server",
  "Device",
  "Run",
  "Navigation"
] as const;

export type PaletteGroup = (typeof PALETTE_GROUPS)[number];

/** A workbench action that is not a backend operation, so it has no device. */
export type NavigationAction =
  | "toggle-sidebar"
  | "toggle-terminal"
  | "cycle-theme"
  | "cycle-locale"
  | "clear-terminal"
  | "save-profile"
  | "run-last-profile"
  | "run-preflight"
  | "open-codeshare"
  | "open-settings"
  | "open-mcp-settings"
  | "export-bundle"
  | "check-updates";

/**
 * What decides availability. One field, because that is exactly what the
 * backend refuses on: a device-bound operation without a serial is
 * `params_invalid` before anything is spawned.
 */
export interface PaletteState {
  /** Serial of the selected device, or `null` when none is selected. */
  serial: string | null;
}

/** The two effects a row may perform, supplied by `stores/palette.ts`. */
export interface PaletteContext extends PaletteState {
  runOperation(
    id: OperationId,
    serial: string | null
  ): Promise<OperationOutput | null>;
  navigate(action: NavigationAction): Promise<void> | void;
}

/** One palette row. */
export interface PaletteCommand {
  /** The operation id, or a `nav-` id for a navigation row. */
  id: string;
  title: string;
  description: string;
  group: PaletteGroup;
  keywords: readonly string[];
  /** Mirrors `OperationId::requires_device`, and the nav rows that need one. */
  requiresDevice: boolean;
  enabled(state: PaletteState): boolean;
  /** The hint a disabled row shows; `null` when the row can run. */
  disabledReason(state: PaletteState): string | null;
  run(context: PaletteContext): Promise<void> | void;
}

/** Shown by every device-bound row while no device is selected. */
export const DEVICE_REQUIRED_REASON = "Select an Android device in the sidebar first";

/**
 * The three ids `operations::run` accepts without a serial.
 *
 * Kept beside the catalog so the frontend can never gate them shut: v1.0.9
 * marked them `RequiresDevice: false` because they describe this host or let
 * the Frida CLI pick the only attached device itself.
 */
export const DEVICE_FREE_OPERATIONS: readonly OperationId[] = [
  "toolchain-report",
  "frida-devices",
  "frida-smoke-usb"
];

interface CommandSpec {
  id: string;
  title: string;
  description: string;
  group: PaletteGroup;
  keywords: readonly string[];
  requiresDevice?: boolean;
}

function deviceReason(requiresDevice: boolean, state: PaletteState): string | null {
  return requiresDevice && state.serial === null ? DEVICE_REQUIRED_REASON : null;
}

function operationCommand(spec: CommandSpec & { id: OperationId }): PaletteCommand {
  const requiresDevice = spec.requiresDevice ?? true;

  return {
    ...spec,
    requiresDevice,
    disabledReason: (state) => deviceReason(requiresDevice, state),
    enabled: (state) => deviceReason(requiresDevice, state) === null,
    run: async (context) => {
      // The result's summary is the terminal's business (`stores/palette.ts`
      // reports a failure); a row only has to dispatch the id and serial.
      await context.runOperation(spec.id, context.serial);
    }
  };
}

function navigationCommand(
  spec: CommandSpec & { action: NavigationAction }
): PaletteCommand {
  const requiresDevice = spec.requiresDevice ?? false;

  return {
    id: spec.id,
    title: spec.title,
    description: spec.description,
    group: "Navigation",
    keywords: spec.keywords,
    requiresDevice,
    disabledReason: (state) => deviceReason(requiresDevice, state),
    enabled: (state) => deviceReason(requiresDevice, state) === null,
    run: (context) => context.navigate(spec.action)
  };
}

/**
 * The eighteen v1.0.9 operations.
 *
 * The order is `OperationId::ALL`: the four diagnostics first, then the device
 * server, the device-level probes, and the two target listings.
 */
export const OPERATION_COMMANDS: readonly PaletteCommand[] = [
  operationCommand({
    id: "device-abi",
    title: "Device ABI",
    description: "Read ro.product.cpu.abi to pick the right frida-server ABI.",
    group: "Diagnostics",
    keywords: ["abi", "architecture", "cpu", "getprop", "arm64", "x86"]
  }),
  operationCommand({
    id: "android-version",
    title: "Android version",
    description: "Android release and SDK level, for compatibility questions.",
    group: "Diagnostics",
    keywords: ["android", "release", "sdk", "os", "version", "getprop"]
  }),
  operationCommand({
    id: "root-check",
    title: "Root check",
    description: "Confirm the device shell is root before starting the server.",
    group: "Diagnostics",
    keywords: ["root", "su", "id", "privilege", "permission"]
  }),
  operationCommand({
    id: "toolchain-report",
    title: "Toolchain report",
    description: "Where adb, frida, and frida-ps resolved from on this host.",
    group: "Diagnostics",
    keywords: ["toolchain", "adb", "frida", "path", "version", "host"],
    requiresDevice: false
  }),
  operationCommand({
    id: "frida-server-pid",
    title: "frida-server PID",
    description: "pidof frida-server, which proves the device server is up.",
    group: "Server",
    keywords: ["pid", "pidof", "process", "running", "daemon"]
  }),
  operationCommand({
    id: "frida-server-user",
    title: "frida-server user",
    description: "Identity the device server runs as; injection usually needs root.",
    group: "Server",
    keywords: ["user", "uid", "identity", "root", "owner"]
  }),
  operationCommand({
    id: "frida-server-path",
    title: "frida-server path",
    description: "Remote path of the device server binary.",
    group: "Server",
    keywords: ["path", "binary", "file", "remote", "location"]
  }),
  operationCommand({
    id: "frida-server-version",
    title: "frida-server version",
    description: "Device server version beside the desktop CLI version.",
    group: "Server",
    keywords: ["version", "mismatch", "compat", "build"]
  }),
  operationCommand({
    id: "frida-compat-report",
    title: "Frida compatibility report",
    description: "Android, ABI, SELinux, both versions, and all seven checks.",
    group: "Server",
    keywords: ["compat", "compatibility", "selinux", "preflight", "report", "versions"]
  }),
  operationCommand({
    id: "frida-server-start",
    title: "Start frida-server",
    description: "Push when needed, launch, and re-probe the device server.",
    group: "Server",
    keywords: ["start", "launch", "push", "spawn", "server"]
  }),
  operationCommand({
    id: "frida-server-stop",
    title: "Stop frida-server",
    description: "Stop every device server process.",
    group: "Server",
    keywords: ["stop", "kill", "shutdown", "terminate"]
  }),
  operationCommand({
    id: "frida-server-log",
    title: "frida-server log",
    description: "Tail of /data/local/tmp/frida-server.log.",
    group: "Server",
    keywords: ["log", "tail", "logfile", "crash", "server"]
  }),
  operationCommand({
    id: "frida-logcat",
    title: "Frida logcat",
    description: "Recent logcat lines that mention Frida or a denial.",
    group: "Device",
    keywords: ["logcat", "adb", "log", "avc", "denied", "ptrace"]
  }),
  operationCommand({
    id: "adb-forward-frida",
    title: "Forward Frida ports",
    description: "Forward 27042 and 27043 over USB.",
    group: "Device",
    keywords: ["forward", "port", "usb", "tcp", "27042", "27043"]
  }),
  operationCommand({
    id: "frida-devices",
    title: "Frida devices",
    description: "frida-ls-devices, which proves the Frida transport works.",
    group: "Device",
    keywords: ["devices", "ls-devices", "transport", "usb", "enumerate"],
    requiresDevice: false
  }),
  operationCommand({
    id: "frida-smoke-usb",
    title: "Frida USB smoke test",
    description: "frida-ps -U, the official smoke test against the only device.",
    group: "Device",
    keywords: ["smoke", "test", "ps", "usb", "verify"],
    requiresDevice: false
  }),
  operationCommand({
    id: "frida-processes",
    title: "Frida processes",
    description: "frida-ps -D <serial>: the process list to attach to.",
    group: "Run",
    keywords: ["processes", "ps", "attach", "target", "list"]
  }),
  operationCommand({
    id: "frida-apps",
    title: "Frida apps",
    description: "frida-ps -D <serial> -a: installed apps to spawn.",
    group: "Run",
    keywords: ["apps", "applications", "spawn", "target", "packages"]
  })
];

/** Workbench navigation rows; they do not count toward the eighteen. */
export const NAVIGATION_COMMANDS: readonly PaletteCommand[] = [
  navigationCommand({
    id: "nav-toggle-sidebar",
    action: "toggle-sidebar",
    title: "Toggle sidebar",
    description: "Collapse or expand the left rail.",
    group: "Navigation",
    keywords: ["sidebar", "rail", "collapse", "expand", "layout"]
  }),
  navigationCommand({
    id: "nav-toggle-terminal",
    action: "toggle-terminal",
    title: "Toggle terminal drawer",
    description: "Collapse or expand the log drawer.",
    group: "Navigation",
    keywords: ["terminal", "drawer", "logs", "panel", "collapse"]
  }),
  navigationCommand({
    id: "nav-cycle-theme",
    action: "cycle-theme",
    title: "Switch theme",
    description: "Cycle dark, light, and system.",
    group: "Navigation",
    keywords: ["theme", "dark", "light", "system", "appearance"]
  }),
  navigationCommand({
    id: "nav-cycle-locale",
    action: "cycle-locale",
    title: "Switch language",
    description: "Cycle system, Simplified Chinese, and English.",
    group: "Navigation",
    keywords: ["language", "locale", "i18n", "chinese", "english", "中文", "语言"]
  }),
  navigationCommand({
    id: "nav-clear-terminal",
    action: "clear-terminal",
    title: "Clear terminal log",
    description: "Drop the application log lines the drawer is showing.",
    group: "Navigation",
    keywords: ["clear", "terminal", "log", "reset", "clean"]
  }),
  navigationCommand({
    id: "nav-save-profile",
    action: "save-profile",
    title: "Save run profile",
    description: "Store the current target, mode, and script as a profile.",
    group: "Navigation",
    keywords: ["profile", "save", "configuration", "run"],
    requiresDevice: true
  }),
  navigationCommand({
    id: "nav-run-last-profile",
    action: "run-last-profile",
    title: "Run last profile",
    description: "Re-run the profile that ran last, through the same pre-flight gate as Inject.",
    group: "Navigation",
    keywords: ["profile", "run", "last", "repeat", "again", "one-click"]
  }),
  navigationCommand({
    id: "nav-run-preflight",
    action: "run-preflight",
    title: "Run pre-flight checks",
    description: "Open the seven checks and their repairs.",
    group: "Navigation",
    keywords: ["preflight", "checks", "diagnose", "repair", "health"],
    requiresDevice: true
  }),
  navigationCommand({
    id: "nav-open-codeshare",
    action: "open-codeshare",
    title: "Open CodeShare browser",
    description: "Browse community scripts, read the source, and trust it by fingerprint.",
    group: "Navigation",
    keywords: ["codeshare", "community", "third-party", "share", "review", "trust", "fingerprint"]
  }),
  navigationCommand({
    id: "nav-open-settings",
    action: "open-settings",
    title: "Open settings",
    description: "Theme, toolchain overrides, mirror and proxy, the server cache, and diagnostics.",
    group: "Navigation",
    keywords: [
      "settings",
      "preferences",
      "toolchain",
      "mirror",
      "proxy",
      "managed",
      "override"
    ]
  }),
  navigationCommand({
    id: "nav-open-mcp",
    action: "open-mcp-settings",
    title: "Open MCP server settings",
    description: "Start the built-in endpoint, rotate its bearer token, and copy a client configuration.",
    group: "Navigation",
    keywords: ["mcp", "agent", "server", "endpoint", "token", "claude", "cursor", "codex"],
    requiresDevice: false
  }),
  navigationCommand({
    id: "nav-export-bundle",
    action: "export-bundle",
    title: "Export diagnostic bundle",
    description: "Open the bundle export in Settings: choose a destination, then write the redacted archive.",
    group: "Navigation",
    keywords: ["bundle", "diagnostics", "export", "support", "redacted", "archive", "logs"]
  }),
  navigationCommand({
    id: "nav-check-updates",
    action: "check-updates",
    title: "Check for updates",
    description: "Open the About tab, where the release feed is checked and a verified installer is installed.",
    group: "Navigation",
    keywords: ["update", "upgrade", "release", "version", "about", "installer", "download"]
  })
];

/** Everything the palette lists, operations first. */
export const COMMAND_CATALOG: readonly PaletteCommand[] = [
  ...OPERATION_COMMANDS,
  ...NAVIGATION_COMMANDS
];

/** Looks up one row by id; `undefined` for an id the catalog does not carry. */
export function commandById(id: string): PaletteCommand | undefined {
  return COMMAND_CATALOG.find((command) => command.id === id);
}

function normalize(value: string): string {
  return value.toLowerCase();
}

function wordStarts(text: string, prefix: string): boolean {
  return text.split(/[^a-z0-9]+/).some((word) => word.startsWith(prefix));
}

/**
 * Ranks one row against a query, or rejects it.
 *
 * Every whitespace-separated token must appear in the id, title, keywords, or
 * description, so "server pid" narrows instead of broadening. The score only
 * decides order within a match: 0 title/id prefix, 1 word or keyword prefix,
 * 2 substring in the searchable fields, 3 substring only in the description.
 */
function score(command: PaletteCommand, tokens: readonly string[], query: string): number | null {
  const id = normalize(command.id);
  const title = normalize(command.title);
  const description = normalize(command.description);
  const keywords = command.keywords.map(normalize);
  const haystack = [id, title, ...keywords].join(" ");

  for (const token of tokens) {
    if (!haystack.includes(token) && !description.includes(token)) {
      return null;
    }
  }

  if (id.startsWith(query) || title.startsWith(query)) {
    return 0;
  }

  const first = tokens[0] ?? query;

  if (
    wordStarts(id, first) ||
    wordStarts(title, first) ||
    keywords.some((keyword) => keyword.startsWith(first))
  ) {
    return 1;
  }

  return haystack.includes(query) ? 2 : 3;
}

/**
 * The palette's instant search.
 *
 * An empty or whitespace-only query returns the catalog in its documented order,
 * so simply opening the palette is a stable, reviewable list.
 */
export function filterCommands(query: string): PaletteCommand[] {
  const trimmed = query.trim();

  if (trimmed === "") {
    return [...COMMAND_CATALOG];
  }

  const normalized = normalize(trimmed);
  const tokens = normalized.split(/\s+/);

  return COMMAND_CATALOG.map((command, index) => ({
    command,
    index,
    rank: score(command, tokens, normalized)
  }))
    .filter(
      (entry): entry is { command: PaletteCommand; index: number; rank: number } =>
        entry.rank !== null
    )
    .sort((left, right) => left.rank - right.rank || left.index - right.index)
    .map((entry) => entry.command);
}

/** One rendered section: a group and the rows it retained. */
export interface CommandGroup {
  group: PaletteGroup;
  commands: PaletteCommand[];
}

/**
 * Splits rows into the rendered sections, in `PALETTE_GROUPS` order.
 *
 * Empty groups are dropped, so a filtered list has no blank headings.
 */
export function groupCommands(
  commands: readonly PaletteCommand[]
): CommandGroup[] {
  return PALETTE_GROUPS.map((group) => ({
    group,
    commands: commands.filter((command) => command.group === group)
  })).filter((section) => section.commands.length > 0);
}

/** One rendered layout: the sections, and the exact order they read in. */
export interface CommandLayout {
  sections: CommandGroup[];
  rows: PaletteCommand[];
}

/**
 * The palette's single source of visual order.
 *
 * Rendering walks `sections`, the keyboard walks `rows`. Because both come from
 * this one call, `rows[i]` is always the row painted at position `i`. The order
 * `filterCommands` returns is deliberately *not* usable for indexing: grouping
 * reorders rows across sections, so stepping that list makes the highlight jump
 * backwards when a query matches rows in several groups.
 */
export function layoutCommands(query: string): CommandLayout {
  const sections = groupCommands(filterCommands(query));

  return { sections, rows: sections.flatMap((section) => section.commands) };
}

/**
 * The row a keyboard reveal should land on: the first runnable row, or the
 * first row when every match is disabled.
 */
export function firstEnabledIndex(
  commands: readonly PaletteCommand[],
  state: PaletteState
): number {
  const index = commands.findIndex((command) => command.enabled(state));
  return index === -1 ? 0 : index;
}

/** The next runnable row in `delta` direction, wrapping, or the current one. */
export function stepEnabledIndex(
  commands: readonly PaletteCommand[],
  from: number,
  delta: 1 | -1,
  state: PaletteState
): number {
  const total = commands.length;
  if (total === 0) {
    return 0;
  }

  for (let step = 1; step <= total; step += 1) {
    const candidate = (((from + delta * step) % total) + total) % total;
    const command = commands[candidate];
    if (command !== undefined && command.enabled(state)) {
      return candidate;
    }
  }

  return from;
}
