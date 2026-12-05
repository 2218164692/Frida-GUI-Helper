/**
 * Palette catalog rules: the eighteen-operation coverage, the group split, the
 * instant search, and the availability predicates.
 *
 * Pure functions tested directly — no Vue, no store, no IPC.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  COMMAND_CATALOG,
  DEVICE_FREE_OPERATIONS,
  DEVICE_REQUIRED_REASON,
  NAVIGATION_COMMANDS,
  OPERATION_COMMANDS,
  PALETTE_GROUPS,
  commandById,
  filterCommands,
  firstEnabledIndex,
  groupCommands,
  layoutCommands,
  stepEnabledIndex,
  type PaletteCommand,
  type PaletteContext,
  type PaletteState
} from "./command-catalog.ts";
import type { OperationId, OperationOutput } from "../ipc/types.ts";

/** The eighteen ids in §7.5 order, spelled out so a wiring slip fails here. */
const DOCUMENTED_IDS: readonly OperationId[] = [
  "device-abi",
  "android-version",
  "root-check",
  "toolchain-report",
  "frida-server-pid",
  "frida-server-user",
  "frida-server-path",
  "frida-server-version",
  "frida-compat-report",
  "frida-server-start",
  "frida-server-stop",
  "frida-server-log",
  "frida-logcat",
  "adb-forward-frida",
  "frida-devices",
  "frida-smoke-usb",
  "frida-processes",
  "frida-apps"
];

const NO_DEVICE: PaletteState = { serial: null };
const DEVICE: PaletteState = { serial: "emulator-5554" };

/** A context that records what a row did, instead of touching a store. */
function recorder(serial: string | null): {
  context: PaletteContext;
  operations: string[];
  actions: string[];
} {
  const operations: string[] = [];
  const actions: string[] = [];

  return {
    operations,
    actions,
    context: {
      serial,
      runOperation: async (id): Promise<OperationOutput> => {
        operations.push(id);
        return { id, ok: true, summary: id, lines: [] };
      },
      navigate: (action) => {
        actions.push(action);
      }
    }
  };
}

function titles(commands: readonly PaletteCommand[]): string[] {
  return commands.map((command) => command.id);
}

describe("operation coverage", () => {
  it("carries exactly the eighteen documented ids, in order", () => {
    assert.equal(OPERATION_COMMANDS.length, 18);
    assert.deepEqual(titles(OPERATION_COMMANDS), [...DOCUMENTED_IDS]);
  });

  it("groups every operation under one of the four operation groups", () => {
    for (const command of OPERATION_COMMANDS) {
      assert.ok(
        ["Diagnostics", "Server", "Device", "Run"].includes(command.group),
        `${command.id} is in ${command.group}`
      );
    }
  });

  it("splits the operations four / eight / four / two", () => {
    const counts = groupCommands(OPERATION_COMMANDS).map((section) => [
      section.group,
      section.commands.length
    ]);

    assert.deepEqual(counts, [
      ["Diagnostics", 4],
      ["Server", 8],
      ["Device", 4],
      ["Run", 2]
    ]);
  });

  it("keeps navigation separate from the eighteen", () => {
    assert.ok(NAVIGATION_COMMANDS.length > 0);

    for (const command of NAVIGATION_COMMANDS) {
      assert.equal(command.group, "Navigation");
      assert.ok(!DOCUMENTED_IDS.includes(command.id as OperationId), command.id);
    }

    assert.equal(COMMAND_CATALOG.length, 18 + NAVIGATION_COMMANDS.length);
    assert.equal(PALETTE_GROUPS.at(-1), "Navigation");
  });

  it("has one row per id", () => {
    const ids = titles(COMMAND_CATALOG);
    assert.equal(new Set(ids).size, ids.length);
  });

  it("finds a row by id and nothing for an unknown id", () => {
    assert.equal(commandById("frida-logcat")?.group, "Device");
    assert.equal(commandById("nav-cycle-theme")?.group, "Navigation");
    assert.equal(commandById("nav-open-codeshare")?.group, "Navigation");
    assert.equal(commandById("frida-logcat-v2"), undefined);
  });

  it("carries the CodeShare browser as a device-free navigation row", () => {
    const row = commandById("nav-open-codeshare");

    assert.ok(row !== undefined);
    assert.equal(row.requiresDevice, false);
    assert.equal(row.enabled(NO_DEVICE), true);
    assert.deepEqual(row.keywords.slice(0, 3), ["codeshare", "community", "third-party"]);
  });

  it("carries the settings, MCP, bundle export, and update rows as device-free", () => {
    for (const id of [
      "nav-open-settings",
      "nav-open-mcp",
      "nav-export-bundle",
      "nav-check-updates"
    ]) {
      const row = commandById(id);

      assert.ok(row !== undefined, id);
      assert.equal(row.group, "Navigation");
      assert.equal(row.requiresDevice, false);
      assert.equal(row.enabled(NO_DEVICE), true);
      assert.equal(row.disabledReason(NO_DEVICE), null);
    }
  });
});

describe("availability", () => {
  it("enables all eighteen once a device is selected", () => {
    for (const command of OPERATION_COMMANDS) {
      assert.equal(command.enabled(DEVICE), true, command.id);
      assert.equal(command.disabledReason(DEVICE), null, command.id);
    }
  });

  it("refuses the fifteen device-bound operations without a device", () => {
    const enabled = OPERATION_COMMANDS.filter((command) => command.enabled(NO_DEVICE));

    assert.deepEqual(titles(enabled), [...DEVICE_FREE_OPERATIONS]);
    assert.equal(DOCUMENTED_IDS.length - enabled.length, 15);

    for (const command of OPERATION_COMMANDS.filter((item) => !item.enabled(NO_DEVICE))) {
      assert.equal(command.disabledReason(NO_DEVICE), DEVICE_REQUIRED_REASON);
      assert.equal(command.requiresDevice, true);
    }
  });

  it("mirrors the backend's three device-free ids", () => {
    assert.deepEqual([...DEVICE_FREE_OPERATIONS], [
      "toolchain-report",
      "frida-devices",
      "frida-smoke-usb"
    ]);

    for (const id of DEVICE_FREE_OPERATIONS) {
      assert.equal(commandById(id)?.enabled(NO_DEVICE), true, id);
    }
  });

  it("gates the two navigation rows that capture a device", () => {
    const gated = NAVIGATION_COMMANDS.filter((command) => command.requiresDevice);

    assert.deepEqual(titles(gated), ["nav-save-profile", "nav-run-preflight"]);

    for (const command of gated) {
      assert.equal(command.enabled(NO_DEVICE), false);
      assert.equal(command.disabledReason(NO_DEVICE), DEVICE_REQUIRED_REASON);
      assert.equal(command.enabled(DEVICE), true);
    }
  });

  it("offers one-click run-last without a selected device", () => {
    const row = commandById("nav-run-last-profile");

    assert.ok(row !== undefined);
    assert.equal(row.requiresDevice, false);
    assert.equal(row.enabled(NO_DEVICE), true);
    assert.equal(row.disabledReason(NO_DEVICE), null);

    // A last profile names its own target, so the row works before a device is
    // picked: the run store switches the device as part of loading it.
    assert.equal(filterCommands("run last")[0]?.id, "nav-run-last-profile");
  });
});

describe("keyword search", () => {
  it("returns the whole catalog for an empty query", () => {
    assert.deepEqual(titles(filterCommands("   ")), titles(COMMAND_CATALOG));
  });

  it("matches an id, a title, and a keyword", () => {
    assert.equal(filterCommands("logcat")[0]?.id, "frida-logcat");
    assert.equal(filterCommands("compatibility report")[0]?.id, "frida-compat-report");
    assert.equal(filterCommands("27043")[0]?.id, "adb-forward-frida");
  });

  it("is case-insensitive", () => {
    assert.deepEqual(titles(filterCommands("ABI")), titles(filterCommands("abi")));
    assert.equal(filterCommands("SELINUX")[0]?.id, "frida-compat-report");
  });

  it("narrows when a second token is added", () => {
    const server = titles(filterCommands("server"));
    const pid = titles(filterCommands("server pid"));

    assert.ok(server.length > pid.length);
    assert.equal(pid[0], "frida-server-pid");
  });

  it("ranks a title prefix above a description-only match", () => {
    const results = filterCommands("device");

    assert.equal(results[0]?.id, "device-abi");
    assert.ok(results.some((command) => command.id === "frida-devices"));
  });

  it("finds navigation rows by their action words", () => {
    assert.equal(filterCommands("theme")[0]?.id, "nav-cycle-theme");
    assert.equal(filterCommands("checks")[0]?.id, "nav-run-preflight");
  });

  it("returns nothing for a query no row carries", () => {
    assert.deepEqual(filterCommands("ssl pinning"), []);
  });

  it("groups a filtered list without empty sections", () => {
    const sections = groupCommands(filterCommands("server"));

    assert.ok(sections.length > 0);
    for (const section of sections) {
      assert.ok(section.commands.length > 0);
      assert.ok(section.commands.every((command) => command.group === section.group));
    }

    const order = sections.map((section) => PALETTE_GROUPS.indexOf(section.group));
    assert.deepEqual(order, [...order].sort((left, right) => left - right));
  });
});

describe("visual order", () => {
  it("flattens the rendered sections and nothing else", () => {
    for (const query of ["", "frida", "server", "device"]) {
      const layout = layoutCommands(query);
      assert.deepEqual(
        titles(layout.rows),
        titles(layout.sections.flatMap((section) => section.commands)),
        query
      );
    }
  });

  it("keeps consecutive rows in group order, so arrows move top to bottom", () => {
    for (const query of ["", "frida", "start", "server pid"]) {
      const ranks = layoutCommands(query).rows.map((command) =>
        PALETTE_GROUPS.indexOf(command.group)
      );

      assert.deepEqual(
        ranks,
        [...ranks].sort((left, right) => left - right),
        `${query}: ${ranks.join(",")}`
      );
    }
  });

  it("differs from the rank order, which is why the palette indexes the layout", () => {
    // `filterCommands("frida")` ranks the toolchain report near the bottom: it
    // only names frida in its description. The rendered list puts it first
    // because Diagnostics reads first. Indexing the rank order is what made the
    // highlight jump, so the two orders must stay distinguishable.
    const ranked = titles(filterCommands("frida"));
    const rendered = titles(layoutCommands("frida").rows);

    assert.equal(rendered[0], "toolchain-report");
    assert.equal(ranked[0], "frida-server-pid");
    assert.notDeepEqual(ranked, rendered);
  });
});

describe("keyboard stepping", () => {
  it("lands on the first runnable row", () => {
    assert.equal(firstEnabledIndex(filterCommands(""), DEVICE), 0);
    assert.equal(firstEnabledIndex(filterCommands(""), NO_DEVICE), 3);
    assert.equal(filterCommands("")[3]?.id, "toolchain-report");

    const gated = [commandById("frida-logcat"), commandById("toolchain-report")].filter(
      (command): command is PaletteCommand => command !== undefined
    );

    assert.equal(firstEnabledIndex(gated, NO_DEVICE), 1);
  });

  it("skips disabled rows and wraps", () => {
    const rows = filterCommands("");
    const before = rows.findIndex((command) => command.id === "frida-apps");

    assert.equal(stepEnabledIndex(rows, before, 1, NO_DEVICE) > before, true);

    const last = rows.length - 1;
    assert.equal(stepEnabledIndex(rows, last, 1, DEVICE), 0);
    assert.equal(stepEnabledIndex(rows, 0, -1, DEVICE), last);
  });

  it("stays put when every row is disabled", () => {
    const disabled: PaletteCommand[] = [
      { ...(commandById("frida-logcat") as PaletteCommand), enabled: () => false }
    ];

    assert.equal(stepEnabledIndex(disabled, 0, 1, NO_DEVICE), 0);
  });
});

describe("dispatch", () => {
  it("runs an operation row with the selected serial", async () => {
    const { context, operations, actions } = recorder(DEVICE.serial);

    await commandById("frida-server-pid")?.run(context);

    assert.deepEqual(operations, ["frida-server-pid"]);
    assert.deepEqual(actions, []);
  });

  it("runs a device-free row with no serial", async () => {
    const { context, operations } = recorder(null);

    await commandById("toolchain-report")?.run(context);

    assert.deepEqual(operations, ["toolchain-report"]);
  });

  it("runs a navigation row as an action", async () => {
    const { context, operations, actions } = recorder(DEVICE.serial);

    await commandById("nav-toggle-terminal")?.run(context);

    assert.deepEqual(actions, ["toggle-terminal"]);
    assert.deepEqual(operations, []);
  });

  it("runs run-last as a navigation action", async () => {
    const { context, actions, operations } = recorder(null);

    await commandById("nav-run-last-profile")?.run(context);

    assert.deepEqual(actions, ["run-last-profile"]);
    assert.deepEqual(operations, []);
  });

  it("runs the three settings rows as navigation actions", async () => {
    const { context, actions } = recorder(null);

    await commandById("nav-open-settings")?.run(context);
    await commandById("nav-open-mcp")?.run(context);
    await commandById("nav-export-bundle")?.run(context);

    assert.deepEqual(actions, ["open-settings", "open-mcp-settings", "export-bundle"]);
  });
});
