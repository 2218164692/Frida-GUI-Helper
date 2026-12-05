/**
 * Pre-flight presentation rules.
 *
 * The backend owns the checks; this module owns the one order they are shown in
 * and the badge the header renders. `CheckId::ALL` on the Rust side is mirrored
 * here so a report with a shuffled or shortened `checks` array still renders the
 * same seven rows in the same order (docs/ARCHITECTURE.md §4.5).
 *
 * Pure: no Vue import, no `ipc/` import.
 */

import type {
  PreflightCheck,
  PreflightCheckId,
  PreflightReport,
  PreflightRequest
} from "../ipc/types";

/**
 * The identity of one pre-flight context.
 *
 * A report answers a question about a device *and* the target, mode, and server
 * path it was asked with (docs/ARCHITECTURE.md §4.5). Comparing only the serial
 * would let a run for one target answer another, so the store keys its cache and
 * its in-flight run on this string. Absent optionals are normalised the way the
 * engine reads them: no mode is attach, and an empty server path is the default.
 */
export function preflightContextKey(request: PreflightRequest): string {
  const mode = request.mode ?? "attach";
  const target =
    request.target === null || request.target === undefined
      ? ""
      : `${request.target.kind}:${request.target.value.trim()}`;
  const serverPath = request.serverPath?.trim() ?? "";
  // The endpoint is part of the question in remote mode: a report about
  // `127.0.0.1:7891` must not answer a run for another host, and a blank serial
  // alone cannot tell the two apart.
  const remoteHost = request.remoteHost?.trim() ?? "";
  // A gadget and a `frida-server` can listen on the same `host:port`, and the
  // probe each one needs is different, so the mode belongs to the question. So
  // does the platform: an iPhone is asked without `adb` at all.
  const isGadget = request.isGadget === true;
  const platform = request.platform ?? "";

  return JSON.stringify([
    (request.serial ?? "").trim(),
    remoteHost,
    isGadget,
    platform,
    mode,
    target,
    serverPath
  ]);
}

/** Mirrors `preflight::CheckId::ALL`, in report order. */
export const PREFLIGHT_CHECK_ORDER = [
  "device",
  "root",
  "abi",
  "cli",
  "server-binary",
  "server",
  "target"
] as const satisfies readonly PreflightCheckId[];

export interface PreflightCheckMeta {
  id: PreflightCheckId;
  label: string;
  hint: string;
}

/**
 * The fallback label and one-line purpose per check.
 *
 * A report carries its own `label`, so these are used only for a check the
 * report did not include — the row still says what is missing instead of
 * disappearing.
 */
export const PREFLIGHT_CHECK_META: Record<PreflightCheckId, PreflightCheckMeta> = {
  device: {
    id: "device",
    label: "Device and authorization",
    hint: "A device is attached, selected, and authorized for ADB"
  },
  root: {
    id: "root",
    label: "Root access",
    hint: "The device shell reports uid=0"
  },
  abi: {
    id: "abi",
    label: "Device ABI",
    hint: "The ABI can be read, and a matching server can be chosen"
  },
  cli: {
    id: "cli",
    label: "Frida CLI",
    hint: "The desktop frida executable resolves and reports a version"
  },
  "server-binary": {
    id: "server-binary",
    label: "Server for this ABI",
    hint: "A verified server artifact exists for the CLI version and ABI"
  },
  server: {
    id: "server",
    label: "frida-server state and version",
    hint: "The device server runs at exactly the CLI version"
  },
  target: {
    id: "target",
    label: "Target app or process",
    hint: "The selected package or process exists on the device"
  }
};

export function preflightCheckLabel(id: PreflightCheckId): string {
  return PREFLIGHT_CHECK_META[id].label;
}

/** One rendered row: the check when the report carried it, `null` otherwise. */
export interface PreflightRow {
  id: PreflightCheckId;
  label: string;
  check: PreflightCheck | null;
}

/**
 * Every check, in `CheckId::ALL` order, whether or not the report listed it.
 *
 * A report that omits a check is not silently shortened: the row is present with
 * `check: null`, so the dialog can say "not reported" instead of implying a pass.
 */
export function preflightRows(report: PreflightReport | null): PreflightRow[] {
  const reported = new Map<PreflightCheckId, PreflightCheck>(
    (report?.checks ?? []).map((check) => [check.id, check])
  );

  return PREFLIGHT_CHECK_ORDER.map((id) => {
    const check = reported.get(id) ?? null;
    return {
      id,
      label: check?.label ?? PREFLIGHT_CHECK_META[id].label,
      check
    };
  });
}

/** How many listed checks passed. */
export function preflightPassCount(report: PreflightReport | null): number {
  return (report?.checks ?? []).filter((check) => check.status === "pass").length;
}

/** The header badge's state, mapped to tokens by the component. */
export type PreflightBadgeState = "idle" | "running" | "ready" | "failing";

export interface PreflightBadge {
  state: PreflightBadgeState;
  /** Short label for the pill. */
  label: string;
  /** Sentence for the tooltip and the screen-reader title. */
  detail: string;
}

/**
 * The badge the header shows.
 *
 * Running wins over a stale report: a user watching the spinner must not read
 * the previous verdict as the answer to the run they just started.
 */
export function preflightBadge(
  report: PreflightReport | null,
  running: boolean
): PreflightBadge {
  if (running) {
    return {
      state: "running",
      label: "Pre-flight running",
      detail: "Checking device, root, ABI, CLI, server, and target…"
    };
  }

  if (report === null) {
    return {
      state: "idle",
      label: "Pre-flight not run",
      detail: "Run the seven checks before the first injection"
    };
  }

  const failures = report.checks.filter((check) => check.status === "fail");
  if (report.ready && failures.length === 0 && report.checks.length > 0) {
    return {
      state: "ready",
      label: `Pre-flight ready · ${report.checks.length}/7`,
      detail: `All seven checks passed on ${report.deviceSerial} at ${report.checkedAt}`
    };
  }

  const names = failures.map((check) => check.label).join(", ");
  return {
    state: "failing",
    label:
      failures.length === 0
        ? "Pre-flight incomplete"
        : `${failures.length} check${failures.length === 1 ? "" : "s"} failing`,
    detail: failures.length === 0 ? "The report is missing checks" : `Failing: ${names}`
  };
}
