/**
 * Target list filtering.
 *
 * The sidebar lists hundreds of processes and packages; the filter is a pure
 * function so it is testable without a component and cheap enough to run on
 * every keystroke. Matching is case-insensitive across the fields the row shows,
 * and the result is capped so one render never paints a thousand rows.
 *
 * Pure: no Vue import, no `ipc/` import.
 */

import type { AppEntry, ProcessInfo } from "../ipc/types";

/** Rows a target list renders at once; the filter narrows the rest. */
export const TARGET_LIST_LIMIT = 100;

export interface TargetRows<T> {
  rows: readonly T[];
  total: number;
  truncated: boolean;
}

function matches(haystacks: readonly (string | number | null)[], needle: string): boolean {
  return haystacks.some(
    (value) => value !== null && String(value).toLowerCase().includes(needle)
  );
}

/** Case-insensitive process filter over name, package, user, and pid. */
export function filterProcesses(
  processes: readonly ProcessInfo[],
  query: string
): TargetRows<ProcessInfo> {
  const needle = query.trim().toLowerCase();
  const matched =
    needle === ""
      ? [...processes]
      : processes.filter((process) =>
          matches([process.name, process.package, process.user, process.pid], needle)
        );

  return {
    rows: matched.slice(0, TARGET_LIST_LIMIT),
    total: matched.length,
    truncated: matched.length > TARGET_LIST_LIMIT
  };
}

/** Case-insensitive app filter over name and package. */
export function filterApps(apps: readonly AppEntry[], query: string): TargetRows<AppEntry> {
  const needle = query.trim().toLowerCase();
  const matched =
    needle === ""
      ? [...apps]
      : apps.filter((app) => matches([app.name, app.package], needle));

  return {
    rows: matched.slice(0, TARGET_LIST_LIMIT),
    total: matched.length,
    truncated: matched.length > TARGET_LIST_LIMIT
  };
}
