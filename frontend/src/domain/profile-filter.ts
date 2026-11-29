/**
 * Run-profile filtering.
 *
 * The sidebar menu lists saved configurations beside dozens of scripts and
 * targets, so it filters as you type. The rule is one pure function so the search
 * is testable without a component: case-insensitive, and matched across the
 * fields a row actually shows — the name, the target, the mode, and the script.
 *
 * Pure: no Vue import, no `ipc/` import beyond the type it filters.
 */

import type { Profile } from "../ipc/types";

/** Fields a query is matched against; `null` entries are skipped. */
function matches(fields: readonly (string | null)[], needle: string): boolean {
  return fields.some(
    (field) => field !== null && field.trim() !== "" && field.toLowerCase().includes(needle)
  );
}

/** Case-insensitive profile filter; an empty query keeps every profile. */
export function filterProfiles(profiles: readonly Profile[], query: string): readonly Profile[] {
  const needle = query.trim().toLowerCase();
  if (needle === "") {
    return profiles;
  }

  return profiles.filter((profile) =>
    matches([profile.name, profile.target, profile.mode, profile.scriptName], needle)
  );
}
