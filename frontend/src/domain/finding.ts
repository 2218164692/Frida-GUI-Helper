/**
 * Which diagnosis the terminal acts on.
 *
 * Two producers hand the drawer a finding: `app:log` lines arrive with one
 * attached, and a failed session is classified on demand by
 * `stores/sessions.ts`. Both are useful, and only one bar fits, so the rule is
 * "newest wins" — the diagnosis the user just caused is the one they are reading.
 *
 * Pure: RFC 3339 UTC stamps compare lexicographically, so no clock handling and
 * no locale is involved.
 */

import type { DiagnosticFinding } from "../ipc/types";

/** A finding and when it arrived, from one of the two producers. */
export interface TimedFinding {
  finding: DiagnosticFinding;
  /** RFC 3339 in UTC; `null` when the producer supplied no stamp. */
  at: string | null;
}

/**
 * The newest candidate, or `null` when there is none.
 *
 * An unstamped candidate sorts oldest, so a stamped one always wins a tie; the
 * first candidate wins an exact tie, which keeps the result stable while a user
 * reads it.
 */
export function newestFinding(
  candidates: readonly (TimedFinding | null)[]
): DiagnosticFinding | null {
  let best: TimedFinding | null = null;

  for (const candidate of candidates) {
    if (candidate === null) {
      continue;
    }

    if (best === null || (candidate.at ?? "") > (best.at ?? "")) {
      best = candidate;
    }
  }

  return best === null ? null : best.finding;
}
