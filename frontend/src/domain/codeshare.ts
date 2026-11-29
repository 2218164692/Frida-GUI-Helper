/**
 * CodeShare review rules: reference normalisation, fingerprint presentation, and
 * the review gate (docs/ARCHITECTURE.md §4.9).
 *
 * Three rules keep a third-party script from reaching the editor unread:
 *
 * - **One reference shape.** The wire form is `author/project-slug`, exactly as
 *   `codeshare::normalize_reference` decides it. A pasted project URL, an `@`
 *   prefix, and a trailing slash are the same project, so the dialog may accept
 *   all three while the store only ever sends one.
 * - **One fingerprint shape.** A digest is 64 hex characters; anything else is
 *   refused here rather than rejected by the backend as `params_invalid`.
 *   Display groups it, `normalizeFingerprint` is what a comparison or a trust
 *   call uses.
 * - **Review before adoption.** `new` and `changed` both require a fresh read of
 *   the source; only `trusted` may be adopted, and `changed` is the loud one
 *   because the user already reviewed an earlier version of the same project.
 *
 * Pure: no Vue, no IPC, no component import, so every rule is unit tested
 * without a store graph.
 */

import type { ResultSource, TrustState } from "../ipc/types";

/** Longest accepted search query in characters, mirroring `MAX_QUERY_CHARS`. */
export const MAX_QUERY_CHARS = 120;

/** Hex characters in a SHA-256 digest, mirroring `require_fingerprint`. */
export const FINGERPRINT_HEX_CHARS = 64;

/** Characters a digest is displayed in per group. */
export const FINGERPRINT_GROUP_CHARS = 8;

const FINGERPRINT_PATTERN = /^[0-9a-f]{64}$/;

/** An `author` or `project-slug` segment, mirroring the Rust validator. */
const REFERENCE_PART = /^[A-Za-z0-9._-]+$/;

/** The origin the app is pinned to; a pasted URL is reduced to its path. */
const URL_PREFIX = /^https?:\/\/[^/]+\/?/i;

/**
 * Trims a query and cuts it at the cap the backend enforces.
 *
 * Truncating is friendlier than a `params_invalid` for a query the user pasted,
 * and the result is still exactly the query the backend would have accepted: the
 * backend counts characters, so a code point is one unit here and a surrogate
 * pair is never split in half.
 */
export function clampQuery(value: string): string {
  return Array.from(value.trim()).slice(0, MAX_QUERY_CHARS).join("");
}

/**
 * Normalises anything that means one project into `author/project-slug`.
 *
 * Accepts a bare reference, an `@`-prefixed one, one wrapped in slashes, and a
 * pasted project URL. Returns `null` for anything that is not exactly two valid
 * segments, which is the same set `codeshare::normalize_reference` refuses — so a
 * wrong reference is reported here, before a round trip.
 */
export function normalizeReference(value: string): string | null {
  const trimmed = value.trim();
  const path = decodePath(trimmed.replace(URL_PREFIX, ""));
  // Slashes first, then the `@` prefix, so `/@owner/slug/` is the same project
  // as `@owner/slug` — a path copied out of a browser carries both.
  const reference = path.replace(/^\/+|\/+$/g, "").replace(/^@/, "");
  const parts = reference.split("/");

  if (parts.length !== 2) {
    return null;
  }

  const [owner, slug] = parts;
  if (owner === undefined || slug === undefined) {
    return null;
  }

  if (!REFERENCE_PART.test(owner) || !REFERENCE_PART.test(slug)) {
    return null;
  }

  return `${owner}/${slug}`;
}

/** Decodes percent-escapes a pasted URL may carry; a broken escape is literal. */
function decodePath(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Lowercases and validates a SHA-256 digest.
 *
 * The trusted copy is compared as a string, so this is the one normalisation
 * both the trust call and the display start from.
 */
export function normalizeFingerprint(value: string): string | null {
  const fingerprint = value.trim().toLowerCase();

  return FINGERPRINT_PATTERN.test(fingerprint) ? fingerprint : null;
}

/**
 * Groups a digest for reading: eight groups of eight hex characters.
 *
 * Whitespace is presentation only — `formatFingerprint(f).replace(/\s/g, "")`
 * is `f` — so a copied digest still compares equal to the raw one. An invalid
 * digest is returned trimmed rather than reformatted, because a reviewer must
 * see what arrived, not a silently repaired value.
 */
export function formatFingerprint(value: string): string {
  const fingerprint = normalizeFingerprint(value);

  if (fingerprint === null) {
    return value.trim();
  }

  const groups: string[] = [];
  for (let index = 0; index < fingerprint.length; index += FINGERPRINT_GROUP_CHARS) {
    groups.push(fingerprint.slice(index, index + FINGERPRINT_GROUP_CHARS));
  }

  return groups.join(" ");
}

/** Where a fetched result came from, and why it was not fresher. */
export interface Provenance {
  origin: ResultSource;
  cachedAt: string | null;
  warning: string | null;
}

/**
 * The one line that says a result is not live, or `null` when it is.
 *
 * A clean online result has nothing to say. A cached result always says so — the
 * user is reviewing third-party code that may have changed upstream — and keeps
 * the backend's own warning, which names the transport failure that caused the
 * fallback. Every notice is a warning on purpose: a reviewer deciding whether to
 * run a script must not be able to mistake a cached copy for a fresh one.
 */
export function provenanceNotice(provenance: Provenance): string | null {
  const { origin, cachedAt, warning } = provenance;

  if (origin === "online" && warning === null) {
    return null;
  }

  if (origin === "cache") {
    const copy = cachedAt === null ? "an earlier copy" : `the copy cached at ${cachedAt}`;
    const cause = warning === null ? "" : `: ${warning}`;

    return `CodeShare is offline — showing ${copy}${cause}`;
  }

  return warning ?? "CodeShare answered with an incomplete result.";
}

/** How a trust state reads on screen. */
export type TrustTone = "neutral" | "success" | "warning";

/** One rendered trust state. */
export interface TrustPresentation {
  state: TrustState;
  /** Short badge text. */
  label: string;
  /** One sentence a reviewer reads before acting. */
  summary: string;
  tone: TrustTone;
  /** True when the source must be read again before it is adopted. */
  requiresReview: boolean;
  /**
   * The prominent callout, or `null` when nothing needs explaining. `changed`
   * and `new` carry different text on purpose: a changed script was reviewed
   * once already, so the warning names that second review.
   */
  callout: string | null;
}

const PRESENTATION: Record<TrustState, TrustPresentation> = {
  new: {
    state: "new",
    label: "Not reviewed",
    summary: "This source has never been reviewed on this host.",
    tone: "neutral",
    requiresReview: true,
    callout:
      "Read the whole source before loading it. Trust is recorded against the SHA-256 fingerprint below, so any later edit asks again."
  },
  trusted: {
    state: "trusted",
    label: "Trusted",
    summary: "Reviewed on this host at exactly this fingerprint.",
    tone: "success",
    requiresReview: false,
    callout: null
  },
  changed: {
    state: "changed",
    label: "Changed since review",
    summary: "You trusted an earlier version of this project; the source has changed.",
    tone: "warning",
    requiresReview: true,
    callout:
      "The source no longer matches the fingerprint you trusted. Re-read it in full before loading — nothing from the earlier review carries over."
  }
};

/** The presentation of one trust state; total over `TrustState`. */
export function trustPresentation(state: TrustState): TrustPresentation {
  return PRESENTATION[state];
}

/** What the review gate decides: may this source be adopted, and why not. */
export interface ReviewGate {
  requiresReview: boolean;
  /** The reason adoption is withheld, or `null` when it is allowed. */
  reason: string | null;
}

/**
 * The gate the review panel and the store both apply.
 *
 * Trusted is the only state that passes. Both callers consult this so a change
 * to the rule cannot leave the button enabled while the store refuses.
 */
export function reviewGate(state: TrustState): ReviewGate {
  const presentation = PRESENTATION[state];

  return {
    requiresReview: presentation.requiresReview,
    reason: presentation.requiresReview ? presentation.callout : null
  };
}

/**
 * The provenance stamped on a library record saved from CodeShare.
 *
 * `storage::LocalScript.origin` is free text; a namespaced value keeps a
 * reviewed third-party script distinguishable from a local one and names the
 * exact project it came from.
 */
export function codeshareOrigin(reference: string): string {
  return `codeshare:${normalizeReference(reference) ?? reference.trim()}`;
}
