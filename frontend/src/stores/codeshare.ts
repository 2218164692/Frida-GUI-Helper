/**
 * CodeShare store: browsing, the review inspector, and the trust gate.
 *
 * A third-party script may only reach the editor after it was read at a known
 * fingerprint (docs/ARCHITECTURE.md §4.9). This module owns that sequence:
 *
 * - **Browse, then page.** `searchCodeShare` keeps one page of project cards and
 *   the page count the backend reported; the paging actions are refused at the
 *   ends rather than clamped silently, so a slow network cannot skip pages.
 *   Opening the dialog always lists a page, so a transient failure is retried by
 *   the next open instead of being remembered by the previous one.
 * - **Inspect before adopting.** `inspectProject` normalises the reference to
 *   `author/slug` and fetches the source, the fingerprint, and the trust state.
 *   A reference the backend would refuse is refused here, and nothing is fetched.
 * - **Trust is explicit, and adoption follows it.** `trustAndLoad` and
 *   `trustAndSave` are the only paths to the editor. They record the reviewed
 *   fingerprint first (`codeshare_trust`), and refuse when no project has been
 *   fetched, when the digest is not a SHA-256 hex string, or when the trust write
 *   fails — so a failed review can never leave a third-party script in the editor
 *   as if it had been approved.
 * - **A late answer is not an answer.** Every async seam carries a generation
 *   counter. Closing the review, opening another project, or starting another
 *   search bumps it, and a response whose generation no longer matches is
 *   discarded whole: it may not repopulate the list, resurrect a dismissed
 *   project, clear a newer spinner, or reach the editor. The same rule protects
 *   the trust write, which is the one call that can otherwise adopt a project the
 *   user already closed.
 * - **Provenance is never silent.** A cached page or source keeps the backend's
 *   warning and the cache timestamp, rendered through
 *   `domain/codeshare.ts`'s `provenanceNotice`.
 *
 * A saved reviewed script carries `origin: "codeshare:<reference>"`, so the
 * library, the sidebar, and a later profile still name where it came from.
 */

import { computed, ref } from "vue";

import {
  codeshareProject as fetchCodeshareProject,
  codeshareSearch,
  codeshareTrust,
  scriptLocalSave
} from "../ipc/client";
import {
  clampQuery,
  codeshareOrigin,
  normalizeFingerprint,
  normalizeReference,
  provenanceNotice,
  reviewGate
} from "../domain/codeshare";
import { normalizeError } from "../lib/errors";
import type {
  AppError,
  ProjectSummary,
  ResultSource,
  SearchResult,
  SharedProject,
  TrustState
} from "../ipc/types";
import { loadEditorDocument } from "./editor";
import { refreshScripts } from "./scripts";
import { recordNote } from "./workbench";

/** Log source every CodeShare action reports under. */
const LOG_SOURCE = "codeshare";

/** True while the browse/review dialog is up. */
const open = ref(false);

/* Search page */
const query = ref("");
const page = ref(1);
const totalPages = ref(1);
const results = ref<ProjectSummary[]>([]);
const searchOrigin = ref<ResultSource>("online");
const searchCachedAt = ref<string | null>(null);
const searchWarning = ref<string | null>(null);
const searching = ref(false);
const searchError = ref<AppError | null>(null);

/* One reviewed project */
const project = ref<SharedProject | null>(null);
const loadingProject = ref(false);
const saving = ref(false);
const projectError = ref<AppError | null>(null);
const trusting = ref(false);

/*
 * Generation counters. One per async seam, never read outside this module, and
 * bumped wherever the screen they belong to is replaced or dismissed.
 */
let searchGeneration = 0;
let projectGeneration = 0;
let trustGeneration = 0;
let saveGeneration = 0;

function report(message: string, level: "info" | "error" = "info"): void {
  recordNote(message, level, LOG_SOURCE);
}

function describe(error: AppError): string {
  return `${error.code}: ${error.message}`;
}

function invalidReference(value: string): AppError {
  const named = value.trim() === "" ? "an empty reference" : `“${value.trim()}”`;

  return {
    code: "params_invalid",
    message: `${named} is not a CodeShare reference — use author/project-slug.`,
    detail: null,
    recovery: null,
    retryable: false
  };
}

function invalidFingerprint(value: string): AppError {
  return {
    code: "params_invalid",
    message: `“${value.trim()}” is not a SHA-256 fingerprint — refusing to trust it.`,
    detail: null,
    recovery: null,
    retryable: false
  };
}

function requestedPage(value: number): number {
  return Number.isFinite(value) ? Math.max(1, Math.trunc(value)) : 1;
}

/* -------------------------------------------------------------------------- */
/* Browse                                                                     */
/* -------------------------------------------------------------------------- */

/** What one search attempt produced, including "too late to matter". */
type SearchAttempt =
  | { status: "ok"; result: SearchResult }
  | { status: "failed"; error: AppError }
  | { status: "superseded" };

/**
 * Fetches one page of project cards.
 *
 * A failed search keeps the page it already had and surfaces the error, because
 * an empty list would read as "CodeShare has no such script". A superseded search
 * touches nothing at all — not the page, not the error, not the spinner — so two
 * quick queries cannot paint the older answer.
 */
async function runSearch(text: string, requested: number): Promise<SearchAttempt> {
  const generation = (searchGeneration += 1);
  searching.value = true;

  try {
    const result = await codeshareSearch({ query: text, page: requested });
    if (generation !== searchGeneration) {
      return { status: "superseded" };
    }

    results.value = result.items;
    query.value = result.query;
    page.value = Math.max(1, result.page);
    totalPages.value = Math.max(1, result.totalPages);
    searchOrigin.value = result.source;
    searchCachedAt.value = result.cachedAt;
    searchWarning.value = result.warning;
    searchError.value = null;

    const scope = result.query === "" ? "browse" : `“${result.query}”`;
    report(
      `${scope} page ${result.page}/${Math.max(1, result.totalPages)} · ` +
        `${result.items.length} project(s) · ${result.source}`
    );

    return { status: "ok", result };
  } catch (error) {
    if (generation !== searchGeneration) {
      return { status: "superseded" };
    }

    const failure = normalizeError(error);
    searchError.value = failure;
    report(`search failed — ${describe(failure)}`, "error");

    return { status: "failed", error: failure };
  } finally {
    // Only the newest attempt owns the spinner; an older one finishing must not
    // hide the fact that a newer page is still in flight.
    if (generation === searchGeneration) {
      searching.value = false;
    }
  }
}

/** Fetches one page of project cards; `null` when it failed or was superseded. */
export async function searchCodeShare(
  nextQuery: string,
  nextPage = 1
): Promise<SearchResult | null> {
  const attempt = await runSearch(clampQuery(nextQuery), requestedPage(nextPage));

  return attempt.status === "ok" ? attempt.result : null;
}

/** The next page, or `null` at the last one. */
export async function nextCodeSharePage(): Promise<SearchResult | null> {
  if (page.value >= totalPages.value) {
    return null;
  }

  return searchCodeShare(query.value, page.value + 1);
}

/** The previous page, or `null` on the first one. */
export async function previousCodeSharePage(): Promise<SearchResult | null> {
  if (page.value <= 1) {
    return null;
  }

  return searchCodeShare(query.value, page.value - 1);
}

/* -------------------------------------------------------------------------- */
/* Inspect                                                                    */
/* -------------------------------------------------------------------------- */

/** What one project fetch produced, including "too late to matter". */
type ProjectAttempt =
  | { status: "ok"; project: SharedProject }
  | { status: "failed"; error: AppError }
  | { status: "superseded" };

/**
 * Fetches one project's source, fingerprint, and trust state for review.
 *
 * Nothing is loaded into the editor here: a fetch is a read, and the review panel
 * is what the fetched source renders in until the user trusts it. The reference
 * is normalised before it is sent, so a pasted URL costs no round trip. A refused
 * reference still clears the spinner, because its generation bump disowns the
 * fetch in flight and that fetch's `finally` may no longer clear it.
 */
async function runInspect(reference: string): Promise<ProjectAttempt> {
  const generation = (projectGeneration += 1);
  const normalized = normalizeReference(reference);

  if (normalized === null) {
    // The bump above disowns any fetch still in flight, and its `finally` will
    // no longer clear the spinner on its way out — this early return owns it now.
    loadingProject.value = false;

    const failure = invalidReference(reference);
    projectError.value = failure;
    report(`project not fetched — ${describe(failure)}`, "error");

    return { status: "failed", error: failure };
  }

  loadingProject.value = true;

  try {
    const fetched = await fetchCodeshareProject({ reference: normalized });
    if (generation !== projectGeneration) {
      return { status: "superseded" };
    }

    project.value = fetched;
    projectError.value = null;
    report(
      `project ${fetched.reference} · ${fetched.trustState} · ` +
        `sha256 ${fetched.fingerprint.slice(0, 12)}… · ${fetched.origin}`
    );

    return { status: "ok", project: fetched };
  } catch (error) {
    if (generation !== projectGeneration) {
      return { status: "superseded" };
    }

    const failure = normalizeError(error);
    projectError.value = failure;
    report(`project ${normalized} failed — ${describe(failure)}`, "error");

    return { status: "failed", error: failure };
  } finally {
    if (generation === projectGeneration) {
      loadingProject.value = false;
    }
  }
}

/**
 * Fetches one project for review, or reports why it cannot.
 *
 * A fetch superseded by a newer one, or dismissed by closing the review, returns
 * `null` and leaves the store exactly as the newer caller left it.
 */
export async function inspectProject(reference: string): Promise<SharedProject | null> {
  const attempt = await runInspect(reference);

  return attempt.status === "ok" ? attempt.project : null;
}

/**
 * Returns to the result list, dropping the reviewed source.
 *
 * The generation bump is what makes closing a review safe while a fetch or a
 * trust write is still in flight: the answer that arrives afterwards belongs to a
 * panel the user dismissed, and is discarded instead of reopening it.
 */
export function clearCodeShareProject(): void {
  projectGeneration += 1;
  trustGeneration += 1;

  project.value = null;
  projectError.value = null;
  loadingProject.value = false;
  trusting.value = false;
  saving.value = false;
}

/* -------------------------------------------------------------------------- */
/* Trust and adoption                                                         */
/* -------------------------------------------------------------------------- */

/**
 * Records the reviewed fingerprint, or reports why it could not be recorded.
 *
 * The trust store keys on the reference and the digest, so the call is only made
 * with the digest that was actually fetched and displayed; a malformed digest is
 * refused here, without a round trip, because the backend would answer
 * `params_invalid` and the panel would have nothing to explain. A write that
 * resolves after the review was closed or replaced returns `false` without
 * touching `project.value`, so it cannot resurrect a dismissed project.
 */
async function recordTrust(reviewed: SharedProject): Promise<boolean> {
  const fingerprint = normalizeFingerprint(reviewed.fingerprint);

  if (fingerprint === null) {
    const failure = invalidFingerprint(reviewed.fingerprint);
    projectError.value = failure;
    report(`trust refused — ${describe(failure)}`, "error");

    return false;
  }

  const generation = projectGeneration;
  const attempt = (trustGeneration += 1);
  trusting.value = true;

  try {
    const state = await codeshareTrust({ reference: reviewed.reference, fingerprint });

    if (generation !== projectGeneration) {
      return false;
    }

    if (state !== "trusted") {
      const failure: AppError = {
        code: "codeshare_fingerprint_mismatch",
        message: `the trust store answered ${state} for ${reviewed.reference}`,
        detail: null,
        recovery: null,
        retryable: true
      };

      projectError.value = failure;
      report(`trust not recorded — ${describe(failure)}`, "error");

      return false;
    }

    project.value = { ...reviewed, trustState: state };
    projectError.value = null;
    report(
      `trust recorded · ${reviewed.reference} · sha256 ${fingerprint.slice(0, 12)}…`
    );

    return true;
  } catch (error) {
    if (generation !== projectGeneration) {
      return false;
    }

    const failure = normalizeError(error);
    projectError.value = failure;
    report(`trust ${reviewed.reference} failed — ${describe(failure)}`, "error");

    return false;
  } finally {
    if (attempt === trustGeneration) {
      trusting.value = false;
    }
  }
}

/**
 * The project currently on the review panel, trusted and ready to adopt.
 *
 * Both gates come from `domain/codeshare.ts`: `reviewGate` decides whether a
 * fresh trust write is required, and the same gate re-checked afterwards decides
 * whether the project may be adopted at all. A generation that moved while the
 * write was in flight yields `null`, so a closed review cannot reach the editor.
 */
async function adoptable(): Promise<SharedProject | null> {
  const reviewed = project.value;

  if (reviewed === null) {
    report("nothing to adopt — no CodeShare project has been fetched", "error");
    return null;
  }

  if (reviewGate(reviewed.trustState).requiresReview && !(await recordTrust(reviewed))) {
    return null;
  }

  const trusted = project.value;
  if (trusted === null || reviewGate(trusted.trustState).requiresReview) {
    return null;
  }

  return trusted;
}

/** Explicit user action: trust the reviewed fingerprint, then load it. */
export async function trustAndLoad(): Promise<boolean> {
  const generation = projectGeneration;
  const trusted = await adoptable();

  if (trusted === null || generation !== projectGeneration) {
    return false;
  }

  loadEditorDocument({ source: trusted.source, name: trusted.name, id: null });
  report(`reviewed script loaded · ${trusted.reference} — save to keep it`);

  return true;
}

/** Explicit user action: trust the reviewed fingerprint, then keep it locally. */
export async function trustAndSave(): Promise<boolean> {
  const generation = projectGeneration;
  const trusted = await adoptable();

  if (trusted === null || generation !== projectGeneration) {
    return false;
  }

  const origin = codeshareOrigin(trusted.reference);
  const attempt = (saveGeneration += 1);
  saving.value = true;

  try {
    const saved = await scriptLocalSave({
      name: trusted.name,
      description: trusted.description,
      tags: [],
      favorite: false,
      source: trusted.source,
      origin
    });

    // The record is written either way; only the panel's error belongs to a
    // generation that may have moved on.
    if (generation === projectGeneration) {
      projectError.value = null;
    }

    await refreshScripts();
    report(`reviewed script saved · ${saved.name} · ${origin}`);

    return true;
  } catch (error) {
    const failure = normalizeError(error);

    if (generation === projectGeneration) {
      projectError.value = failure;
    }

    report(`save ${trusted.reference} failed — ${describe(failure)}`, "error");

    return false;
  } finally {
    if (attempt === saveGeneration) {
      saving.value = false;
    }
  }
}

/* -------------------------------------------------------------------------- */
/* Dialog                                                                     */
/* -------------------------------------------------------------------------- */

/** What opening the dialog did, so a caller can report it without reading refs. */
export type CodeShareOpenOutcome =
  | { kind: "project"; project: SharedProject }
  | { kind: "browse"; search: SearchResult | null }
  | { kind: "failed"; error: AppError };

/**
 * Opens the dialog, optionally on one reference.
 *
 * With a reference the project is fetched for review, so a recovery action can
 * land the user on the exact script that failed. Without one the first page is
 * listed every time — a remembered failure would wedge the browse entry point,
 * so a transient error is retried by the next open rather than replayed.
 *
 * The outcome is returned instead of being read back from the store's error refs,
 * which is what keeps `review_script` from re-throwing an unrelated earlier
 * failure: only a failure of *this* call is `kind: "failed"`.
 */
export async function openCodeShare(
  reference: string | null = null
): Promise<CodeShareOpenOutcome> {
  open.value = true;

  const target = reference === null ? "" : reference.trim();

  if (target !== "") {
    const attempt = await runInspect(target);

    if (attempt.status === "ok") {
      return { kind: "project", project: attempt.project };
    }

    if (attempt.status === "failed") {
      return { kind: "failed", error: attempt.error };
    }

    // Another open owns the screen; this one has nothing to report.
    return { kind: "browse", search: null };
  }

  const attempt = await runSearch(clampQuery(query.value), 1);

  if (attempt.status === "ok") {
    return { kind: "browse", search: attempt.result };
  }

  if (attempt.status === "failed") {
    return { kind: "failed", error: attempt.error };
  }

  return { kind: "browse", search: null };
}

/**
 * Closes the dialog.
 *
 * The reviewed project is dropped so a reopened dialog always fetches the source
 * again: a review started against a stale buffer would trust a fingerprint the
 * user never saw. The result list stays, because it is only a directory.
 */
export function closeCodeShare(): void {
  open.value = false;
  clearCodeShareProject();
}

/**
 * Drops every CodeShare fact, for a transport reset or a teardown.
 *
 * The dialog's state is one screen: a window reopened against a new host must not
 * show a page, a source, or a trust verdict that belonged to the old one, and an
 * answer still in flight must not paint any of them.
 */
export function clearCodeShare(): void {
  searchGeneration += 1;
  projectGeneration += 1;
  trustGeneration += 1;
  saveGeneration += 1;

  open.value = false;
  query.value = "";
  page.value = 1;
  totalPages.value = 1;
  results.value = [];
  searchOrigin.value = "online";
  searchCachedAt.value = null;
  searchWarning.value = null;
  searchError.value = null;
  searching.value = false;
  project.value = null;
  loadingProject.value = false;
  saving.value = false;
  trusting.value = false;
  projectError.value = null;
}

/* -------------------------------------------------------------------------- */
/* Exports                                                                    */
/* -------------------------------------------------------------------------- */

const searchNotice = computed(() =>
  provenanceNotice({
    origin: searchOrigin.value,
    cachedAt: searchCachedAt.value,
    warning: searchWarning.value
  })
);

const projectNotice = computed(() =>
  project.value === null
    ? null
    : provenanceNotice({
        origin: project.value.origin,
        cachedAt: project.value.cachedAt,
        warning: project.value.warning
      })
);

export const codeshareOpen = computed(() => open.value);
export const codeshareQuery = computed(() => query.value);
export const codesharePage = computed(() => page.value);
export const codeshareTotalPages = computed(() => totalPages.value);
export const codeshareResults = computed(() => results.value);
export const codeshareSearching = computed(() => searching.value);
export const codeshareSearchError = computed(() => searchError.value);
export const codeshareSearchNotice = searchNotice;
export const codeshareCanNextPage = computed(() => page.value < totalPages.value);
export const codeshareCanPreviousPage = computed(() => page.value > 1);

export const codeshareProject = computed(() => project.value);
export const codeshareProjectNotice = projectNotice;
export const codeshareLoadingProject = computed(() => loadingProject.value);
export const codeshareProjectError = computed(() => projectError.value);
export const codeshareTrusting = computed(() => trusting.value);
export const codeshareBusy = computed(
  () => searching.value || loadingProject.value || trusting.value || saving.value
);

/** The trust state the panel renders; `new` until something is fetched. */
export const codeshareTrustState = computed<TrustState>(
  () => project.value?.trustState ?? "new"
);
