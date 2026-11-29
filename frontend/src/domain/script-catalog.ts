/**
 * Script catalog: the pure rules behind the Scripts panel.
 *
 * The panel shows two catalogs side by side — the compiled-in hub and the
 * scripts saved on this machine — and both need the same three answers: what
 * matches the query, how the rows group, and what a tag is. Those rules live
 * here so a component only renders, and so the ranking can be unit-tested
 * without a DOM.
 *
 * Matching is case-insensitive across the fields a row actually shows, because a
 * filter that only reads the name disagrees with the screen. Grouping keeps the
 * catalog's own order rather than sorting by category name: the hub's order is
 * authored (docs/ARCHITECTURE.md §4.10), and re-alphabetising it would move a
 * template under the user's cursor between releases.
 *
 * Pure: no Vue import, no `ipc/` command import, no DOM.
 */

import type { LocalScript, ScriptTemplate } from "../ipc/types";

/** Tags one script keeps; mirrors `storage::MAX_TAGS` on the Rust side. */
export const MAX_TAGS = 12;

/** Trimmed, `#`-stripped, unique case-insensitively, first spelling wins. */
export function normalizeTags(tags: readonly string[] | null | undefined): string[] {
  const normalized: string[] = [];
  const seen = new Set<string>();

  for (const raw of tags ?? []) {
    const tag = raw.trim().replace(/^#+/, "").trim();
    if (tag === "") {
      continue;
    }

    const key = tag.toLowerCase();
    if (seen.has(key)) {
      continue;
    }

    seen.add(key);
    normalized.push(tag);

    if (normalized.length >= MAX_TAGS) {
      break;
    }
  }

  return normalized;
}

/** Reads one free-form field (`hook, java, #dex`) as normalised tags. */
export function parseTags(text: string): string[] {
  return normalizeTags(text.split(/[,;\n]/));
}

/** Writes tags back into the field `parseTags` reads. */
export function formatTags(tags: readonly string[]): string {
  return tags.join(", ");
}

export interface ScriptFilter {
  /** Case-insensitive fragment matched across name, description, and tags. */
  query?: string;
  /** Exact tag, case-insensitive; `null` or empty means every tag. */
  tag?: string | null;
  /** Keep only starred scripts. */
  favoritesOnly?: boolean;
}

function matches(haystacks: readonly string[], needle: string): boolean {
  return haystacks.some((value) => value.toLowerCase().includes(needle));
}

/** The local rows the panel shows, in the library's own order. */
export function filterScripts(
  scripts: readonly LocalScript[],
  filter: ScriptFilter = {}
): LocalScript[] {
  const needle = (filter.query ?? "").trim().toLowerCase();
  const tag = (filter.tag ?? "").trim().toLowerCase();

  return scripts.filter((script) => {
    if (filter.favoritesOnly === true && !script.favorite) {
      return false;
    }

    if (
      tag !== "" &&
      !script.tags.some((entry) => entry.toLowerCase() === tag)
    ) {
      return false;
    }

    return needle === "" || matches([script.name, script.description, ...script.tags], needle);
  });
}

/** One tag chip: the spelling to show and how many scripts carry it. */
export interface TagCount {
  tag: string;
  count: number;
}

/** Every tag in the library, busiest first, then alphabetically. */
export function tagSummary(scripts: readonly LocalScript[]): TagCount[] {
  const counts = new Map<string, TagCount>();

  for (const script of scripts) {
    for (const tag of script.tags) {
      const key = tag.toLowerCase();
      const entry = counts.get(key);
      counts.set(key, { tag: entry?.tag ?? tag, count: (entry?.count ?? 0) + 1 });
    }
  }

  return [...counts.values()].sort(
    (left, right) => right.count - left.count || left.tag.localeCompare(right.tag)
  );
}

/**
 * The tag filter to keep once the library has changed.
 *
 * A chip exists only while some script carries that tag, so deleting the last
 * script with it — or untagging it — retires the chip. The selection has to
 * retire with it: the chip bar hides itself when no tag is left, so a stale
 * selection would hide every remaining row behind a filter with no control to
 * clear it. A case change (tags are case-insensitive) adopts the spelling that
 * survived, so the selected chip stays the selected chip.
 */
export function reconcileTag(selected: string, available: readonly string[]): string {
  const wanted = selected.trim().toLowerCase();
  if (wanted === "") {
    return "";
  }

  return available.find((tag) => tag.toLowerCase() === wanted) ?? "";
}

/** Hub rows under one heading. */
export interface TemplateGroup {
  category: string;
  templates: ScriptTemplate[];
}

/**
 * Hub templates grouped by category, in catalog order.
 *
 * A blank category is rendered as `Other` rather than dropped, so a malformed
 * entry is visible instead of silently missing from the hub.
 */
export function groupTemplatesByCategory(
  templates: readonly ScriptTemplate[]
): TemplateGroup[] {
  const groups = new Map<string, ScriptTemplate[]>();

  for (const template of templates) {
    const category = template.category.trim() === "" ? "Other" : template.category.trim();
    const bucket = groups.get(category);

    if (bucket === undefined) {
      groups.set(category, [template]);
      continue;
    }

    bucket.push(template);
  }

  return [...groups.entries()].map(([category, entries]) => ({
    category,
    templates: entries
  }));
}

/** The hub rows matching a query, in catalog order. */
export function filterTemplates(
  templates: readonly ScriptTemplate[],
  query: string
): ScriptTemplate[] {
  const needle = query.trim().toLowerCase();
  if (needle === "") {
    return [...templates];
  }

  return templates.filter((template) =>
    matches(
      [template.name, template.description, template.category, ...template.tags],
      needle
    )
  );
}
