/**
 * Script catalog: local filtering, hub grouping, and tag normalisation.
 *
 * Every case here is one the panel actually reaches: a query typed into the
 * search box, a tag chip clicked, the favourites toggle flipped, a tag field
 * pasted from a chat message, and the hub rendered in catalog order.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  MAX_TAGS,
  filterScripts,
  filterTemplates,
  formatTags,
  groupTemplatesByCategory,
  normalizeTags,
  parseTags,
  reconcileTag,
  tagSummary
} from "./script-catalog.ts";
import type { LocalScript, ScriptTemplate } from "../ipc/types.ts";

function script(id: string, overrides: Partial<LocalScript> = {}): LocalScript {
  return {
    id,
    name: `Script ${id}`,
    description: "",
    tags: [],
    favorite: false,
    source: `// ${id}\n`,
    origin: "local",
    createdAt: "2025-01-01T00:00:00.000Z",
    updatedAt: "2025-01-01T00:00:00.000Z",
    lastUsedAt: "",
    ...overrides
  };
}

function template(id: string, category: string, overrides: Partial<ScriptTemplate> = {}): ScriptTemplate {
  return {
    id,
    name: `Template ${id}`,
    category,
    description: "",
    apiGeneration: "16/17",
    safetyTier: "safe",
    safetyNotes: "touches nothing",
    tags: [],
    source: `// ${id}\n`,
    parameterCount: 0,
    ...overrides
  };
}

describe("tag normalization", () => {
  it("trims, strips the hash, and keeps the first spelling of a duplicate", () => {
    assert.deepEqual(normalizeTags(["  #Hook ", "hook", "HOOK", "#", "   ", "dex"]), [
      "Hook",
      "dex"
    ]);
  });

  it("caps the tag list at MAX_TAGS", () => {
    const many = Array.from({ length: MAX_TAGS + 5 }, (_, index) => `tag-${index}`);

    const normalized = normalizeTags(many);

    assert.equal(normalized.length, MAX_TAGS);
    assert.equal(normalized[MAX_TAGS - 1], `tag-${MAX_TAGS - 1}`);
  });

  it("accepts a null field and an empty one", () => {
    assert.deepEqual(normalizeTags(null), []);
    assert.deepEqual(normalizeTags(undefined), []);
    assert.deepEqual(normalizeTags([]), []);
  });

  it("round trips the dialog field through commas, semicolons, and newlines", () => {
    const tags = parseTags("ssl, #pinning;\ndex\n\npinning");

    assert.deepEqual(tags, ["ssl", "pinning", "dex"]);
    assert.equal(formatTags(tags), "ssl, pinning, dex");
  });
});

describe("local filtering", () => {
  const scripts = [
    script("hook", {
      name: "Java hook",
      description: "Hooks every overload of a method",
      tags: ["java", "hook"],
      favorite: true
    }),
    script("pin", {
      name: "SSL pinning bypass",
      description: "Trusts user certificates",
      tags: ["ssl", "network"]
    }),
    script("trace", {
      name: "Native trace",
      description: "Traces exports on load",
      tags: []
    })
  ];

  it("returns every row, in order, for an empty query", () => {
    assert.deepEqual(
      filterScripts(scripts).map((entry) => entry.id),
      ["hook", "pin", "trace"]
    );
    assert.deepEqual(
      filterScripts(scripts, { query: "   " }).map((entry) => entry.id),
      ["hook", "pin", "trace"]
    );
  });

  it("searches name, description, and tags case-insensitively", () => {
    assert.deepEqual(
      filterScripts(scripts, { query: "JAVA" }).map((entry) => entry.id),
      ["hook"]
    );
    assert.deepEqual(
      filterScripts(scripts, { query: "certificates" }).map((entry) => entry.id),
      ["pin"]
    );
    assert.deepEqual(
      filterScripts(scripts, { query: "network" }).map((entry) => entry.id),
      ["pin"]
    );
    assert.deepEqual(filterScripts(scripts, { query: "nothing here" }), []);
  });

  it("filters by one tag, case-insensitively and exactly", () => {
    assert.deepEqual(
      filterScripts(scripts, { tag: "SSL" }).map((entry) => entry.id),
      ["pin"]
    );
    assert.deepEqual(
      filterScripts(scripts, { tag: "ss" }).map((entry) => entry.id),
      []
    );
    assert.deepEqual(
      filterScripts(scripts, { tag: null }).map((entry) => entry.id),
      ["hook", "pin", "trace"]
    );
  });

  it("keeps only favourites when the toggle is on", () => {
    assert.deepEqual(
      filterScripts(scripts, { favoritesOnly: true }).map((entry) => entry.id),
      ["hook"]
    );
  });

  it("combines the query, the tag, and the favourites toggle", () => {
    assert.deepEqual(
      filterScripts(scripts, { query: "hook", tag: "java", favoritesOnly: true }).map(
        (entry) => entry.id
      ),
      ["hook"]
    );
    assert.deepEqual(filterScripts(scripts, { tag: "java", favoritesOnly: true, query: "ssl" }), []);
  });
});

describe("tag summary", () => {
  it("counts each tag once per script, busiest first then alphabetically", () => {
    const summary = tagSummary([
      script("a", { tags: ["java", "hook"] }),
      script("b", { tags: ["Java", "ssl"] }),
      script("c", { tags: ["hook"] })
    ]);

    assert.deepEqual(summary, [
      { tag: "hook", count: 2 },
      { tag: "java", count: 2 },
      { tag: "ssl", count: 1 }
    ]);
  });

  it("is empty for a library with no tags", () => {
    assert.deepEqual(tagSummary([script("a")]), []);
  });
});

describe("tag selection", () => {
  it("keeps a tag the library still carries", () => {
    assert.equal(reconcileTag("ssl", ["java", "ssl"]), "ssl");
    assert.equal(reconcileTag("SSL", ["java", "ssl"]), "ssl");
  });

  it("clears a tag whose last script went away", () => {
    assert.equal(reconcileTag("ssl", ["java"]), "");
    assert.equal(reconcileTag("ssl", []), "");
  });

  it("leaves an empty selection empty", () => {
    assert.equal(reconcileTag("", ["java"]), "");
    assert.equal(reconcileTag("   ", ["java"]), "");
  });

  it("releases the list when the selected tag is retired", () => {
    // The deadlock: the chip bar is hidden once no tag is left, so a stale
    // selection would hide every remaining row with no control to clear it.
    const before = [script("pin", { tags: ["ssl"] }), script("plain")];
    const selected = "ssl";

    assert.deepEqual(
      filterScripts(before, { tag: selected }).map((entry) => entry.id),
      ["pin"]
    );

    const after = [script("plain")];
    const kept = reconcileTag(selected, tagSummary(after).map((entry) => entry.tag));

    assert.equal(kept, "");
    assert.deepEqual(
      filterScripts(after, { tag: kept }).map((entry) => entry.id),
      ["plain"]
    );
  });
});

describe("hub grouping", () => {
  const templates = [
    template("probe", "Diagnostics"),
    template("classes", "Info"),
    template("intents", "Info"),
    template("hook", "Java"),
    template("orphan", "   ")
  ];

  it("groups by category in catalog order, keeping template order", () => {
    assert.deepEqual(
      groupTemplatesByCategory(templates).map((group) => ({
        category: group.category,
        ids: group.templates.map((entry) => entry.id)
      })),
      [
        { category: "Diagnostics", ids: ["probe"] },
        { category: "Info", ids: ["classes", "intents"] },
        { category: "Java", ids: ["hook"] },
        { category: "Other", ids: ["orphan"] }
      ]
    );
  });

  it("drops a category once its last template is filtered out", () => {
    const filtered = filterTemplates(templates, "intent");

    assert.deepEqual(groupTemplatesByCategory(filtered).map((group) => group.category), ["Info"]);
  });

  it("searches name, description, category, and tags", () => {
    const catalog = [
      template("hook", "Java", { name: "Method hook", description: "Hooks a method", tags: ["arguments"] }),
      template("pin", "Security", { name: "SSL pinning", description: "Bypasses pinning", tags: ["trust"] })
    ];

    assert.deepEqual(filterTemplates(catalog, "PINNING").map((entry) => entry.id), ["pin"]);
    assert.deepEqual(filterTemplates(catalog, "java").map((entry) => entry.id), ["hook"]);
    assert.deepEqual(filterTemplates(catalog, "arguments").map((entry) => entry.id), ["hook"]);
    assert.deepEqual(
      filterTemplates(catalog, "").map((entry) => entry.id),
      ["hook", "pin"]
    );
    assert.equal(filterTemplates(catalog, "").length, catalog.length);
    assert.deepEqual(filterTemplates(catalog, "zzz"), []);
  });
});
