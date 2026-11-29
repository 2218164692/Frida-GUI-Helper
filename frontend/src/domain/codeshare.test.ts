/**
 * CodeShare review rules: reference shapes, digest shapes, provenance wording,
 * and the gate that decides whether a source may be adopted.
 *
 * Pure functions tested directly — no Vue, no IPC, no DOM.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  FINGERPRINT_GROUP_CHARS,
  FINGERPRINT_HEX_CHARS,
  MAX_QUERY_CHARS,
  clampQuery,
  codeshareOrigin,
  formatFingerprint,
  normalizeFingerprint,
  normalizeReference,
  provenanceNotice,
  reviewGate,
  trustPresentation
} from "./codeshare.ts";
import type { TrustState } from "../ipc/types.ts";

const DIGEST = "ab".repeat(32);

describe("normalizeReference", () => {
  it("accepts the wire form", () => {
    assert.equal(normalizeReference("owner/project-slug"), "owner/project-slug");
  });

  it("treats an @ prefix and surrounding slashes as the same project", () => {
    assert.equal(normalizeReference("@owner/project"), "owner/project");
    assert.equal(normalizeReference("  /owner/project/  "), "owner/project");
    assert.equal(normalizeReference("@owner/project/"), "owner/project");
    assert.equal(normalizeReference("/@owner/project/"), "owner/project");
    assert.equal(normalizeReference("///@owner/project///"), "owner/project");
  });

  it("reduces a pasted project URL to its reference", () => {
    assert.equal(
      normalizeReference("https://codeshare.frida.re/@owner/ssl-pinning/"),
      "owner/ssl-pinning"
    );
    assert.equal(normalizeReference("https://mirror.example/owner/slug"), "owner/slug");
  });

  it("keeps the dots, dashes, and underscores the backend allows", () => {
    assert.equal(normalizeReference("ow_ner.dev/a-b.c_1"), "ow_ner.dev/a-b.c_1");
  });

  it("refuses anything that is not exactly two valid segments", () => {
    for (const value of [
      "",
      "   ",
      "owner",
      "owner/",
      "/owner",
      "a/b/c",
      "https://codeshare.frida.re/",
      "owner/../etc",
      "owner/slug?page=2",
      "owner/slu g",
      "own er/slug",
      "owner/slug#top"
    ]) {
      assert.equal(normalizeReference(value), null, value);
    }
  });

  it("does not crash on a broken percent-escape", () => {
    assert.equal(normalizeReference("https://x.example/owner/%E0%A4%A"), null);
  });
});

describe("normalizeFingerprint", () => {
  it("lowercases and accepts a 64-hex digest", () => {
    assert.equal(FINGERPRINT_HEX_CHARS, 64);
    assert.equal(normalizeFingerprint(DIGEST), DIGEST);
    assert.equal(normalizeFingerprint(`  ${DIGEST.toUpperCase()}  `), DIGEST);
  });

  it("refuses a digest of the wrong length or alphabet", () => {
    assert.equal(normalizeFingerprint(""), null);
    assert.equal(normalizeFingerprint(DIGEST.slice(0, FINGERPRINT_HEX_CHARS - 1)), null);
    assert.equal(normalizeFingerprint(`${DIGEST}0`), null);
    assert.equal(normalizeFingerprint("g".repeat(FINGERPRINT_HEX_CHARS)), null);
  });
});

describe("formatFingerprint", () => {
  it("groups the digest for reading without losing a character", () => {
    const formatted = formatFingerprint(DIGEST);

    assert.equal(formatted.replace(/\s/g, ""), DIGEST);
    assert.equal(formatted.split(" ").length, 64 / FINGERPRINT_GROUP_CHARS);
    assert.equal(formatted.split(" ")[0], DIGEST.slice(0, FINGERPRINT_GROUP_CHARS));
  });

  it("shows an invalid digest as it arrived", () => {
    assert.equal(formatFingerprint(" not-a-digest "), "not-a-digest");
    assert.equal(formatFingerprint(DIGEST.toUpperCase()), formatFingerprint(DIGEST));
  });
});

describe("clampQuery", () => {
  it("trims and caps at the backend's limit", () => {
    assert.equal(clampQuery("  ssl pinning  "), "ssl pinning");
    assert.equal(clampQuery("a".repeat(MAX_QUERY_CHARS + 20)).length, MAX_QUERY_CHARS);
  });

  it("counts a code point as one character, like the backend", () => {
    assert.equal(clampQuery("🦀".repeat(MAX_QUERY_CHARS + 5)), "🦀".repeat(MAX_QUERY_CHARS));
  });
});

describe("provenanceNotice", () => {
  it("says nothing for a clean online result", () => {
    assert.equal(provenanceNotice({ origin: "online", cachedAt: null, warning: null }), null);
  });

  it("names the cache and the cause when the request fell back", () => {
    const notice = provenanceNotice({
      origin: "cache",
      cachedAt: "2025-01-01T00:00:00.000Z",
      warning: "request timed out"
    });

    assert.match(notice ?? "", /offline/);
    assert.match(notice ?? "", /2025-01-01T00:00:00\.000Z/);
    assert.match(notice ?? "", /request timed out/);
  });

  it("still warns for a cached copy with no timestamp or cause", () => {
    const notice = provenanceNotice({ origin: "cache", cachedAt: null, warning: null });

    assert.match(notice ?? "", /earlier copy/);
  });

  it("keeps a warning that arrived with an online result", () => {
    const notice = provenanceNotice({
      origin: "online",
      cachedAt: null,
      warning: "one card could not be parsed"
    });

    assert.equal(notice, "one card could not be parsed");
  });
});

describe("trustPresentation", () => {
  it("presents every state, and only trusted needs no review", () => {
    const states: TrustState[] = ["new", "trusted", "changed"];

    assert.deepEqual(
      states.map((state) => trustPresentation(state).requiresReview),
      [true, false, true]
    );
    assert.deepEqual(
      states.map((state) => trustPresentation(state).tone),
      ["neutral", "success", "warning"]
    );
    assert.deepEqual(
      states.map((state) => trustPresentation(state).callout === null),
      [false, true, false]
    );
  });

  it("makes the changed state the loud one", () => {
    const changed = trustPresentation("changed");

    assert.match(changed.label, /changed/i);
    assert.match(changed.callout ?? "", /fingerprint/i);
    assert.match(changed.callout ?? "", /Re-read/);
  });
});

describe("reviewGate", () => {
  it("withholds adoption until the source is trusted", () => {
    assert.equal(reviewGate("trusted").requiresReview, false);
    assert.equal(reviewGate("trusted").reason, null);

    for (const state of ["new", "changed"] as const) {
      const gate = reviewGate(state);

      assert.equal(gate.requiresReview, true);
      assert.equal(gate.reason, trustPresentation(state).callout);
    }
  });
});

describe("codeshareOrigin", () => {
  it("namespaces the reference on a saved library record", () => {
    assert.equal(codeshareOrigin("@owner/slug/"), "codeshare:owner/slug");
    assert.equal(codeshareOrigin("owner/slug"), "codeshare:owner/slug");
  });

  it("keeps an unusable reference visible instead of inventing one", () => {
    assert.equal(codeshareOrigin("  not-a-reference "), "codeshare:not-a-reference");
  });
});
