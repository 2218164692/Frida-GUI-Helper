/**
 * CodeShare store behaviour: browse paging, the offline/cache notice, the review
 * fetch, the trust mutation, and the refusal paths.
 *
 * The transport and the collaborating stores are mocked at the seam — the rules
 * under test are the store's: what it hands the backend, what it keeps, and what
 * it refuses to do without a reviewed project.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type {
  AppError,
  CodeshareSearchRequest,
  ProjectSummary,
  SearchResult,
  SharedProject,
  TrustState
} from "../ipc/types.ts";

/* -------------------------------------------------------------------------- */
/* Mutable transport                                                          */
/* -------------------------------------------------------------------------- */

const DIGEST = "ab".repeat(32);
const OTHER_DIGEST = "cd".repeat(32);
const AT = "2025-01-01T00:00:00.000Z";

function summary(reference: string): ProjectSummary {
  const [owner = "", slug = ""] = reference.split("/");

  return {
    reference,
    name: slug,
    description: `${slug} description`,
    owner,
    slug,
    likes: 3,
    views: "12K",
    url: `https://codeshare.frida.re/@${reference}/`
  };
}

function result(overrides: Partial<SearchResult> = {}): SearchResult {
  return {
    items: [summary("owner/slug")],
    query: "",
    page: 1,
    totalPages: 1,
    source: "online",
    cachedAt: null,
    warning: null,
    ...overrides
  };
}

function shared(overrides: Partial<SharedProject> = {}): SharedProject {
  return {
    reference: "owner/slug",
    id: "project-1",
    name: "SSL pinning bypass",
    description: "Bypasses certificate pinning",
    owner: "owner",
    slug: "slug",
    fridaVersion: "17.1.0",
    likes: 9,
    source: "// reviewed source\nJava.perform(function () {});\n",
    fingerprint: DIGEST,
    trustState: "new",
    url: "https://codeshare.frida.re/@owner/slug/",
    origin: "online",
    cachedAt: null,
    warning: null,
    ...overrides
  };
}

const transport = {
  search: async (_request: CodeshareSearchRequest): Promise<SearchResult> => result(),
  project: async (_request: { reference: string }): Promise<SharedProject> => shared(),
  trust: async (_request: { reference: string; fingerprint: string }): Promise<TrustState> =>
    "trusted",
  save: async (_request: { origin?: string }): Promise<unknown> => ({}),
  searches: [] as CodeshareSearchRequest[],
  projects: [] as string[],
  trusts: [] as { reference: string; fingerprint: string }[],
  saves: [] as Record<string, unknown>[],
  refreshes: 0,
  loaded: [] as { source: string; name: string; id: string | null }[],
  notes: [] as { message: string; level: string }[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    codeshareSearch: (request: CodeshareSearchRequest) => {
      transport.searches.push(request);
      return transport.search(request);
    },
    codeshareProject: (request: { reference: string }) => {
      transport.projects.push(request.reference);
      return transport.project(request);
    },
    codeshareTrust: (request: { reference: string; fingerprint: string }) => {
      transport.trusts.push(request);
      return transport.trust(request);
    },
    scriptLocalSave: (request: Record<string, unknown>) => {
      transport.saves.push(request);
      return transport.save(request);
    }
  }
});

mock.module("./editor.ts", {
  namedExports: {
    loadEditorDocument: (document: { source: string; name: string; id: string | null }) => {
      transport.loaded.push(document);
    }
  }
});

mock.module("./scripts.ts", {
  namedExports: {
    refreshScripts: async () => {
      transport.refreshes += 1;
      return [];
    }
  }
});

mock.module("./workbench.ts", {
  namedExports: {
    recordNote: (message: string, level = "info") => {
      transport.notes.push({ message, level });
    }
  }
});

const store = await import("./codeshare.ts");

/* -------------------------------------------------------------------------- */
/* Fixtures                                                                   */
/* -------------------------------------------------------------------------- */

const UNREACHABLE: AppError = {
  code: "codeshare_unreachable",
  message: "CodeShare could not be reached and no cached copy exists",
  detail: null,
  recovery: null,
  retryable: true
};

const STORAGE_FAILURE: AppError = {
  code: "storage_io",
  message: "the trust store could not be written",
  detail: null,
  recovery: null,
  retryable: true
};

function deferred<T>(): {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (error: unknown) => void;
} {
  let settle: ((value: T) => void) | null = null;
  let fail: ((error: unknown) => void) | null = null;
  const promise = new Promise<T>((resolve, reject) => {
    settle = resolve;
    fail = reject;
  });

  return {
    promise,
    resolve: (value: T) => (settle as (v: T) => void)(value),
    reject: (error: unknown) => (fail as (e: unknown) => void)(error)
  };
}

function reset(): void {
  transport.search = async () => result();
  transport.project = async () => shared();
  transport.trust = async () => "trusted";
  transport.save = async () => ({});
  transport.searches = [];
  transport.projects = [];
  transport.trusts = [];
  transport.saves = [];
  transport.refreshes = 0;
  transport.loaded = [];
  transport.notes = [];
}

beforeEach(() => {
  reset();
  store.clearCodeShare();
});

/* -------------------------------------------------------------------------- */
/* Browse                                                                     */
/* -------------------------------------------------------------------------- */

describe("browsing", () => {
  it("keeps the page the backend answered and its count", async () => {
    transport.search = async (request) =>
      result({ query: request.query, page: request.page, totalPages: 3, items: [summary("a/b")] });

    const answer = await store.searchCodeShare("  ssl pinning  ", 2);

    assert.deepEqual(transport.searches, [{ query: "ssl pinning", page: 2 }]);
    assert.equal(answer?.page, 2);
    assert.equal(store.codeshareQuery.value, "ssl pinning");
    assert.equal(store.codesharePage.value, 2);
    assert.equal(store.codeshareTotalPages.value, 3);
    assert.deepEqual(
      store.codeshareResults.value.map((item) => item.reference),
      ["a/b"]
    );
    assert.equal(store.codeshareSearchError.value, null);
  });

  it("caps the query at the backend's limit", async () => {
    await store.searchCodeShare("x".repeat(300));

    assert.equal(transport.searches[0]?.query?.length, 120);
  });

  it("steps forward and back, and stops at both ends", async () => {
    transport.search = async (request) =>
      result({ query: request.query, page: request.page, totalPages: 2 });

    await store.searchCodeShare("hook", 1);
    assert.equal(store.codeshareCanPreviousPage.value, false);
    assert.equal(await store.previousCodeSharePage(), null);
    assert.equal(transport.searches.length, 1);

    await store.nextCodeSharePage();
    assert.equal(store.codesharePage.value, 2);
    assert.equal(store.codeshareCanNextPage.value, false);
    assert.equal(await store.nextCodeSharePage(), null);

    await store.previousCodeSharePage();
    assert.deepEqual(
      transport.searches.map((request) => request.page),
      [1, 2, 1]
    );
    assert.equal(transport.searches[2]?.query, "hook");
  });

  it("reports a failed search and keeps the page it had", async () => {
    transport.search = async () => result({ items: [summary("kept/row")] });
    await store.searchCodeShare("");

    transport.search = async () => {
      throw UNREACHABLE;
    };
    assert.equal(await store.searchCodeShare("offline"), null);

    assert.equal(store.codeshareSearchError.value?.code, "codeshare_unreachable");
    assert.deepEqual(
      store.codeshareResults.value.map((item) => item.reference),
      ["kept/row"]
    );
    assert.equal(transport.notes.at(-1)?.level, "error");
  });

  it("surfaces the cache fallback with the timestamp and the cause", async () => {
    transport.search = async () =>
      result({
        source: "cache",
        cachedAt: AT,
        warning: "request timed out"
      });

    await store.searchCodeShare("");

    const notice = store.codeshareSearchNotice.value;
    assert.match(notice ?? "", /offline/);
    assert.match(notice ?? "", /2025-01-01T00:00:00\.000Z/);
    assert.match(notice ?? "", /request timed out/);
  });

  it("says nothing when the page arrived live", async () => {
    await store.searchCodeShare("");

    assert.equal(store.codeshareSearchNotice.value, null);
  });

  it("discards a page a newer search superseded", async () => {
    const slow = deferred<SearchResult>();
    let call = 0;
    transport.search = () => {
      call += 1;
      return call === 1 ? slow.promise : Promise.resolve(result({ query: "fast", items: [summary("new/row")] }));
    };

    const first = store.searchCodeShare("slow");
    await store.searchCodeShare("fast");

    slow.resolve(result({ query: "slow", totalPages: 9, items: [summary("old/row")] }));

    assert.equal(await first, null);
    assert.equal(store.codeshareQuery.value, "fast");
    assert.equal(store.codeshareTotalPages.value, 1);
    assert.deepEqual(
      store.codeshareResults.value.map((item) => item.reference),
      ["new/row"]
    );
  });

  it("does not turn a superseded failure into the current error", async () => {
    const slow = deferred<SearchResult>();
    let call = 0;
    transport.search = () => {
      call += 1;
      return call === 1 ? slow.promise : Promise.resolve(result({ query: "fast" }));
    };

    const first = store.searchCodeShare("slow");
    await store.searchCodeShare("fast");

    slow.reject(UNREACHABLE);

    assert.equal(await first, null);
    assert.equal(store.codeshareSearchError.value, null);
    assert.equal(transport.notes.filter((note) => note.level === "error").length, 0);
  });

  it("keeps the spinner for the newest search only", async () => {
    const first = deferred<SearchResult>();
    const second = deferred<SearchResult>();
    let call = 0;
    transport.search = () => {
      call += 1;
      return call === 1 ? first.promise : second.promise;
    };

    const older = store.searchCodeShare("older");
    const newer = store.searchCodeShare("newer");
    assert.equal(store.codeshareSearching.value, true);

    first.resolve(result({ query: "older" }));
    await older;
    assert.equal(store.codeshareSearching.value, true);

    second.resolve(result({ query: "newer" }));
    await newer;
    assert.equal(store.codeshareSearching.value, false);
  });
});

/* -------------------------------------------------------------------------- */
/* Inspect                                                                    */
/* -------------------------------------------------------------------------- */

describe("inspecting a project", () => {
  it("normalises the reference before it is sent", async () => {
    await store.inspectProject("https://codeshare.frida.re/@owner/slug/");

    assert.deepEqual(transport.projects, ["owner/slug"]);
    assert.equal(store.codeshareProject.value?.reference, "owner/slug");
    assert.equal(store.codeshareProject.value?.fingerprint, DIGEST);
    assert.equal(store.codeshareTrustState.value, "new");
  });

  it("refuses an unusable reference without a round trip", async () => {
    assert.equal(await store.inspectProject("not-a-reference"), null);

    assert.deepEqual(transport.projects, []);
    assert.equal(store.codeshareProjectError.value?.code, "params_invalid");
    assert.equal(transport.notes.at(-1)?.level, "error");
  });

  it("keeps the backend failure and leaves no project behind", async () => {
    transport.project = async () => {
      throw UNREACHABLE;
    };

    assert.equal(await store.inspectProject("owner/slug"), null);
    assert.equal(store.codeshareProject.value, null);
    assert.equal(store.codeshareProjectError.value?.code, "codeshare_unreachable");
  });

  it("surfaces a cached source as a warning", async () => {
    transport.project = async () =>
      shared({ origin: "cache", cachedAt: AT, warning: "project cache used" });

    await store.inspectProject("owner/slug");

    assert.match(store.codeshareProjectNotice.value ?? "", /project cache used/);
  });

  it("drops the reviewed source when the panel returns to the list", async () => {
    await store.inspectProject("owner/slug");
    store.clearCodeShareProject();

    assert.equal(store.codeshareProject.value, null);
    assert.equal(store.codeshareProjectError.value, null);
  });

  it("accepts a reference wrapped in slashes around the @ prefix", async () => {
    await store.inspectProject("/@owner/slug/");

    assert.deepEqual(transport.projects, ["owner/slug"]);
    assert.equal(store.codeshareProject.value?.reference, "owner/slug");
  });

  it("discards a project a newer fetch superseded", async () => {
    const slow = deferred<SharedProject>();
    let call = 0;
    transport.project = () => {
      call += 1;
      return call === 1 ? slow.promise : Promise.resolve(shared({ reference: "new/row" }));
    };

    const first = store.inspectProject("old/row");
    await store.inspectProject("new/row");

    slow.resolve(shared({ reference: "old/row" }));

    assert.equal(await first, null);
    assert.equal(store.codeshareProject.value?.reference, "new/row");
  });

  it("does not resurrect a project closed mid-fetch", async () => {
    const slow = deferred<SharedProject>();
    transport.project = () => slow.promise;

    const pending = store.inspectProject("owner/slug");
    store.closeCodeShare();

    slow.resolve(shared());

    assert.equal(await pending, null);
    assert.equal(store.codeshareProject.value, null);
    assert.equal(store.codeshareLoadingProject.value, false);
  });

  it("does not paint a superseded fetch's failure", async () => {
    const slow = deferred<SharedProject>();
    let call = 0;
    transport.project = () => {
      call += 1;
      return call === 1 ? slow.promise : Promise.resolve(shared({ reference: "new/row" }));
    };

    const first = store.inspectProject("old/row");
    await store.inspectProject("new/row");

    slow.reject(UNREACHABLE);

    assert.equal(await first, null);
    assert.equal(store.codeshareProjectError.value, null);
    assert.equal(store.codeshareProject.value?.reference, "new/row");
  });

  it("clears the spinner when an invalid reference aborts a fetch in flight", async () => {
    const slow = deferred<SharedProject>();
    transport.project = () => slow.promise;

    const pending = store.inspectProject("owner/slug");
    // The spinner only exists because the fetch above is still unanswered.
    assert.equal(store.codeshareBusy.value, true);

    // A refused reference bumps the generation, so the pending fetch's `finally`
    // can no longer own the spinner: this early return has to clear it itself.
    assert.equal(await store.inspectProject("not-a-reference"), null);
    assert.equal(store.codeshareProjectError.value?.code, "params_invalid");
    assert.equal(store.codeshareLoadingProject.value, false);
    assert.equal(store.codeshareBusy.value, false);

    slow.resolve(shared({ reference: "owner/slug" }));

    // The aborted fetch answers into a review the user already left.
    assert.equal(await pending, null);
    assert.equal(store.codeshareProject.value, null);
    assert.equal(store.codeshareLoadingProject.value, false);
    assert.equal(store.codeshareBusy.value, false);
  });
});

/* -------------------------------------------------------------------------- */
/* Trust and adoption                                                        */
/* -------------------------------------------------------------------------- */

describe("trust and adoption", () => {
  it("trusts the displayed fingerprint and loads the source", async () => {
    await store.inspectProject("owner/slug");

    assert.equal(await store.trustAndLoad(), true);

    assert.deepEqual(transport.trusts, [{ reference: "owner/slug", fingerprint: DIGEST }]);
    assert.equal(store.codeshareProject.value?.trustState, "trusted");
    assert.equal(store.codeshareTrustState.value, "trusted");
    assert.deepEqual(transport.loaded, [
      { source: shared().source, name: "SSL pinning bypass", id: null }
    ]);
  });

  it("re-records trust when the source changed since the last review", async () => {
    transport.project = async () => shared({ fingerprint: OTHER_DIGEST, trustState: "changed" });
    await store.inspectProject("owner/slug");

    assert.equal(store.codeshareTrustState.value, "changed");

    assert.equal(await store.trustAndLoad(), true);
    assert.deepEqual(transport.trusts, [{ reference: "owner/slug", fingerprint: OTHER_DIGEST }]);
    assert.equal(store.codeshareProject.value?.trustState, "trusted");
  });

  it("does not rewrite trust that already matches", async () => {
    transport.project = async () => shared({ trustState: "trusted" });
    await store.inspectProject("owner/slug");

    assert.equal(await store.trustAndLoad(), true);
    assert.deepEqual(transport.trusts, []);
    assert.equal(transport.loaded.length, 1);
  });

  it("saves a reviewed script under the codeshare origin", async () => {
    await store.inspectProject("@owner/slug");
    assert.equal(await store.trustAndSave(), true);

    assert.deepEqual(transport.saves, [
      {
        name: "SSL pinning bypass",
        description: "Bypasses certificate pinning",
        tags: [],
        favorite: false,
        source: shared().source,
        origin: "codeshare:owner/slug"
      }
    ]);
    assert.equal(transport.refreshes, 1);
    assert.equal(transport.loaded.length, 0);
  });

  it("refuses to trust or load without a fetched project", async () => {
    assert.equal(await store.trustAndLoad(), false);
    assert.equal(await store.trustAndSave(), false);

    assert.deepEqual(transport.trusts, []);
    assert.deepEqual(transport.saves, []);
    assert.deepEqual(transport.loaded, []);
    assert.match(transport.notes.at(-1)?.message ?? "", /no CodeShare project/);
    assert.equal(transport.notes.at(-1)?.level, "error");
  });

  it("does not load when the trust write fails", async () => {
    transport.trust = async () => {
      throw STORAGE_FAILURE;
    };
    await store.inspectProject("owner/slug");

    assert.equal(await store.trustAndLoad(), false);

    assert.equal(store.codeshareProject.value?.trustState, "new");
    assert.deepEqual(transport.loaded, []);
    assert.equal(store.codeshareProjectError.value?.code, "storage_io");
  });

  it("does not save when the trust write fails", async () => {
    transport.trust = async () => {
      throw STORAGE_FAILURE;
    };
    await store.inspectProject("owner/slug");

    assert.equal(await store.trustAndSave(), false);
    assert.deepEqual(transport.saves, []);
  });

  it("refuses to adopt when the trust store declines the fingerprint", async () => {
    transport.trust = async () => "changed";
    await store.inspectProject("owner/slug");

    assert.equal(await store.trustAndLoad(), false);

    assert.deepEqual(transport.loaded, []);
    assert.equal(store.codeshareProjectError.value?.code, "codeshare_fingerprint_mismatch");
  });

  it("refuses a malformed digest without a round trip", async () => {
    transport.project = async () => shared({ fingerprint: "not-a-digest" });
    await store.inspectProject("owner/slug");

    assert.equal(await store.trustAndLoad(), false);

    assert.deepEqual(transport.trusts, []);
    assert.deepEqual(transport.loaded, []);
    assert.equal(store.codeshareProjectError.value?.code, "params_invalid");
    assert.match(transport.notes.at(-1)?.message ?? "", /SHA-256 fingerprint/);
  });

  it("does not adopt a project closed while the trust write was in flight", async () => {
    await store.inspectProject("owner/slug");

    const write = deferred<TrustState>();
    transport.trust = () => write.promise;

    const adopting = store.trustAndLoad();
    store.closeCodeShare();

    write.resolve("trusted");

    assert.equal(await adopting, false);
    assert.equal(store.codeshareProject.value, null);
    assert.deepEqual(transport.loaded, []);
  });

  it("does not adopt a trust write that lands after another project opened", async () => {
    await store.inspectProject("owner/slug");

    const write = deferred<TrustState>();
    transport.trust = () => write.promise;
    transport.project = async () => shared({ reference: "other/project" });

    const adopting = store.trustAndLoad();
    await store.inspectProject("other/project");

    write.resolve("trusted");

    assert.equal(await adopting, false);
    assert.equal(store.codeshareProject.value?.reference, "other/project");
    assert.equal(store.codeshareProject.value?.trustState, "new");
    assert.deepEqual(transport.loaded, []);
    assert.deepEqual(transport.trusts, [{ reference: "owner/slug", fingerprint: DIGEST }]);
  });

  it("reports a failed save and keeps the reviewed source", async () => {
    transport.save = async () => {
      throw STORAGE_FAILURE;
    };
    await store.inspectProject("owner/slug");

    assert.equal(await store.trustAndSave(), false);

    assert.equal(store.codeshareProject.value?.reference, "owner/slug");
    assert.equal(store.codeshareProjectError.value?.code, "storage_io");
    assert.equal(transport.refreshes, 0);
  });
});

/* -------------------------------------------------------------------------- */
/* Dialog                                                                     */
/* -------------------------------------------------------------------------- */

describe("the dialog", () => {
  it("opens on a reference and fetches it for review", async () => {
    const outcome = await store.openCodeShare("owner/slug");

    assert.equal(store.codeshareOpen.value, true);
    assert.equal(outcome.kind, "project");
    assert.equal(outcome.kind === "project" && outcome.project.reference, "owner/slug");
    assert.deepEqual(transport.projects, ["owner/slug"]);
    assert.deepEqual(transport.searches, []);
  });

  it("loads the first page when opened without a reference", async () => {
    const outcome = await store.openCodeShare();

    assert.equal(store.codeshareOpen.value, true);
    assert.equal(outcome.kind, "browse");
    assert.deepEqual(transport.searches, [{ query: "", page: 1 }]);
  });

  it("reports a browse that failed as this call's failure", async () => {
    transport.search = async () => {
      throw UNREACHABLE;
    };

    const outcome = await store.openCodeShare();

    assert.equal(outcome.kind, "failed");
    assert.equal(outcome.kind === "failed" && outcome.error.code, "codeshare_unreachable");
  });

  it("reports a reference it could not fetch", async () => {
    transport.project = async () => {
      throw UNREACHABLE;
    };

    const outcome = await store.openCodeShare("@owner/slug/");

    assert.equal(outcome.kind, "failed");
    assert.equal(outcome.kind === "failed" && outcome.error.code, "codeshare_unreachable");
    assert.deepEqual(transport.projects, ["owner/slug"]);
  });

  it("retries the listing when the dialog is reopened after a failure", async () => {
    transport.search = async () => {
      throw UNREACHABLE;
    };
    assert.equal((await store.openCodeShare()).kind, "failed");
    assert.equal(store.codeshareSearchError.value?.code, "codeshare_unreachable");

    transport.search = async () => result({ items: [summary("a/b")] });
    const reopened = await store.openCodeShare();

    assert.equal(reopened.kind, "browse");
    assert.equal(transport.searches.length, 2);
    assert.equal(store.codeshareSearchError.value, null);
    assert.deepEqual(
      store.codeshareResults.value.map((item) => item.reference),
      ["a/b"]
    );
  });

  it("drops the reviewed source on close but keeps the results", async () => {
    await store.openCodeShare("owner/slug");
    assert.equal(store.codeshareProject.value?.reference, "owner/slug");

    store.closeCodeShare();

    assert.equal(store.codeshareOpen.value, false);
    assert.equal(store.codeshareProject.value, null);
  });
});
