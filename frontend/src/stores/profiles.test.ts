/**
 * Profile store: the list is ordered by use, a save is an upsert, and a delete
 * drops the "last run" pointer that named the removed record.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { Profile, ProfileSaveRequest } from "../ipc/types.ts";

function profile(id: string, overrides: Partial<Profile> = {}): Profile {
  return {
    id,
    name: `Profile ${id}`,
    deviceSerial: "SERIAL",
    packageName: "com.example.target",
    target: "com.example.target",
    mode: "attach",
    targetKind: "package",
    scriptName: "hook.js",
    scriptSource: "Java.perform(() => {});",
    scriptID: "",
    variables: {},
    serverPath: "",
    createdAt: "2025-01-01T00:00:00.000Z",
    updatedAt: "2025-01-01T00:00:00.000Z",
    lastRunAt: "",
    ...overrides
  };
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  list: async (): Promise<Profile[]> => [],
  last: async (): Promise<Profile | null> => null,
  save: async (request: ProfileSaveRequest): Promise<Profile> =>
    profile(request.id ?? "new", {
      name: request.name ?? "",
      target: request.target ?? ""
    }),
  remove: async (_request: { id: string }): Promise<null> => null,
  mark: async (request: { id: string }): Promise<Profile> => profile(request.id)
};

mock.module("../ipc/client.ts", {
  namedExports: {
    profileList: () => transport.list(),
    profileLast: () => transport.last(),
    profileSave: (request: ProfileSaveRequest) => transport.save(request),
    profileDelete: (request: { id: string }) => transport.remove(request),
    profileMarkRun: (request: { id: string }) => transport.mark(request)
  }
});

const store = await import("./profiles.ts");

beforeEach(() => {
  transport.list = async () => [];
  transport.last = async () => null;
  transport.save = async (request) =>
    profile(request.id ?? "new", { name: request.name ?? "", target: request.target ?? "" });
  transport.remove = async () => null;
  transport.mark = async (request) => profile(request.id);
});

describe("refresh", () => {
  it("orders the most recently run first, then the most recently touched", async () => {
    transport.list = async () => [
      profile("old", {
        name: "Old",
        lastRunAt: "2025-01-01T00:00:00.000Z",
        updatedAt: "2025-01-03T00:00:00.000Z"
      }),
      profile("never", { name: "Never", lastRunAt: "" }),
      profile("new", {
        name: "New",
        lastRunAt: "2025-01-02T00:00:00.000Z",
        updatedAt: "2025-01-02T00:00:00.000Z"
      })
    ];

    await store.refreshProfiles();

    assert.deepEqual(
      store.profileListState.value.map((entry) => entry.id),
      ["new", "old", "never"]
    );
    assert.equal(store.profileLastRun.value?.id, "new");
  });

  it("keeps the list unchanged when the read fails", async () => {
    transport.list = async () => [profile("known")];
    await store.refreshProfiles();

    transport.list = async () => {
      throw new Error("storage offline");
    };
    await store.refreshProfiles();

    assert.deepEqual(
      store.profileListState.value.map((entry) => entry.id),
      ["known"]
    );
    assert.equal(store.profileError.value?.code, "internal");
  });
});

describe("hydration", () => {
  it("reads the list and the last-run pointer in one call", async () => {
    transport.list = async () => [
      profile("known", { lastRunAt: "2025-01-02T00:00:00.000Z" }),
      profile("older", { lastRunAt: "2025-01-01T00:00:00.000Z" })
    ];
    transport.last = async () => profile("known", { lastRunAt: "2025-01-02T00:00:00.000Z" });

    const list = await store.hydrateProfiles();

    assert.equal(list.length, 2);
    assert.equal(store.profileListState.value.length, 2);
    assert.equal(store.profileLastRun.value?.id, "known");
    assert.equal(store.profileError.value, null);
  });

  it("resolves without inventing a profile when storage fails", async () => {
    transport.list = async () => {
      throw new Error("profiles.json is corrupt");
    };
    transport.last = async () => {
      throw new Error("profile_last must not be read after a failed list");
    };

    await assert.doesNotReject(store.hydrateProfiles());

    // The failed list read stops the hydration, and the error that explains the
    // empty list is still the one on screen.
    assert.equal(store.profileError.value?.code, "internal");
    assert.match(store.profileError.value?.message ?? "", /profiles\.json is corrupt/);
  });
});

describe("loadLastProfile", () => {
  it("adopts a last-run profile that the list did not carry", async () => {
    transport.last = async () => profile("from-backend", { lastRunAt: "2025-02-01T00:00:00.000Z" });

    const loaded = await store.loadLastProfile();

    assert.equal(loaded?.id, "from-backend");
    assert.equal(store.profileLastRun.value?.id, "from-backend");
    assert.ok(store.profileListState.value.some((entry) => entry.id === "from-backend"));
  });

  it("reports no last run without inventing a profile", async () => {
    const loaded = await store.loadLastProfile();
    assert.equal(loaded, null);
  });
});

describe("save and delete", () => {
  it("appends a new profile and updates an existing one in place", async () => {
    transport.list = async () => [profile("existing", { name: "Before" })];
    await store.refreshProfiles();

    await store.saveProfile({ name: "After", id: "existing" });
    assert.equal(store.profileListState.value.length, 1);
    assert.equal(store.profileListState.value[0]?.name, "After");

    await store.saveProfile({ name: "Fresh" });
    assert.equal(store.profileListState.value.length, 2);
  });

  it("removes a profile and clears the last-run pointer when it named that record", async () => {
    transport.list = async () => [profile("gone", { lastRunAt: "2025-01-05T00:00:00.000Z" })];
    await store.refreshProfiles();
    assert.equal(store.profileLastRun.value?.id, "gone");

    const removed = await store.deleteProfile("gone");

    assert.equal(removed, true);
    assert.equal(store.profileLastRun.value, null);
    assert.equal(store.profileListState.value.length, 0);
  });

  it("does not remove a profile when the write fails", async () => {
    transport.list = async () => [profile("kept")];
    await store.refreshProfiles();

    transport.remove = async () => {
      throw new Error("disk full");
    };

    assert.equal(await store.deleteProfile("kept"), false);
    assert.equal(store.profileListState.value.length, 1);
  });

  it("records a run and moves the profile to the top", async () => {
    transport.list = async () => [
      profile("first", { lastRunAt: "2025-01-01T00:00:00.000Z" }),
      profile("second", { lastRunAt: "" })
    ];
    await store.refreshProfiles();

    transport.mark = async (request) =>
      profile(request.id, { lastRunAt: "2025-03-01T00:00:00.000Z" });

    await store.markProfileRun("second");

    assert.equal(store.profileLastRun.value?.id, "second");
    assert.equal(store.profileListState.value[0]?.id, "second");
  });
});
