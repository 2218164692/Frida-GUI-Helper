/**
 * Local script store: opening a script writes the editor document, saving the
 * document updates the same record, and a failed delete leaves the list intact.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type { LocalScript, ScriptSaveRequest } from "../ipc/types.ts";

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

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  list: async (): Promise<LocalScript[]> => [],
  saves: [] as ScriptSaveRequest[],
  remove: async (_request: { id: string }): Promise<null> => null,
  runs: [] as string[]
};

mock.module("../ipc/client.ts", {
  namedExports: {
    scriptLocalList: () => transport.list(),
    scriptLocalSave: async (request: ScriptSaveRequest) => {
      transport.saves.push(request);
      return script(request.id ?? "created", {
        name: request.name ?? "",
        source: request.source ?? "",
        origin: request.origin ?? "local"
      });
    },
    scriptLocalDelete: (request: { id: string }) => transport.remove(request),
    scriptLocalRecordRun: async (request: { id: string }) => {
      transport.runs.push(request.id);
      return null;
    }
  }
});

const editor = await import("./editor.ts");
const store = await import("./scripts.ts");

beforeEach(() => {
  transport.list = async () => [];
  transport.saves = [];
  transport.remove = async () => null;
  transport.runs = [];
  store.clearScripts();
  editor.loadEditorDocument({ source: "current();", name: "current.js", id: null });
});

describe("refresh", () => {
  it("orders favorites first, then the most recently used", async () => {
    transport.list = async () => [
      script("plain", { lastUsedAt: "2025-01-03T00:00:00.000Z" }),
      script("favorite", { favorite: true, lastUsedAt: "" }),
      script("older", { lastUsedAt: "2025-01-02T00:00:00.000Z" })
    ];

    await store.refreshScripts();

    assert.deepEqual(
      store.scriptListState.value.map((entry) => entry.id),
      ["favorite", "plain", "older"]
    );
  });
});

describe("open and save", () => {
  it("loads a saved script into the editor document", async () => {
    transport.list = async () => [script("hook", { name: "Hook", source: "hook();" })];
    await store.refreshScripts();

    const opened = store.openScript("hook");

    assert.equal(opened?.id, "hook");
    assert.equal(editor.editorSource.value, "hook();");
    assert.equal(editor.editorScriptName.value, "Hook");
    assert.equal(editor.editorScriptId.value, "hook");
  });

  it("creates a script when the document has no id", async () => {
    const saved = await store.saveCurrentScript();

    assert.equal(saved?.id, "created");
    assert.equal(transport.saves[0]?.id, undefined);
    assert.equal(transport.saves[0]?.source, "current();");
    assert.equal(editor.editorScriptId.value, "created");
  });

  it("updates the same record when the document came from one", async () => {
    editor.loadEditorDocument({ source: "updated();", name: "hook.js", id: "hook" });

    await store.saveCurrentScript();

    assert.equal(transport.saves[0]?.id, "hook");
    assert.equal(store.scriptListState.value.length, 1);
    assert.equal(store.scriptListState.value[0]?.source, "updated();");
  });
});

describe("delete and record", () => {
  it("removes a script from the list", async () => {
    transport.list = async () => [script("gone")];
    await store.refreshScripts();

    assert.equal(await store.deleteScript("gone"), true);
    assert.equal(store.scriptListState.value.length, 0);
  });

  it("keeps the list when the delete fails", async () => {
    transport.list = async () => [script("kept")];
    await store.refreshScripts();

    transport.remove = async () => {
      throw new Error("read-only file");
    };

    assert.equal(await store.deleteScript("kept"), false);
    assert.equal(store.scriptListState.value.length, 1);
    assert.equal(store.scriptError.value?.message, "read-only file");
  });

  it("detaches the editor when the open script is deleted, so the next save creates", async () => {
    transport.list = async () => [script("hook", { name: "Hook" })];
    await store.refreshScripts();
    store.openScript("hook");
    assert.equal(editor.editorScriptId.value, "hook");

    assert.equal(await store.deleteScript("hook"), true);
    assert.equal(editor.editorScriptId.value, null);

    await store.saveCurrentScript();
    assert.equal(transport.saves[0]?.id, undefined);
  });

  it("records a run", async () => {
    await store.recordScriptRun("hook");
    assert.deepEqual(transport.runs, ["hook"]);
  });
});
