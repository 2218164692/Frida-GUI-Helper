/**
 * Local script store: opening a script writes the editor document, saving the
 * document updates the same record, and a failed delete leaves the list intact.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it, mock } from "node:test";

import type {
  ImportedScript,
  LocalScript,
  ScriptSaveRequest,
  ScriptTemplate
} from "../ipc/types.ts";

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

function template(id: string, category = "Java"): ScriptTemplate {
  return {
    id,
    name: `Template ${id}`,
    category,
    description: `What ${id} does`,
    apiGeneration: "16/17",
    safetyTier: "safe",
    safetyNotes: `What ${id} changes`,
    tags: ["template"],
    source: `// template ${id}\n`,
    parameterCount: 0
  };
}

/** One catalog read, counted so a caching test can prove it happened once. */
async function readHub(): Promise<ScriptTemplate[]> {
  transport.hubReads += 1;
  return transport.hub;
}

/** Mutable transport: each test swaps in the behaviour it needs. */
const transport = {
  list: async (): Promise<LocalScript[]> => [],
  saves: [] as ScriptSaveRequest[],
  save: async (request: ScriptSaveRequest): Promise<LocalScript> => {
    transport.saves.push(request);
    return script(request.id ?? "created", {
      name: request.name ?? "",
      description: request.description ?? "",
      tags: request.tags ?? [],
      favorite: request.favorite ?? false,
      source: request.source ?? "",
      origin: request.origin ?? "local"
    });
  },
  remove: async (_request: { id: string }): Promise<null> => null,
  runs: [] as string[],
  hub: [template("probe", "Diagnostics"), template("hook")],
  hubReads: 0,
  readHub,
  imports: [] as string[],
  importFile: async (request: { path: string }): Promise<ImportedScript> => {
    transport.imports.push(request.path);
    return {
      name: "dropped.js",
      source: "// dropped\n",
      sizeBytes: 12,
      origin: "imported"
    };
  }
};

/** Application-log lines the store reported, in order. */
const notes: { message: string; level: string; source: string }[] = [];

mock.module("./workbench.ts", {
  namedExports: {
    recordNote: (message: string, level = "info", source = "workbench") => {
      notes.push({ message, level, source });
    }
  }
});

mock.module("../ipc/client.ts", {
  namedExports: {
    scriptLocalList: () => transport.list(),
    scriptLocalSave: (request: ScriptSaveRequest) => transport.save(request),
    scriptLocalDelete: (request: { id: string }) => transport.remove(request),
    scriptLocalRecordRun: async (request: { id: string }) => {
      transport.runs.push(request.id);
      return null;
    },
    scriptHubList: () => transport.readHub(),
    scriptImport: (request: { path: string }) => transport.importFile(request)
  }
});

const editor = await import("./editor.ts");
const store = await import("./scripts.ts");

beforeEach(() => {
  transport.list = async () => [];
  transport.saves = [];
  transport.save = async (request: ScriptSaveRequest) => {
    transport.saves.push(request);
    return script(request.id ?? "created", {
      name: request.name ?? "",
      description: request.description ?? "",
      tags: request.tags ?? [],
      favorite: request.favorite ?? false,
      source: request.source ?? "",
      origin: request.origin ?? "local"
    });
  };
  transport.remove = async () => null;
  transport.runs = [];
  transport.hub = [template("probe", "Diagnostics"), template("hook")];
  transport.hubReads = 0;
  transport.readHub = readHub;
  transport.imports = [];
  notes.length = 0;
  store.clearScripts();
  // The editor is a multi-tab singleton now; each test starts from one clean tab
  // so opening a document cannot inherit another test's tab for the same id.
  editor.resetEditorStoreForTest();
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

describe("hub templates", () => {
  it("reads the catalog once and caches it", async () => {
    const first = await store.loadHubTemplates();
    const second = await store.loadHubTemplates();

    assert.equal(transport.hubReads, 1);
    assert.deepEqual(
      first.map((entry) => entry.id),
      ["probe", "hook"]
    );
    assert.equal(second.length, 2);
    assert.deepEqual(
      store.scriptHubState.value.map((entry) => entry.id),
      ["probe", "hook"]
    );

    await store.loadHubTemplates(true);
    assert.equal(transport.hubReads, 2);
  });

  it("keeps the cached catalog when a forced read fails", async () => {
    await store.loadHubTemplates();
    transport.readHub = async () => {
      throw new Error("catalog missing");
    };

    const templates = await store.loadHubTemplates(true);

    assert.equal(templates.length, 2);
    assert.equal(store.scriptError.value?.message, "catalog missing");
    assert.match(notes.at(-1)?.message ?? "", /script hub read failed: catalog missing/);
  });

  it("opens a template as an unsaved document, so saving creates a copy", async () => {
    const opened = await store.openHubTemplate("hook");

    assert.equal(opened?.id, "hook");
    assert.equal(editor.editorSource.value, "// template hook\n");
    assert.equal(editor.editorScriptName.value, "Template hook");
    assert.equal(editor.editorScriptId.value, null);

    await store.saveCurrentScript();
    assert.equal(transport.saves[0]?.id, undefined);
  });

  it("returns null for an id the catalog does not carry", async () => {
    assert.equal(await store.openHubTemplate("nope"), null);
    assert.equal(editor.editorSource.value, "current();");
    assert.equal(editor.editorScriptId.value, null);
  });
});

describe("metadata", () => {
  it("preserves favorite, tags, description, and origin when editing a saved script", async () => {
    transport.list = async () => [
      script("hook", {
        name: "Hook",
        favorite: true,
        tags: ["java", "hook"],
        description: "Hooks methods",
        origin: "hub"
      })
    ];
    await store.refreshScripts();
    store.openScript("hook");
    editor.setEditorSource("hook({ retval: 1 });");

    await store.saveCurrentScript();

    assert.deepEqual(transport.saves[0], {
      id: "hook",
      name: "Hook",
      source: "hook({ retval: 1 });",
      favorite: true,
      tags: ["java", "hook"],
      description: "Hooks methods",
      origin: "hub"
    });
    assert.equal(store.scriptListState.value[0]?.favorite, true);
  });

  it("toggles the star through script_local_save and keeps the other fields", async () => {
    transport.list = async () => [
      script("pin", {
        name: "Pinning",
        tags: ["ssl"],
        description: "Bypass",
        origin: "imported"
      })
    ];
    await store.refreshScripts();

    const starred = await store.toggleScriptFavorite("pin");

    assert.equal(starred?.favorite, true);
    assert.deepEqual(transport.saves[0], {
      id: "pin",
      name: "Pinning",
      description: "Bypass",
      tags: ["ssl"],
      favorite: true,
      source: "// pin\n",
      origin: "imported"
    });
    assert.equal(store.scriptListState.value[0]?.favorite, true);

    notes.length = 0;
    await store.toggleScriptFavorite("pin");

    assert.equal(store.scriptListState.value[0]?.favorite, false);
    assert.match(notes[0]?.message ?? "", /script unstarred · Pinning/);
  });

  it("writes name, description, and normalised tags without touching the source", async () => {
    transport.list = async () => [script("hook", { name: "Hook", source: "hook();" })];
    await store.refreshScripts();
    store.openScript("hook");

    const saved = await store.saveScriptMetadata("hook", {
      name: "  Hook v2 ",
      description: "Second pass",
      tags: ["#Java", "java", "dex"]
    });

    assert.equal(saved?.name, "Hook v2");
    assert.deepEqual(transport.saves[0]?.tags, ["Java", "dex"]);
    assert.equal(transport.saves[0]?.source, "hook();");
    assert.equal(editor.editorScriptName.value, "Hook v2");
  });

  it("surfaces a failed metadata save through the store error", async () => {
    transport.list = async () => [script("hook", { name: "Hook" })];
    await store.refreshScripts();
    transport.save = async () => {
      throw new Error("the library is locked");
    };

    assert.equal(await store.saveScriptMetadata("hook", { description: "Second pass" }), null);
    assert.equal(store.scriptError.value?.message, "the library is locked");
    assert.match(notes.at(-1)?.message ?? "", /script metadata save failed: the library is locked/);
  });

  it("refuses a blank name and reports why", async () => {
    transport.list = async () => [script("hook")];
    await store.refreshScripts();

    assert.equal(await store.saveScriptMetadata("hook", { name: "   " }), null);
    assert.equal(transport.saves.length, 0);
    assert.match(notes[0]?.message ?? "", /a name is required/);
  });
});

describe("import", () => {
  it("reads the picked file and loads it as an unsaved document", async () => {
    const imported = await store.importLocalScript("C:/tmp/dropped.js");

    assert.deepEqual(transport.imports, ["C:/tmp/dropped.js"]);
    assert.equal(imported?.name, "dropped.js");
    assert.equal(editor.editorSource.value, "// dropped\n");
    assert.equal(editor.editorScriptName.value, "dropped.js");
    assert.equal(editor.editorScriptId.value, null);
    assert.match(notes[0]?.message ?? "", /script imported · dropped\.js \(12 B\)/);
  });

  it("reports a failed read and leaves the editor alone", async () => {
    transport.importFile = async () => {
      throw new Error("not utf-8");
    };

    assert.equal(await store.importLocalScript("C:/tmp/blob.js"), null);
    assert.equal(editor.editorSource.value, "current();");
    assert.match(notes[0]?.message ?? "", /script import failed: not utf-8/);
  });
});

describe("outcome reporting", () => {
  it("reports a successful save once, under the script source", () => {
    return store.saveCurrentScript().then(() => {
      assert.deepEqual(notes, [
        { message: "script saved · current.js", level: "info", source: "script" }
      ]);
    });
  });

  it("reports a failed save at error level instead of swallowing it", async () => {
    transport.save = async () => {
      throw new Error("disk is read-only");
    };

    const saved = await store.saveCurrentScript();

    assert.equal(saved, null);
    assert.equal(notes.length, 1);
    assert.equal(notes[0]?.level, "error");
    assert.match(notes[0]?.message ?? "", /script save failed: disk is read-only/);
    assert.equal(store.scriptError.value?.message, "disk is read-only");
  });

  it("reports a delete outcome and a failed refresh", async () => {
    transport.list = async () => [script("gone", { name: "Gone" })];
    await store.refreshScripts();
    await store.deleteScript("gone");

    assert.deepEqual(notes, [{ message: "script deleted · Gone", level: "info", source: "script" }]);

    notes.length = 0;
    transport.list = async () => {
      throw new Error("library unreadable");
    };
    await store.refreshScripts();

    assert.equal(notes[0]?.level, "error");
    assert.match(notes[0]?.message ?? "", /script refresh failed/);
  });
});
