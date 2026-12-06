/**
 * Multi-tab editor store: opening without losing work, dirty tracking, the
 * three-way close question, bookmarks, line jumps, and the local draft.
 *
 * The draft is the one part that needs a browser global, so this file installs a
 * memory `localStorage` on a fake `window`. Restore cases import a fresh copy of
 * the module (a query string bypasses the ESM cache), because the draft is read
 * exactly once, at module init.
 */

import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";

import { DEFAULT_SCRIPT } from "../domain/default-script.ts";

const DRAFT_KEY = "frida-gui.editor-drafts.v1";
const MINIMAP_KEY = "frida-gui.editor-minimap";

/** The small part of `Storage` the store uses. */
class MemoryStorage {
  private readonly map = new Map<string, string>();

  get length(): number {
    return this.map.size;
  }

  clear(): void {
    this.map.clear();
  }

  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }

  key(index: number): string | null {
    return [...this.map.keys()][index] ?? null;
  }

  removeItem(key: string): void {
    this.map.delete(key);
  }

  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
}

const storage = new MemoryStorage();
Object.assign(globalThis, { window: { localStorage: storage } });

const editor = await import("./editor.ts");

let fresh = 0;

/** A second copy of the store, so the module-init draft read runs again. */
async function restoredEditor(): Promise<typeof editor> {
  fresh += 1;
  const specifier = `./editor.ts?draft=${String(fresh)}`;
  return (await import(specifier)) as typeof editor;
}

/** One draft payload in the shape the store writes. */
function draft(tabs: unknown[], activeTabId: string): string {
  return JSON.stringify({ activeTabId, tabs });
}

beforeEach(() => {
  editor.resetEditorStoreForTest();
  storage.clear();
});

describe("initial document", () => {
  it("starts on one clean untitled tab holding the default script", () => {
    assert.equal(editor.editorTabs.value.length, 1);
    assert.equal(editor.editorActiveTab.value.name, "untitled.js");
    assert.equal(editor.editorSource.value, DEFAULT_SCRIPT);
    assert.equal(editor.editorScriptId.value, null);
    assert.equal(editor.editorDirty.value, false);
    assert.equal(editor.editorHasAnyDirty.value, false);
    assert.equal(editor.editorMinimapVisible.value, true);
    assert.deepEqual(editor.editorBookmarks.value, []);
    assert.equal(editor.editorPendingConfirm.value, null);
    assert.equal(editor.editorPendingJump.value, null);
  });
});

describe("openTab", () => {
  it("replaces the untouched first document instead of leaving a blank tab", () => {
    editor.openTab({ source: "hook();", name: "hook.js", id: null });

    assert.equal(editor.editorTabs.value.length, 1);
    assert.equal(editor.editorSource.value, "hook();");
    assert.equal(editor.editorScriptName.value, "hook.js");
    assert.equal(editor.editorDirty.value, false);
  });

  it("appends a tab once the first document carries work", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.openTab({ source: "two();", name: "two.js", id: null });

    assert.deepEqual(
      editor.editorTabs.value.map((tab) => tab.name),
      ["one.js", "two.js"]
    );
    assert.equal(editor.editorSource.value, "two();");
  });

  it("switches to a script that is already open instead of overwriting its edits", () => {
    editor.openTab({ source: "a();", name: "a.js", id: "script-a" });
    editor.setEditorSource("edited();");
    editor.openTab({ source: "b();", name: "b.js", id: "script-b" });

    editor.openTab({ source: "a();", name: "a.js", id: "script-a" });

    assert.equal(editor.editorTabs.value.length, 2);
    assert.equal(editor.editorScriptId.value, "script-a");
    assert.equal(editor.editorSource.value, "edited();");
    assert.equal(editor.editorDirty.value, true);
  });

  it("does not nag about a hub or imported document that was never edited", () => {
    editor.openTab({ source: "// template\n", name: "template.js", id: null });
    assert.equal(editor.editorDirty.value, false);

    editor.setEditorSource("// template\nedited();\n");
    assert.equal(editor.editorDirty.value, true);
  });

  it("marks a document dirty on arrival when it is explicitly unsaved", () => {
    editor.openTab({ source: "unsaved();", name: "unsaved.js", id: null, saved: false });

    assert.equal(editor.editorDirty.value, true);
    assert.equal(editor.editorHasAnyDirty.value, true);
  });

  it("keeps loadEditorDocument opening a tab rather than replacing the session", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.loadEditorDocument({ source: "two();", name: "two.js", id: null });

    assert.equal(editor.editorTabs.value.length, 2);
    assert.equal(editor.editorSource.value, "two();");
  });
});

describe("tab navigation", () => {
  it("activates a known tab and ignores an unknown one", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.openTab({ source: "two();", name: "two.js", id: null });
    const first = editor.editorTabs.value[0].id;
    const second = editor.editorTabs.value[1].id;

    editor.selectTab(first);
    assert.equal(editor.editorActiveTabId.value, first);

    editor.selectTab("tab-does-not-exist");
    assert.equal(editor.editorActiveTabId.value, first);

    editor.selectTab(second);
    assert.equal(editor.editorActiveTabId.value, second);
  });

  it("cycles forward and backward, wrapping at both ends", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.openTab({ source: "two();", name: "two.js", id: null });
    editor.openTab({ source: "three();", name: "three.js", id: null });
    const ids = editor.editorTabs.value.map((tab) => tab.id);

    editor.selectTab(ids[0]);
    editor.selectNextTab(1);
    assert.equal(editor.editorActiveTabId.value, ids[1]);

    editor.selectNextTab(-1);
    assert.equal(editor.editorActiveTabId.value, ids[0]);

    editor.selectNextTab(-1);
    assert.equal(editor.editorActiveTabId.value, ids[2]);

    editor.selectNextTab(1);
    assert.equal(editor.editorActiveTabId.value, ids[0]);
  });

  it("appends a fresh clean document from newTab", () => {
    editor.newTab();

    assert.equal(editor.editorTabs.value.length, 2);
    assert.equal(editor.editorSource.value, DEFAULT_SCRIPT);
    assert.equal(editor.editorActiveTab.value.name, "untitled.js");
    assert.equal(editor.editorDirty.value, false);
  });
});

describe("closing tabs", () => {
  it("closes a clean tab without asking", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.openTab({ source: "two();", name: "two.js", id: null });
    const first = editor.editorTabs.value[0].id;

    editor.requestCloseTab(first);

    assert.equal(editor.editorPendingConfirm.value, null);
    assert.deepEqual(
      editor.editorTabs.value.map((tab) => tab.name),
      ["two.js"]
    );
  });

  it("asks before closing a dirty tab and keeps it on cancel", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.setEditorSource("edited();");
    const id = editor.editorActiveTabId.value;

    editor.requestCloseTab(id);

    const request = editor.editorPendingConfirm.value;
    assert.notEqual(request, null);
    assert.equal(request?.tabId, id);
    assert.ok((request?.title ?? "").length > 0);
    assert.match(request?.message ?? "", /one\.js/);
    assert.equal(editor.editorTabs.value.length, 1);

    editor.dismissEditorConfirm();
    assert.equal(editor.editorPendingConfirm.value, null);
    assert.equal(editor.editorTabs.value.length, 1);
  });

  it("closes on discard", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.setEditorSource("edited();");
    editor.openTab({ source: "two();", name: "two.js", id: null });
    const first = editor.editorTabs.value[0].id;

    editor.requestCloseTab(first);
    editor.editorPendingConfirm.value?.onDiscard();

    assert.equal(editor.editorTabs.value.length, 1);
    assert.equal(editor.editorPendingConfirm.value, null);
    assert.equal(editor.editorSource.value, "two();");
  });

  it("activates the tab, saves, and closes only after the save succeeded", async () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.setEditorSource("edited();");
    editor.openTab({ source: "two();", name: "two.js", id: null });
    const first = editor.editorTabs.value[0].id;

    const seen: string[] = [];
    editor.requestCloseTab(first, async () => {
      seen.push(editor.editorActiveTabId.value);
      return true;
    });
    await editor.editorPendingConfirm.value?.onSave();

    assert.deepEqual(seen, [first]);
    assert.deepEqual(
      editor.editorTabs.value.map((tab) => tab.name),
      ["two.js"]
    );
    assert.equal(editor.editorPendingConfirm.value, null);
  });

  it("keeps the tab open when the save failed", async () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.setEditorSource("edited();");
    const id = editor.editorActiveTabId.value;

    editor.requestCloseTab(id, async () => false);
    await editor.editorPendingConfirm.value?.onSave();

    assert.equal(editor.editorTabs.value.length, 1);
    assert.equal(editor.editorTabs.value[0].id, id);
    assert.equal(editor.editorDirty.value, true);
    assert.equal(editor.editorPendingConfirm.value, null);
  });

  it("replaces the last tab with a clean document rather than leaving none", () => {
    editor.setEditorSource("edited();");
    editor.forceCloseTab(editor.editorActiveTabId.value);

    assert.equal(editor.editorTabs.value.length, 1);
    assert.equal(editor.editorSource.value, DEFAULT_SCRIPT);
    assert.equal(editor.editorDirty.value, false);
  });

  it("activates a neighbour when the active tab closes", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.openTab({ source: "two();", name: "two.js", id: null });
    editor.openTab({ source: "three();", name: "three.js", id: null });
    const ids = editor.editorTabs.value.map((tab) => tab.id);

    editor.selectTab(ids[1]);
    editor.forceCloseTab(ids[1]);

    assert.equal(editor.editorActiveTabId.value, ids[2]);
  });
});

describe("saving and record links", () => {
  it("clears the dirty badge in place without opening a duplicate tab", () => {
    editor.setEditorSource("changed();");
    assert.equal(editor.editorDirty.value, true);

    editor.markActiveTabSaved({ id: "saved-1", name: "saved.js", source: "changed();" });

    assert.equal(editor.editorDirty.value, false);
    assert.equal(editor.editorScriptId.value, "saved-1");
    assert.equal(editor.editorScriptName.value, "saved.js");
    assert.equal(editor.editorTabs.value.length, 1);
  });

  it("clears dirty state without arguments, for a save that changed nothing", () => {
    editor.setEditorSource("changed();");
    editor.markActiveTabSaved();

    assert.equal(editor.editorDirty.value, false);
    assert.equal(editor.editorScriptId.value, null);
  });

  it("detaches only the active tab when no id is given", () => {
    editor.openTab({ source: "a();", name: "a.js", id: "script-a" });
    editor.openTab({ source: "b();", name: "b.js", id: "script-b" });

    editor.detachEditorScript();

    assert.deepEqual(
      editor.editorTabs.value.map((tab) => tab.scriptId),
      ["script-a", null]
    );
  });

  it("detaches every tab that named a deleted script", () => {
    editor.openTab({ source: "a();", name: "a.js", id: "script-a" });
    editor.openTab({ source: "b();", name: "b.js", id: "script-b" });

    editor.detachEditorScript("script-a");

    assert.deepEqual(
      editor.editorTabs.value.map((tab) => tab.scriptId),
      [null, "script-b"]
    );
    assert.equal(editor.editorSource.value, "b();");
  });

  it("renames every tab showing a renamed record", () => {
    editor.openTab({ source: "a();", name: "a.js", id: "script-a" });
    editor.openTab({ source: "b();", name: "b.js", id: "script-b" });

    editor.renameEditorScriptById("script-a", "renamed.js");

    assert.deepEqual(
      editor.editorTabs.value.map((tab) => tab.name),
      ["renamed.js", "b.js"]
    );
  });
});

describe("bookmarks and jumps", () => {
  it("stores sorted, unique, 1-based line numbers", () => {
    const id = editor.editorActiveTabId.value;

    editor.setTabBookmarks(id, [7, 3, 3, 0, -1, Number.NaN, 2]);

    assert.deepEqual(editor.editorBookmarks.value, [2, 3, 7]);
    assert.deepEqual(editor.editorActiveTab.value.bookmarks, [2, 3, 7]);
  });

  it("keeps bookmarks per tab", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.openTab({ source: "two();", name: "two.js", id: null });
    const ids = editor.editorTabs.value.map((tab) => tab.id);

    editor.setTabBookmarks(ids[0], [4]);
    editor.setTabBookmarks(ids[1], [9]);

    editor.selectTab(ids[0]);
    assert.deepEqual(editor.editorBookmarks.value, [4]);

    editor.selectTab(ids[1]);
    assert.deepEqual(editor.editorBookmarks.value, [9]);
  });

  it("switches tabs and clamps a jump to line one", () => {
    editor.openTab({ source: "one();", name: "one.js", id: null });
    editor.openTab({ source: "two();", name: "two.js", id: null });
    const first = editor.editorTabs.value[0].id;

    editor.jumpToEditorLine(0, first);

    assert.equal(editor.editorActiveTabId.value, first);
    assert.equal(editor.editorPendingJump.value?.tabId, first);
    assert.equal(editor.editorPendingJump.value?.line, 1);
  });

  it("bumps the sequence so the same line can be revealed twice", () => {
    editor.jumpToEditorLine(12);
    const first = editor.editorPendingJump.value?.seq ?? 0;
    editor.jumpToEditorLine(12);

    assert.ok((editor.editorPendingJump.value?.seq ?? 0) > first);
    assert.equal(editor.editorPendingJump.value?.line, 12);
  });
});

describe("minimap preference", () => {
  it("toggles and persists the choice", () => {
    editor.toggleMinimap();

    assert.equal(editor.editorMinimapVisible.value, false);
    assert.equal(storage.getItem(MINIMAP_KEY), "false");

    editor.toggleMinimap();

    assert.equal(editor.editorMinimapVisible.value, true);
    assert.equal(storage.getItem(MINIMAP_KEY), "true");
  });
});

describe("auto-draft", () => {
  it("writes the tabs and the active id on flush", () => {
    editor.openTab({ source: "one();", name: "one.js", id: "script-a" });
    editor.setEditorSource("edited();");
    const id = editor.editorActiveTabId.value;

    editor.flushEditorDrafts();

    const raw = storage.getItem(DRAFT_KEY);
    assert.notEqual(raw, null);
    const parsed = JSON.parse(raw ?? "{}") as {
      activeTabId: string;
      tabs: { name: string; source: string; savedSource: string }[];
    };
    assert.equal(parsed.activeTabId, id);
    assert.equal(parsed.tabs.length, 1);
    assert.equal(parsed.tabs[0].name, "one.js");
    assert.equal(parsed.tabs[0].source, "edited();");
    assert.equal(parsed.tabs[0].savedSource, "one();");
  });

  it("skips a draft above the payload cap and keeps the last good one", () => {
    editor.setEditorSource("small();");
    editor.flushEditorDrafts();
    const good = storage.getItem(DRAFT_KEY);

    editor.setEditorSource("x".repeat(600_000));
    editor.flushEditorDrafts();

    assert.equal(storage.getItem(DRAFT_KEY), good);
  });

  it("restores tabs, the active id, bookmarks, and the minimap preference", async () => {
    storage.setItem(MINIMAP_KEY, "false");
    storage.setItem(
      DRAFT_KEY,
      draft(
        [
          {
            id: "tab-40",
            name: "first.js",
            source: "first();",
            savedSource: "first();",
            scriptId: null,
            bookmarks: [3, 1]
          },
          {
            id: "tab-41",
            name: "second.js",
            source: "second();",
            savedSource: "saved();",
            scriptId: "script-b",
            bookmarks: []
          }
        ],
        "tab-41"
      )
    );

    const restored = await restoredEditor();

    assert.equal(restored.editorTabs.value.length, 2);
    assert.equal(restored.editorActiveTabId.value, "tab-41");
    assert.equal(restored.editorSource.value, "second();");
    assert.equal(restored.editorScriptId.value, "script-b");
    assert.equal(restored.editorDirty.value, true);
    assert.equal(restored.editorMinimapVisible.value, false);

    restored.selectTab("tab-40");
    assert.deepEqual(restored.editorBookmarks.value, [1, 3]);

    restored.resetEditorStoreForTest();
  });

  it("falls back to one clean document when the draft is not valid JSON", async () => {
    storage.setItem(DRAFT_KEY, "{not json");

    const restored = await restoredEditor();

    assert.equal(restored.editorTabs.value.length, 1);
    assert.equal(restored.editorSource.value, DEFAULT_SCRIPT);
    assert.equal(restored.editorDirty.value, false);

    restored.resetEditorStoreForTest();
  });

  it("falls back when the draft holds no tabs", async () => {
    storage.setItem(DRAFT_KEY, draft([], "tab-1"));

    const restored = await restoredEditor();

    assert.equal(restored.editorTabs.value.length, 1);
    assert.equal(restored.editorSource.value, DEFAULT_SCRIPT);

    restored.resetEditorStoreForTest();
  });

  it("ignores a draft whose active id names no tab", async () => {
    storage.setItem(
      DRAFT_KEY,
      draft(
        [
          {
            id: "tab-7",
            name: "seven.js",
            source: "seven();",
            savedSource: "seven();",
            scriptId: null,
            bookmarks: []
          }
        ],
        "tab-missing"
      )
    );

    const restored = await restoredEditor();

    assert.equal(restored.editorActiveTabId.value, "tab-7");

    restored.resetEditorStoreForTest();
  });
});
