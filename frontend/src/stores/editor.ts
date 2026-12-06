/**
 * Editor document store: the open tabs, the active document, its dirty state,
 * and the auto-draft that survives a crash.
 *
 * A tab is the unit the user works in, not the application. Opening a saved
 * script, a hub template, a CodeShare script, a profile, or an imported file all
 * land on `openTab`, which never destroys text another tab already holds: a
 * document that is already open is switched to, and everything else appends.
 *
 * Three facts are tracked per tab, and they are not the same fact:
 * - `source` is what the editor shows;
 * - `savedSource` is what the backend last confirmed, so `source !== savedSource`
 *   is exactly "this tab would lose work";
 * - `scriptId` links the tab to a library record, and a save fills it in place
 *   rather than reloading the document (which used to open a duplicate tab).
 *
 * The draft is best effort by design: a private-mode window, a disabled storage
 * API, or a 600 KiB script must not break editing. Every storage access is
 * wrapped, the payload is capped, and a debounce keeps a fast typist from writing
 * the document on every keystroke.
 */

import { computed, ref } from "vue";

import { DEFAULT_SCRIPT } from "../domain/default-script";
import { t } from "./locale";

/** One open document: its text, its title, and what the backend confirmed. */
export interface EditorTab {
  id: string;
  name: string;
  source: string;
  savedSource: string;
  scriptId: string | null;
  /** 1-based, sorted, unique. */
  bookmarks: number[];
}

/** The three-way question asked before a dirty tab closes. */
export interface EditorConfirmRequest {
  title: string;
  message: string;
  tabId: string;
  onSave: () => Promise<void> | void;
  onDiscard: () => void;
}

/** "Reveal this line in this tab", bumped so a repeat still scrolls. */
export interface EditorLineJump {
  tabId: string;
  line: number;
  seq: number;
}

const DRAFT_KEY = "frida-gui.editor-drafts.v1";
const MINIMAP_KEY = "frida-gui.editor-minimap";
const DRAFT_LIMIT_BYTES = 512 * 1024;
const DRAFT_DELAY_MS = 400;
const UNTITLED = "untitled.js";

let tabSeq = 0;

function nextTabId(): string {
  tabSeq += 1;
  return `tab-${tabSeq}`;
}

function makeTab(overrides: Partial<EditorTab> = {}): EditorTab {
  return {
    id: nextTabId(),
    name: UNTITLED,
    source: DEFAULT_SCRIPT,
    savedSource: DEFAULT_SCRIPT,
    scriptId: null,
    bookmarks: [],
    ...overrides
  };
}

function normalizeName(value: string): string {
  return value.trim() === "" ? UNTITLED : value.trim();
}

/** Sorted, unique, 1-based line numbers; anything else is dropped. */
function normalizeBookmarks(lines: readonly number[]): number[] {
  const unique = new Set<number>();
  for (const line of lines) {
    if (!Number.isFinite(line)) {
      continue;
    }

    const value = Math.floor(line);
    if (value >= 1) {
      unique.add(value);
    }
  }

  return [...unique].sort((left, right) => left - right);
}

/** `localStorage`, or `null` on a headless host where it does not exist. */
function storage(): Storage | null {
  if (typeof window === "undefined") {
    return null;
  }

  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function readMinimapVisible(): boolean {
  const store = storage();
  if (store === null) {
    return true;
  }

  try {
    const raw = store.getItem(MINIMAP_KEY);
    return raw === null ? true : raw !== "false" && raw !== "0";
  } catch {
    return true;
  }
}

/** One restored tab, or `null` when the record cannot be trusted. */
function restoreTab(raw: unknown): EditorTab | null {
  if (raw === null || typeof raw !== "object") {
    return null;
  }

  const record = raw as Record<string, unknown>;
  const id = typeof record.id === "string" && record.id !== "" ? record.id : null;
  const source = typeof record.source === "string" ? record.source : null;
  if (id === null || source === null) {
    return null;
  }

  const savedSource = typeof record.savedSource === "string" ? record.savedSource : source;
  const bookmarks = Array.isArray(record.bookmarks)
    ? normalizeBookmarks(record.bookmarks.filter((line): line is number => typeof line === "number"))
    : [];

  return {
    id,
    name: typeof record.name === "string" ? normalizeName(record.name) : UNTITLED,
    source,
    savedSource,
    scriptId: typeof record.scriptId === "string" ? record.scriptId : null,
    bookmarks
  };
}

/** The draft a previous session left behind, when it is well formed and non-empty. */
function readDrafts(): { activeTabId: string; tabs: EditorTab[] } | null {
  const store = storage();
  if (store === null) {
    return null;
  }

  let raw: string | null;
  try {
    raw = store.getItem(DRAFT_KEY);
  } catch {
    return null;
  }

  if (raw === null || raw === "") {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== "object") {
    return null;
  }

  const record = parsed as Record<string, unknown>;
  if (!Array.isArray(record.tabs)) {
    return null;
  }

  const tabs: EditorTab[] = [];
  for (const entry of record.tabs) {
    const tab = restoreTab(entry);
    if (tab !== null && !tabs.some((known) => known.id === tab.id)) {
      tabs.push(tab);
    }
  }

  if (tabs.length === 0) {
    return null;
  }

  const stored = typeof record.activeTabId === "string" ? record.activeTabId : "";
  const activeTabId = tabs.some((tab) => tab.id === stored) ? stored : tabs[0].id;

  return { activeTabId, tabs };
}

/** Keeps `tabSeq` past every restored id, so a new tab cannot collide. */
function adoptTabIds(tabs: readonly EditorTab[]): void {
  for (const tab of tabs) {
    const match = /^tab-(\d+)$/.exec(tab.id);
    if (match !== null) {
      tabSeq = Math.max(tabSeq, Number(match[1]));
    }
  }
}

const restored = readDrafts();
const tabs = ref<EditorTab[]>(restored === null ? [makeTab()] : restored.tabs);
const activeTabId = ref<string>(restored === null ? tabs.value[0].id : restored.activeTabId);
adoptTabIds(tabs.value);

const minimapVisible = ref(readMinimapVisible());
const pendingConfirm = ref<EditorConfirmRequest | null>(null);
const pendingJump = ref<EditorLineJump | null>(null);

let jumpSeq = 0;
let draftTimer: ReturnType<typeof setTimeout> | null = null;

const activeTab = computed<EditorTab>(
  () => tabs.value.find((tab) => tab.id === activeTabId.value) ?? tabs.value[0]
);

const editorSource = computed(() => activeTab.value.source);
const editorScriptName = computed(() => activeTab.value.name);
const editorScriptId = computed(() => activeTab.value.scriptId);
const editorTabs = computed<readonly EditorTab[]>(() => tabs.value);
const editorActiveTabId = computed(() => activeTabId.value);
const editorActiveTab = computed(() => activeTab.value);
const editorDirty = computed(() => isTabDirty(activeTab.value));
const editorHasAnyDirty = computed(() => tabs.value.some(isTabDirty));
const editorBookmarks = computed<readonly number[]>(() => activeTab.value.bookmarks);
const editorMinimapVisible = computed(() => minimapVisible.value);
const editorPendingConfirm = computed(() => pendingConfirm.value);
const editorPendingJump = computed(() => pendingJump.value);

/** True when the tab holds text the backend has not confirmed. */
export function isTabDirty(tab: EditorTab): boolean {
  return tab.source !== tab.savedSource;
}

function persistDrafts(): void {
  const store = storage();
  if (store === null) {
    return;
  }

  const payload = JSON.stringify({ activeTabId: activeTabId.value, tabs: tabs.value });
  if (new TextEncoder().encode(payload).length > DRAFT_LIMIT_BYTES) {
    // Too large to be a draft; skipping keeps the last good one instead of
    // silently writing half a document.
    return;
  }

  try {
    store.setItem(DRAFT_KEY, payload);
  } catch {
    // Quota exceeded or storage disabled: the in-memory document still works.
  }
}

function scheduleDraftSave(): void {
  if (draftTimer !== null) {
    clearTimeout(draftTimer);
  }

  draftTimer = setTimeout(() => {
    draftTimer = null;
    persistDrafts();
  }, DRAFT_DELAY_MS);
}

/** Writes the draft now, for `beforeunload` and the shell's unmount. */
export function flushEditorDrafts(): void {
  if (draftTimer !== null) {
    clearTimeout(draftTimer);
    draftTimer = null;
  }

  persistDrafts();
}

/** One edit from CodeMirror; the value is the whole document. */
export function setEditorSource(next: string): void {
  activeTab.value.source = next;
  scheduleDraftSave();
}

/** Renames the active document without touching its contents. */
export function setEditorName(next: string): void {
  activeTab.value.name = normalizeName(next);
  scheduleDraftSave();
}

/** True for the single, untouched document a session starts on. */
function isPlaceholder(tab: EditorTab): boolean {
  return (
    !isTabDirty(tab) &&
    tab.scriptId === null &&
    tab.name === UNTITLED &&
    tab.source === DEFAULT_SCRIPT
  );
}

/**
 * Opens a document in its own tab.
 *
 * An already-open script is switched to, never reloaded over: the tab may hold
 * unsaved edits and those outrank a fresh copy of the stored record. A lone
 * untouched document is replaced in place so the first open does not leave a
 * blank tab behind; everything else appends.
 *
 * `saved: false` marks the document unsaved on arrival. Hub templates, imports,
 * and CodeShare scripts arrive `saved`, so merely previewing one and closing it
 * does not ask about losing work; the first keystroke still makes it dirty.
 */
export function openTab(doc: {
  source: string;
  name: string;
  id: string | null;
  saved?: boolean;
}): void {
  if (doc.id !== null) {
    const existing = tabs.value.find((tab) => tab.scriptId === doc.id);
    if (existing !== undefined) {
      activeTabId.value = existing.id;
      scheduleDraftSave();
      return;
    }
  }

  const source = doc.source;
  const savedSource = doc.saved === false ? "" : source;
  const placeholder = tabs.value.length === 1 ? tabs.value[0] : null;

  if (placeholder !== null && isPlaceholder(placeholder)) {
    placeholder.name = normalizeName(doc.name);
    placeholder.source = source;
    placeholder.savedSource = savedSource;
    placeholder.scriptId = doc.id;
    placeholder.bookmarks = [];
    activeTabId.value = placeholder.id;
  } else {
    const tab = makeTab({
      name: normalizeName(doc.name),
      source,
      savedSource,
      scriptId: doc.id
    });
    tabs.value = [...tabs.value, tab];
    activeTabId.value = tab.id;
  }

  scheduleDraftSave();
}

/** Opens a document in a new tab; kept so existing callers stay correct. */
export function loadEditorDocument(doc: {
  source: string;
  name: string;
  id: string | null;
}): void {
  openTab(doc);
}

/** Appends a blank document and activates it. */
export function newTab(): EditorTab {
  const tab = makeTab();
  tabs.value = [...tabs.value, tab];
  activeTabId.value = tab.id;
  scheduleDraftSave();
  return tab;
}

/** Switches to an open tab; an unknown id is ignored. */
export function selectTab(id: string): void {
  if (!tabs.value.some((tab) => tab.id === id)) {
    return;
  }

  activeTabId.value = id;
  scheduleDraftSave();
}

/** Cycles the open tabs, wrapping at both ends (Ctrl+Tab / Ctrl+Shift+Tab). */
export function selectNextTab(delta: 1 | -1): void {
  const count = tabs.value.length;
  if (count <= 1) {
    return;
  }

  const index = tabs.value.findIndex((tab) => tab.id === activeTabId.value);
  const next = (((index === -1 ? 0 : index) + delta) % count + count) % count;
  activeTabId.value = tabs.value[next].id;
  scheduleDraftSave();
}

/** Drops one tab; the last tab is replaced by a fresh document. */
export function forceCloseTab(id: string): void {
  const index = tabs.value.findIndex((tab) => tab.id === id);
  if (index === -1) {
    return;
  }

  const wasActive = tabs.value[index].id === activeTabId.value;
  const remaining = tabs.value.filter((tab) => tab.id !== id);

  if (remaining.length === 0) {
    const replacement = makeTab();
    tabs.value = [replacement];
    activeTabId.value = replacement.id;
  } else {
    tabs.value = remaining;
    if (wasActive) {
      activeTabId.value = remaining[Math.min(index, remaining.length - 1)].id;
    }
  }

  if (pendingConfirm.value?.tabId === id) {
    pendingConfirm.value = null;
  }

  scheduleDraftSave();
}

/**
 * Closes a tab, asking first when it holds unsaved text.
 *
 * `saveHandler` saves the *active* document, so a "Save & continue" answer
 * activates the tab before it runs. A failed save keeps the tab and dismisses
 * the question: the error banner reports why, and closing anyway would be the
 * one outcome the user did not choose.
 */
export function requestCloseTab(id: string, saveHandler?: () => Promise<boolean>): void {
  const tab = tabs.value.find((candidate) => candidate.id === id);
  if (tab === undefined) {
    return;
  }

  if (!isTabDirty(tab)) {
    forceCloseTab(id);
    return;
  }

  pendingConfirm.value = {
    title: t("editor.unsavedTitle"),
    message: t("editor.unsavedBody", { name: tab.name }),
    tabId: id,
    onSave: async () => {
      selectTab(id);
      const saved = saveHandler === undefined ? true : await saveHandler();
      if (saved) {
        forceCloseTab(id);
        return;
      }

      pendingConfirm.value = null;
    },
    onDiscard: () => {
      forceCloseTab(id);
    }
  };
}

/**
 * Records what the backend confirmed for the active tab.
 *
 * Without this a save would have to reload the document, which mints a second
 * tab for the record that was just written and leaves the dirty badge on.
 */
export function markActiveTabSaved(saved?: { id: string; name: string; source?: string }): void {
  const tab = activeTab.value;

  if (saved !== undefined) {
    tab.scriptId = saved.id;
    tab.name = normalizeName(saved.name);
    if (saved.source !== undefined) {
      tab.source = saved.source;
    }
  }

  tab.savedSource = tab.source;
  scheduleDraftSave();
}

/** Clears the link to a saved record without discarding text. */
export function detachEditorScript(id?: string): void {
  if (id === undefined) {
    activeTab.value.scriptId = null;
    scheduleDraftSave();
    return;
  }

  for (const tab of tabs.value) {
    if (tab.scriptId === id) {
      tab.scriptId = null;
    }
  }

  scheduleDraftSave();
}

/** Carries a library rename into every tab that shows that record. */
export function renameEditorScriptById(id: string, nextName: string): void {
  const name = normalizeName(nextName);
  for (const tab of tabs.value) {
    if (tab.scriptId === id) {
      tab.name = name;
    }
  }

  scheduleDraftSave();
}

/** Stores one tab's bookmarks as sorted, unique, 1-based line numbers. */
export function setTabBookmarks(tabId: string, lines: readonly number[]): void {
  const tab = tabs.value.find((candidate) => candidate.id === tabId);
  if (tab === undefined) {
    return;
  }

  tab.bookmarks = normalizeBookmarks(lines);
  scheduleDraftSave();
}

/** Shows or hides the minimap and remembers the choice. */
export function toggleMinimap(): void {
  minimapVisible.value = !minimapVisible.value;

  const store = storage();
  if (store === null) {
    return;
  }

  try {
    store.setItem(MINIMAP_KEY, minimapVisible.value ? "true" : "false");
  } catch {
    // Best effort, like the draft.
  }
}

/**
 * Asks the editor to reveal a line, switching tabs first when one is named.
 *
 * `seq` increments on every request, so revealing the same line twice still
 * reaches the editor: a watcher on the object would otherwise see no change.
 */
export function jumpToEditorLine(line: number, tabId?: string): void {
  if (tabId !== undefined && tabs.value.some((tab) => tab.id === tabId)) {
    activeTabId.value = tabId;
  }

  const requested = Number.isFinite(line) ? Math.floor(line) : 1;
  jumpSeq += 1;
  pendingJump.value = {
    tabId: activeTabId.value,
    line: Math.max(1, requested),
    seq: jumpSeq
  };
}

/** Closes the unsaved-changes question without closing the tab. */
export function dismissEditorConfirm(): void {
  pendingConfirm.value = null;
}

/**
 * Returns the store to a single clean document.
 *
 * Touches the persisted keys too, so a test cannot inherit another test's draft
 * or minimap preference. Only tests call this.
 */
export function resetEditorStoreForTest(): void {
  if (draftTimer !== null) {
    clearTimeout(draftTimer);
    draftTimer = null;
  }

  tabSeq = 0;
  jumpSeq = 0;
  const tab = makeTab();
  tabs.value = [tab];
  activeTabId.value = tab.id;
  minimapVisible.value = true;
  pendingConfirm.value = null;
  pendingJump.value = null;

  const store = storage();
  if (store === null) {
    return;
  }

  try {
    store.removeItem(DRAFT_KEY);
    store.removeItem(MINIMAP_KEY);
  } catch {
    // Nothing to clean up on a host without working storage.
  }
}

export {
  editorSource,
  editorScriptName,
  editorScriptId,
  editorTabs,
  editorActiveTabId,
  editorActiveTab,
  editorDirty,
  editorHasAnyDirty,
  editorBookmarks,
  editorMinimapVisible,
  editorPendingConfirm,
  editorPendingJump
};
