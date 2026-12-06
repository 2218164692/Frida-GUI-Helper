<script setup lang="ts">
/**
 * CodeMirror 6 host. Owns exactly one `EditorView` for every open tab.
 *
 * The view is a single DOM element; the *state* is not. Each tab keeps its own
 * `EditorState` — undo history, selection, scroll position, bookmarks — in a map
 * keyed by tab id, and switching tabs swaps states with `view.setState`. That is
 * what makes Ctrl+Tab feel like changing documents instead of reloading one: an
 * undo in tab B cannot reach into tab A, and every tab comes back where it was.
 *
 * A closed tab's state is pruned from the map, so a session that opens hundreds
 * of scripts holds only the ones still on screen.
 *
 * The surrounding app sees `modelValue` in and `update:modelValue` out, plus two
 * side channels: `update:bookmarks` whenever the marked lines change, and
 * `scrollMetrics` so the minimap can paint the viewport without reading the DOM.
 */

import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { Compartment, EditorState } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { openSearchPanel } from "@codemirror/search";
import type { ResolvedLocale } from "../../domain/i18n";
import {
  createBaseExtensions,
  createLocaleExtensions,
  createThemeExtensions,
  formattedDocument,
  type EditorHandle
} from "./editor-extensions";
import {
  bookmarkExtensions,
  clearJumpFlashTimer,
  extractBookmarkLines,
  jumpNextBookmark,
  jumpPrevBookmark,
  setBookmarksEffect,
  toggleBookmarkAtCursor
} from "./editor-bookmarks";
import {
  revealLine,
  scrollMetricsOf,
  scrollToRatio as scrollViewToRatio,
  type EditorScrollMetrics
} from "./editor-navigation";

const props = withDefaults(
  defineProps<{
    modelValue: string;
    /** Resolved theme, so CodeMirror's own dark facet follows the shell. */
    dark: boolean;
    /** The tab this view is showing; the state cache is keyed by it. */
    tabId: string;
    bookmarks?: readonly number[];
    locale?: ResolvedLocale;
    /** Every open tab id, so states for closed tabs can be dropped. */
    openTabIds?: readonly string[];
  }>(),
  {
    bookmarks: () => [],
    locale: "en",
    openTabIds: () => []
  }
);

const emit = defineEmits<{
  "update:modelValue": [value: string];
  "update:bookmarks": [lines: number[]];
  scrollMetrics: [metrics: EditorScrollMetrics];
}>();

interface CachedTabState {
  state: EditorState;
  scrollTop: number;
}

const host = ref<HTMLDivElement | null>(null);
const themeCompartment = new Compartment();
const localeCompartment = new Compartment();
const states = new Map<string, CachedTabState>();

let view: EditorView | null = null;
let currentTabId = props.tabId;
let metricsFrame = 0;
let emittedBookmarks = "";
let observer: ResizeObserver | null = null;

function createState(doc: string, lines: readonly number[]): EditorState {
  return EditorState.create({
    doc,
    extensions: [
      ...createBaseExtensions(),
      bookmarkExtensions(lines),
      themeCompartment.of(createThemeExtensions(props.dark)),
      localeCompartment.of(createLocaleExtensions(props.locale)),
      EditorView.updateListener.of(onUpdate)
    ]
  });
}

/** Publishes the marked lines only when they actually changed. */
function syncBookmarks(state: EditorState): void {
  const lines = extractBookmarkLines(state);
  const key = lines.join(",");
  if (key === emittedBookmarks) {
    return;
  }

  emittedBookmarks = key;
  emit("update:bookmarks", lines);
}

function onUpdate(update: { docChanged: boolean; state: EditorState }): void {
  if (update.docChanged) {
    emit("update:modelValue", update.state.doc.toString());
    scheduleMetrics();
  }

  syncBookmarks(update.state);
}

function emitMetrics(): void {
  if (view === null) {
    return;
  }

  emit("scrollMetrics", scrollMetricsOf(view));
}

/** Coalesces scroll/resize/doc bursts into one paint per frame. */
function scheduleMetrics(): void {
  if (metricsFrame !== 0 || typeof requestAnimationFrame === "undefined") {
    return;
  }

  metricsFrame = requestAnimationFrame(() => {
    metricsFrame = 0;
    emitMetrics();
  });
}

function cacheCurrent(): void {
  if (view === null) {
    return;
  }

  states.set(currentTabId, {
    state: view.state,
    scrollTop: view.scrollDOM.scrollTop
  });
}

/**
 * Switches the view to another tab's state.
 *
 * A cached state is reused as-is; the compartments are reconfigured on it because
 * the theme or the locale may have changed since it was cached, and the tab's
 * stored bookmarks are re-applied because the store is authoritative.
 */
function activate(tabId: string): void {
  if (view === null) {
    currentTabId = tabId;
    return;
  }

  if (tabId === currentTabId) {
    return;
  }

  cacheCurrent();
  currentTabId = tabId;
  const cached = states.get(tabId);

  if (cached === undefined) {
    view.setState(createState(props.modelValue, props.bookmarks));
    return;
  }

  view.setState(cached.state);
  view.dispatch({
    effects: [
      themeCompartment.reconfigure(createThemeExtensions(props.dark)),
      localeCompartment.reconfigure(createLocaleExtensions(props.locale)),
      setBookmarksEffect.of([...props.bookmarks])
    ]
  });

  const scrollTop = cached.scrollTop;
  if (typeof requestAnimationFrame === "undefined") {
    view.scrollDOM.scrollTop = scrollTop;
  } else {
    requestAnimationFrame(() => {
      if (view !== null) {
        view.scrollDOM.scrollTop = scrollTop;
      }
    });
  }
}

onMounted(() => {
  if (!host.value) {
    return;
  }

  view = new EditorView({
    parent: host.value,
    state: createState(props.modelValue, props.bookmarks)
  });
  currentTabId = props.tabId;
  states.set(props.tabId, { state: view.state, scrollTop: 0 });
  emittedBookmarks = extractBookmarkLines(view.state).join(",");
  view.scrollDOM.addEventListener("scroll", scheduleMetrics, { passive: true });

  if (typeof ResizeObserver !== "undefined") {
    observer = new ResizeObserver(scheduleMetrics);
    observer.observe(view.scrollDOM);
  }

  emitMetrics();
});

onBeforeUnmount(() => {
  observer?.disconnect();
  observer = null;
  clearJumpFlashTimer();

  if (metricsFrame !== 0 && typeof cancelAnimationFrame !== "undefined") {
    cancelAnimationFrame(metricsFrame);
    metricsFrame = 0;
  }

  view?.scrollDOM.removeEventListener("scroll", scheduleMetrics);
  view?.destroy();
  view = null;
  states.clear();
});

watch(
  () => props.dark,
  (dark) => view?.dispatch({ effects: themeCompartment.reconfigure(createThemeExtensions(dark)) })
);

watch(
  () => props.locale,
  (locale) =>
    view?.dispatch({
      effects: localeCompartment.reconfigure(createLocaleExtensions(locale))
    })
);

watch(
  () => props.tabId,
  (tabId) => {
    activate(tabId);
    scheduleMetrics();
  }
);

watch(
  () => props.modelValue,
  (value) => {
    if (view === null || props.tabId !== currentTabId) {
      return;
    }

    const current = view.state.doc.toString();
    if (current !== value) {
      view.dispatch({ changes: { from: 0, to: current.length, insert: value } });
    }
  }
);

watch(
  () => props.bookmarks,
  (lines) => {
    if (view === null) {
      return;
    }

    const current = extractBookmarkLines(view.state).join(",");
    if (current !== [...lines].join(",")) {
      view.dispatch({ effects: setBookmarksEffect.of([...lines]) });
    }
  },
  { deep: true }
);

watch(
  () => props.openTabIds,
  (ids) => {
    if (ids.length === 0) {
      return;
    }

    for (const id of [...states.keys()]) {
      if (id !== currentTabId && !ids.includes(id)) {
        states.delete(id);
      }
    }
  }
);

/**
 * Opens the search panel and leaves focus where the panel put it.
 *
 * `openSearchPanel` mounts the panel and selects `input[name="search"]`; calling
 * `view.focus()` afterwards would pull the caret straight back into the document
 * and the user would have to click the field. The panel is the one action that
 * legitimately owns focus when it opens.
 */
function openFind(): void {
  if (view === null) {
    return;
  }

  openSearchPanel(view);
}

/**
 * Re-indents the whole document as one undoable transaction.
 *
 * The caret keeps its offset, clamped to the new length, so formatting does not
 * throw the user to the top of the file.
 */
function formatDocument(): void {
  if (view === null) {
    return;
  }

  const current = view.state.doc.toString();
  const formatted = formattedDocument(current);
  if (formatted === null) {
    return;
  }

  const caret = Math.min(view.state.selection.main.head, formatted.length);
  view.dispatch({
    changes: { from: 0, to: current.length, insert: formatted },
    selection: { anchor: caret },
    scrollIntoView: true
  });
  view.focus();
}

function focus(): void {
  view?.focus();
}

function toggleBookmark(): void {
  if (view !== null) {
    toggleBookmarkAtCursor(view);
  }
}

function nextBookmark(): void {
  if (view !== null) {
    jumpNextBookmark(view);
  }
}

function prevBookmark(): void {
  if (view !== null) {
    jumpPrevBookmark(view);
  }
}

/** Reveals a 1-based line, centred, with one transient highlight. */
function jumpToLine(line: number): void {
  if (view !== null) {
    revealLine(view, line);
  }
}

/** Scrolls to a 0..1 position of the document, for the minimap. */
function scrollToRatio(ratio: number): void {
  if (view === null) {
    return;
  }

  scrollViewToRatio(view, ratio);
  emitMetrics();
}

defineExpose<EditorHandle>({
  openFind,
  formatDocument,
  focus,
  toggleBookmark,
  nextBookmark,
  prevBookmark,
  jumpToLine,
  scrollToRatio
});
</script>

<template>
  <div ref="host" class="h-full min-h-0 overflow-hidden" />
</template>
