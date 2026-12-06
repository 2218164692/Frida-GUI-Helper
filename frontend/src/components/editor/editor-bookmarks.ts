/**
 * Line bookmarks and the transient jump-to-line highlight.
 *
 * A bookmark is a *line*, not an offset: the state stores line starts and maps
 * them through every edit, so inserting a paragraph above a bookmark keeps it on
 * the same line of text instead of moving it down with the old offset.
 *
 * Three facets cooperate and none of them is optional:
 * - `bookmarkField` owns the marked line starts;
 * - the gutter renders one marker per marked line and toggles it on click;
 * - the decoration facet paints the whole line, so a bookmark is visible without
 *   the gutter and survives `Decoration.line` restrictions (one per line start).
 *
 * The jump flash is a second, independent field: it holds at most one line and is
 * cleared by a timer, so it can never accumulate decorations in a long session.
 *
 * Every colour here is a CSS variable or a `color-mix` over one, so the two themes
 * repaint without this module knowing which one is active.
 */

import type { EditorState, Extension, RangeSet, Text } from "@codemirror/state";
import { RangeSetBuilder, StateEffect, StateField } from "@codemirror/state";
import {
  Decoration,
  EditorView,
  GutterMarker,
  gutter,
  keymap,
  type BlockInfo
} from "@codemirror/view";

/** Toggle one 1-based line. */
export const toggleBookmarkEffect = StateEffect.define<number>();

/** Replace every bookmark, for a tab switch or an external edit. */
export const setBookmarksEffect = StateEffect.define<number[]>();

/** Highlight one 1-based line, or `null` to clear. */
export const jumpFlashEffect = StateEffect.define<number | null>();

/** How long the jump highlight stays visible. */
const JUMP_FLASH_MS = 1600;

/** Sorted, unique, in-range line numbers from anything a caller passes in. */
function normalizeLines(state: { doc: { lines: number } }, lines: readonly number[]): number[] {
  const unique = new Set<number>();
  for (const line of lines) {
    if (!Number.isFinite(line)) {
      continue;
    }

    const value = Math.floor(line);
    if (value >= 1 && value <= state.doc.lines) {
      unique.add(value);
    }
  }

  return [...unique].sort((left, right) => left - right);
}

/** One dot in the gutter. */
class BookmarkMarker extends GutterMarker {
  toDOM(): Node {
    const dot = document.createElement("span");
    dot.className = "cm-bookmark-dot";
    return dot;
  }
}

const bookmarkMarker = new BookmarkMarker();

/** Keeps the gutter column reserved while no line is marked. */
class SpacerMarker extends GutterMarker {
  toDOM(): Node {
    const spacer = document.createElement("span");
    spacer.className = "cm-bookmark-spacer";
    return spacer;
  }
}

const spacerMarker = new SpacerMarker();

/** The marked line starts, rebuilt from line numbers. */
function markedLineStarts(
  state: { doc: { line: (line: number) => { from: number } } },
  lines: readonly number[]
): RangeSet<GutterMarker> {
  const builder = new RangeSetBuilder<GutterMarker>();
  for (const line of lines) {
    const start = state.doc.line(line).from;
    builder.add(start, start, bookmarkMarker);
  }

  return builder.finish();
}

/** The 1-based line number of every marked line, sorted ascending. */
function linesFromMarkers(doc: Text, markers: RangeSet<GutterMarker>): number[] {
  const lines: number[] = [];
  for (let iter = markers.iter(); iter.value !== null; iter.next()) {
    lines.push(doc.lineAt(iter.from).number);
  }

  return lines;
}

/** The bookmarked 1-based line numbers the state currently holds. */
export function extractBookmarkLines(state: EditorState): number[] {
  return linesFromMarkers(state.doc, state.field(bookmarkField));
}

/**
 * Bookmarked line starts, mapped through every change.
 *
 * Mapping alone can leave a position mid-line (typing at the start of a line
 * pushes it right), so every mapped position is re-snapped to its line start and
 * de-duplicated. A bookmark therefore always means a whole line.
 */
export const bookmarkField = StateField.define<RangeSet<GutterMarker>>({
  create: (state) => markedLineStarts(state, []),
  update(markers, transaction) {
    // Mapping is what keeps a bookmark on its line of text; the rebuild is what
    // keeps every marker on a line *start* after an edit inside the line, and
    // what collapses two markers onto one line after a newline was deleted.
    const lines = linesFromMarkers(transaction.state.doc, markers.map(transaction.changes));

    for (const effect of transaction.effects) {
      if (effect.is(setBookmarksEffect)) {
        lines.length = 0;
        lines.push(...normalizeLines(transaction.state, effect.value));
      }

      if (effect.is(toggleBookmarkEffect)) {
        const line = normalizeLines(transaction.state, [effect.value])[0];
        if (line === undefined) {
          continue;
        }

        const index = lines.indexOf(line);
        if (index === -1) {
          lines.push(line);
        } else {
          lines.splice(index, 1);
        }
      }
    }

    return markedLineStarts(transaction.state, normalizeLines(transaction.state, lines));
  }
});

/** A bookmark paints its whole line, so it reads without the gutter. */
const bookmarkLineDecoration = Decoration.line({ class: "cm-bookmarked-line" });
const jumpFlashDecoration = Decoration.line({ class: "cm-jump-flash-line" });

const bookmarkDecorations = EditorView.decorations.compute([bookmarkField], (state) => {
  const builder = new RangeSetBuilder<Decoration>();
  const markers = state.field(bookmarkField);
  let previous = -1;

  for (let iter = markers.iter(); iter.value !== null; iter.next()) {
    const start = state.doc.lineAt(iter.from).from;
    if (start === previous) {
      continue;
    }

    previous = start;
    builder.add(start, start, bookmarkLineDecoration);
  }

  return builder.finish();
});

/** The one decked-out line after a "go to line", cleared by `flashLine`. */
export const jumpFlashField = StateField.define<number | null>({
  create: () => null,
  update(line, transaction) {
    let next = line;

    for (const effect of transaction.effects) {
      if (effect.is(jumpFlashEffect)) {
        next = effect.value;
      }
    }

    // Edits can shorten the document under a pending flash.
    return next === null ? null : Math.min(next, transaction.state.doc.lines);
  },
  provide: (field) =>
    EditorView.decorations.compute([field], (state) => {
      const line = state.field(field);
      if (line === null) {
        return Decoration.none;
      }

      return Decoration.set([jumpFlashDecoration.range(state.doc.line(line).from)]);
    })
});

let flashTimer: ReturnType<typeof setTimeout> | null = null;

/** Drops a pending flash timer, for unmount and tests. */
export function clearJumpFlashTimer(): void {
  if (flashTimer !== null) {
    clearTimeout(flashTimer);
    flashTimer = null;
  }
}

/** Highlights one line for a moment, then clears it. */
export function flashLine(view: EditorView, line: number): void {
  view.dispatch({ effects: jumpFlashEffect.of(line) });
  clearJumpFlashTimer();
  flashTimer = setTimeout(() => {
    flashTimer = null;
    if (view.dom.isConnected) {
      view.dispatch({ effects: jumpFlashEffect.of(null) });
    }
  }, JUMP_FLASH_MS);
}

/** Toggles the bookmark on the line holding the caret. */
export function toggleBookmarkAtCursor(view: EditorView): boolean {
  const line = view.state.doc.lineAt(view.state.selection.main.head).number;
  view.dispatch({ effects: toggleBookmarkEffect.of(line) });
  return true;
}

/**
 * Moves the caret to the next or previous bookmark, wrapping at the ends.
 *
 * A document without bookmarks answers `false`, which leaves `F2` free for the
 * browser instead of swallowing it silently.
 */
function jumpBookmark(view: EditorView, direction: 1 | -1): boolean {
  const lines = extractBookmarkLines(view.state);
  if (lines.length === 0) {
    return false;
  }

  const current = view.state.doc.lineAt(view.state.selection.main.head).number;
  const target =
    direction === 1
      ? (lines.find((line) => line > current) ?? lines[0])
      : ([...lines].reverse().find((line) => line < current) ?? lines[lines.length - 1]);

  const position = view.state.doc.line(target).from;
  view.dispatch({
    selection: { anchor: position },
    effects: EditorView.scrollIntoView(position, { y: "center" }),
    scrollIntoView: false
  });
  flashLine(view, target);
  view.focus();

  return true;
}

/** `F2`: next bookmark. */
export function jumpNextBookmark(view: EditorView): boolean {
  return jumpBookmark(view, 1);
}

/** `Shift-F2`: previous bookmark. */
export function jumpPrevBookmark(view: EditorView): boolean {
  return jumpBookmark(view, -1);
}

/** Clicking a gutter line toggles that line and puts the caret on it. */
function toggleLine(view: EditorView, line: BlockInfo): boolean {
  const number = view.state.doc.lineAt(line.from).number;
  view.dispatch({
    selection: { anchor: line.from },
    effects: toggleBookmarkEffect.of(number)
  });
  return true;
}

const bookmarkTheme = EditorView.theme({
  ".cm-bookmark-gutter": { width: "14px", cursor: "pointer" },
  ".cm-bookmark-gutter .cm-gutterElement": {
    minWidth: "14px",
    padding: "0",
    textAlign: "center"
  },
  ".cm-bookmark-dot": {
    display: "inline-block",
    width: "5px",
    height: "5px",
    borderRadius: "9999px",
    verticalAlign: "middle",
    backgroundColor: "var(--warning)"
  },
  ".cm-bookmark-spacer": { display: "inline-block", width: "5px", height: "5px" },
  ".cm-bookmarked-line": {
    backgroundColor: "color-mix(in srgb, var(--accent) 12%, transparent)"
  },
  ".cm-jump-flash-line": {
    transition: "background-color 160ms ease-out",
    backgroundColor: "color-mix(in srgb, var(--warning) 18%, transparent)"
  }
});

/**
 * Everything a state needs to own bookmarks, seeded from the tab's stored lines.
 *
 * The field is initialized from the lines rather than patched afterwards, so a
 * restored state never paints one frame of stale bookmarks.
 */
export function bookmarkExtensions(lines: readonly number[] = []): Extension[] {
  return [
    bookmarkField.init((state) => markedLineStarts(state, normalizeLines(state, lines))),
    bookmarkDecorations,
    jumpFlashField,
    gutter({
      class: "cm-bookmark-gutter",
      markers: (view) => view.state.field(bookmarkField),
      initialSpacer: () => spacerMarker,
      domEventHandlers: { mousedown: toggleLine }
    }),
    keymap.of([
      { key: "Mod-F2", run: toggleBookmarkAtCursor, preventDefault: true },
      { key: "F2", run: jumpNextBookmark, preventDefault: true },
      { key: "Shift-F2", run: jumpPrevBookmark, preventDefault: true }
    ]),
    bookmarkTheme
  ];
}
