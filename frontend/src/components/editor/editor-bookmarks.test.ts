/**
 * Bookmark state: toggling, sorting, and — the reason a bookmark is a line and
 * not an offset — staying on its text while the document is edited above it.
 *
 * The commands themselves need an `EditorView` to dispatch into; what this suite
 * locks down is the state field those commands write, which is the part a later
 * refactor could quietly break.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { EditorState, type TransactionSpec } from "@codemirror/state";

import {
  bookmarkExtensions,
  extractBookmarkLines,
  setBookmarksEffect,
  toggleBookmarkEffect
} from "./editor-bookmarks.ts";

/** A state with the bookmark machinery and nothing else. */
function stateWith(doc: string, lines: readonly number[] = []): EditorState {
  return EditorState.create({ doc, extensions: bookmarkExtensions(lines) });
}

/** One transaction over a state, returned as the new state. */
function transact(state: EditorState, transaction: TransactionSpec): EditorState {
  return state.update(transaction).state;
}

describe("bookmark field", () => {
  it("starts empty when no lines were stored", () => {
    assert.deepEqual(extractBookmarkLines(stateWith("one\ntwo\nthree")), []);
  });

  it("seeds from a tab's stored lines, sorted and de-duplicated", () => {
    assert.deepEqual(extractBookmarkLines(stateWith("a\nb\nc\nd", [4, 2, 2])), [2, 4]);
  });

  it("toggles the caret's line on and off", () => {
    const marked = transact(stateWith("one\ntwo\nthree"), {
      effects: toggleBookmarkEffect.of(2)
    });
    assert.deepEqual(extractBookmarkLines(marked), [2]);

    const cleared = transact(marked, { effects: toggleBookmarkEffect.of(2) });
    assert.deepEqual(extractBookmarkLines(cleared), []);
  });

  it("replaces the whole set, dropping out-of-range lines", () => {
    const state = transact(stateWith("a\nb\nc\nd\ne"), {
      effects: setBookmarksEffect.of([5, 1, 1, 0, 99])
    });

    assert.deepEqual(extractBookmarkLines(state), [1, 5]);
  });

  it("moves a bookmark with its text when a line is inserted above it", () => {
    const state = transact(stateWith("one\ntwo\nthree", [2]), {
      changes: { from: 0, insert: "\n" }
    });

    assert.deepEqual(extractBookmarkLines(state), [3]);
  });

  it("keeps a bookmark on its line when that line is edited", () => {
    const state = transact(stateWith("one\ntwo\nthree", [2]), {
      changes: { from: 4, insert: "X" }
    });

    assert.deepEqual(extractBookmarkLines(state), [2]);
    assert.equal(state.doc.line(2).text, "Xtwo");
  });

  it("collapses two bookmarks into one line when the newline between them goes", () => {
    const state = transact(stateWith("a\nb", [1, 2]), {
      changes: { from: 1, to: 2, insert: "" }
    });

    assert.deepEqual(extractBookmarkLines(state), [1]);
  });
});
