/**
 * View-level navigation: the scroll metrics the minimap needs, a scroll-to-ratio
 * jump, and the "reveal a line" move behind the store's `pendingJump`.
 *
 * These are plain functions over an `EditorView`, not component state, so the
 * component keeps only the map of tab states and the lifecycle hooks. Every one
 * of them clamps its input: a stale line number from a since-edited document must
 * land somewhere sane, not throw or scroll past the end.
 */

import { EditorView } from "@codemirror/view";
import { flashLine } from "./editor-bookmarks";

/** Scroll facts the minimap draws from. */
export interface EditorScrollMetrics {
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
}

/** The current scroll position and document height of one view. */
export function scrollMetricsOf(view: EditorView): EditorScrollMetrics {
  const scroller = view.scrollDOM;
  return {
    scrollTop: scroller.scrollTop,
    scrollHeight: scroller.scrollHeight,
    clientHeight: scroller.clientHeight
  };
}

/** Scrolls to a 0..1 position of the document, for the minimap. */
export function scrollToRatio(view: EditorView, ratio: number): void {
  const scroller = view.scrollDOM;
  const max = scroller.scrollHeight - scroller.clientHeight;
  const clamped = Math.min(Math.max(Number.isFinite(ratio) ? ratio : 0, 0), 1);
  scroller.scrollTop = max <= 0 ? 0 : clamped * max;
}

/** Reveals a 1-based line, centred, with one transient highlight. */
export function revealLine(view: EditorView, line: number): void {
  const total = view.state.doc.lines;
  const target = Math.min(Math.max(Math.floor(line), 1), total);
  const position = view.state.doc.line(target).from;

  view.dispatch({
    selection: { anchor: position },
    effects: EditorView.scrollIntoView(position, { y: "center" }),
    scrollIntoView: false
  });
  flashLine(view, target);
  view.focus();
}
