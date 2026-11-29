/**
 * Modal Tab handling: which elements are tab stops, and where Tab goes next.
 *
 * `ModalSurface` owns the scrim, Escape, and focus restore; this module owns the
 * one rule the trap cannot get wrong, kept pure so it can be tested without a
 * DOM. Two facts make it worth its own seam:
 *
 * - **`tabindex="-1"` is focusable, not tabbable.** A programmatic `focus()`
 *   works on such an element, so a trap that lists it can hand Shift+Tab to a
 *   row the user cannot reach by keyboard — and that row is outside the natural
 *   order the browser would advance through.
 * - **The trap must wrap, not escape.** With one tab stop (the palette's search
 *   box), forward Tab from that stop otherwise falls through to
 *   `preventDefault`-less handling and the browser moves focus out of the modal.
 *
 * The palette is the case that forced this: its rows are `tabindex="-1"` so
 * arrows can walk them while the combobox keeps focus (docs/ARCHITECTURE.md
 * §7.5).
 */

/** What the trap should do with one Tab press. */
export type TabDecision =
  | { kind: "stop"; index: number }
  | { kind: "default" }
  | { kind: "none" };

/** The DOM facts the decision needs; anything else is noise. */
export interface FocusCandidate {
  /** `HTMLElement.tabIndex`: negative means focusable but not tabbable. */
  tabIndex: number;
  /** `offsetParent !== null`: a `display:none` control is not reachable. */
  visible: boolean;
  disabled: boolean;
}

/**
 * The tab-stop query, in document order.
 *
 * Every arm excludes `tabindex="-1"`, because the selector is the first filter:
 * `button:not([disabled])` alone matches a palette row, which is exactly the
 * element that must never be a tab stop. `tabStops` re-checks the same rule, so
 * a future `tabindex` mutation between query and decision cannot slip through.
 */
export const TAB_STOP_SELECTOR = [
  'a[href]:not([tabindex="-1"])',
  'button:not([disabled]):not([tabindex="-1"])',
  'input:not([disabled]):not([tabindex="-1"])',
  'select:not([disabled]):not([tabindex="-1"])',
  'textarea:not([disabled]):not([tabindex="-1"])',
  '[tabindex]:not([tabindex="-1"])'
].join(", ");

/** Keeps only the elements a Tab press can actually land on. */
export function tabStops<T extends FocusCandidate>(candidates: readonly T[]): T[] {
  return candidates.filter(
    (candidate) => candidate.visible && !candidate.disabled && candidate.tabIndex >= 0
  );
}

/**
 * Where `Tab` goes, given the tab stops and where focus currently is.
 *
 * `activeIndex` is the focused element's position in the tab-stop list, or `-1`
 * when focus is outside it — the panel itself, a `tabindex="-1"` row, a link in
 * the body. `default` means "let the browser advance", which is correct in the
 * middle of a normal dialog; the ends wrap explicitly so focus cannot leave.
 */
export function nextTabStop(count: number, activeIndex: number, shiftKey: boolean): TabDecision {
  if (count === 0) {
    return { kind: "none" };
  }

  if (activeIndex < 0) {
    return { kind: "stop", index: shiftKey ? count - 1 : 0 };
  }

  if (shiftKey) {
    return activeIndex <= 0 ? { kind: "stop", index: count - 1 } : { kind: "default" };
  }

  return activeIndex >= count - 1 ? { kind: "stop", index: 0 } : { kind: "default" };
}
