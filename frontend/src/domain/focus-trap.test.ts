/**
 * Modal Tab handling: which elements are tab stops, and where Tab goes next.
 *
 * `ModalSurface` owns the trap; this module owns the decision, so the rule that
 * a `tabindex="-1"` row is *not* a tab stop is testable without a DOM. The
 * palette is the case that forced it: its rows are `tabindex="-1"` so arrow keys
 * can walk them, and treating them as tab stops both let forward Tab escape the
 * overlay and pushed Shift+Tab off the search box.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  TAB_STOP_SELECTOR,
  nextTabStop,
  tabStops,
  type FocusCandidate
} from "./focus-trap.ts";

function candidate(
  tabIndex: number,
  options: { visible?: boolean; disabled?: boolean } = {}
): FocusCandidate {
  return {
    tabIndex,
    visible: options.visible ?? true,
    disabled: options.disabled ?? false
  };
}

describe("tab stop selection", () => {
  it("keeps a tabbable input and drops tabindex=-1 rows", () => {
    const input = candidate(0);
    const rows = [candidate(-1), candidate(-1), candidate(-1)];

    assert.deepEqual(tabStops([input, ...rows]), [input]);
  });

  it("drops hidden and disabled controls", () => {
    const visible = candidate(0);
    const hidden = candidate(0, { visible: false });
    const disabled = candidate(0, { disabled: true });

    assert.deepEqual(tabStops([hidden, disabled, visible]), [visible]);
  });

  it("keeps a whole multi-control dialog in document order", () => {
    const first = candidate(0);
    const second = candidate(0);
    const third = candidate(0);

    assert.deepEqual(tabStops([first, second, third]), [first, second, third]);
  });

  it("selects on the same rule the DOM query enforces", () => {
    // Belt and braces: the selector must not re-admit a negative tabindex.
    assert.ok(TAB_STOP_SELECTOR.includes(':not([tabindex="-1"])'));
    assert.ok(!/button:not\(\[disabled\]\)(?!:not)/.test(TAB_STOP_SELECTOR));
  });
});

describe("the next tab stop", () => {
  it("traps both directions in a palette with one tab stop", () => {
    // Forward Tab from the search input must wrap onto it, not escape the modal.
    assert.deepEqual(nextTabStop(1, 0, false), { kind: "stop", index: 0 });
    assert.deepEqual(nextTabStop(1, 0, true), { kind: "stop", index: 0 });
  });

  it("cycles a multi-control dialog normally", () => {
    assert.deepEqual(nextTabStop(3, 0, false), { kind: "default" });
    assert.deepEqual(nextTabStop(3, 1, false), { kind: "default" });
    assert.deepEqual(nextTabStop(3, 2, false), { kind: "stop", index: 0 });

    assert.deepEqual(nextTabStop(3, 2, true), { kind: "default" });
    assert.deepEqual(nextTabStop(3, 1, true), { kind: "default" });
    assert.deepEqual(nextTabStop(3, 0, true), { kind: "stop", index: 2 });
  });

  it("enters from the panel or any non-tabbable element", () => {
    // Focus on the panel itself, or on a `tabindex="-1"` row: -1 is the signal.
    assert.deepEqual(nextTabStop(2, -1, false), { kind: "stop", index: 0 });
    assert.deepEqual(nextTabStop(2, -1, true), { kind: "stop", index: 1 });
  });

  it("traps both directions in the palette's one-stop modal", () => {
    // The whole chain the component runs: candidates -> tab stops -> the active
    // element's index -> the decision.
    const input = candidate(0);
    const rows = [candidate(-1), candidate(-1), candidate(-1)];
    const stops = tabStops([input, ...rows]);
    const active = stops.findIndex((stop) => stop === input);

    assert.equal(stops.length, 1);
    assert.deepEqual(nextTabStop(stops.length, active, false), { kind: "stop", index: 0 });
    assert.deepEqual(nextTabStop(stops.length, active, true), { kind: "stop", index: 0 });
  });

  it("cycles a three-control dialog and wraps at both ends", () => {
    const stops = tabStops([candidate(0), candidate(0), candidate(0)]);
    const decisions = stops.map((_, index) => nextTabStop(stops.length, index, false));

    assert.deepEqual(decisions, [
      { kind: "default" },
      { kind: "default" },
      { kind: "stop", index: 0 }
    ]);
    assert.deepEqual(nextTabStop(stops.length, 0, true), { kind: "stop", index: 2 });
    assert.deepEqual(nextTabStop(stops.length, 1, true), { kind: "default" });
  });

  it("asks the caller to focus the panel when nothing is tabbable", () => {
    assert.deepEqual(nextTabStop(0, -1, false), { kind: "none" });
    assert.deepEqual(nextTabStop(0, 0, true), { kind: "none" });
  });
});
