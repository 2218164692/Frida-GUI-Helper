/**
 * Auto-follow decisions: pause only on real upward movement, never on a burst.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  TAIL_THRESHOLD_PX,
  distanceFromBottom,
  followAfterScroll,
  isAtTail,
  type ScrollMetrics
} from "./follow-tail.ts";

/** A 400px viewport over `content` pixels of rows, scrolled to `top`. */
function metrics(top: number, content: number, viewport = 400): ScrollMetrics {
  return { scrollTop: top, scrollHeight: content, clientHeight: viewport };
}

describe("tail detection", () => {
  it("measures the distance to the newest line", () => {
    assert.equal(distanceFromBottom(metrics(600, 1000)), 0);
    assert.equal(distanceFromBottom(metrics(0, 1000)), 600);
  });

  it("treats the last few pixels as the tail", () => {
    assert.equal(isAtTail(metrics(600, 1000)), true);
    assert.equal(isAtTail(metrics(600 - TAIL_THRESHOLD_PX, 1000)), true);
    assert.equal(isAtTail(metrics(600 - TAIL_THRESHOLD_PX - 1, 1000)), false);
  });
});

describe("follow after a scroll sample", () => {
  it("keeps following while at the tail", () => {
    assert.equal(followAfterScroll(metrics(600, 1000), metrics(600, 1000), true), null);
  });

  it("resumes when the reader returns to the tail", () => {
    assert.equal(followAfterScroll(metrics(500, 1000), metrics(600, 1000), false), true);
  });

  it("pauses on real upward movement", () => {
    assert.equal(followAfterScroll(metrics(600, 1000), metrics(480, 1000), true), false);
  });

  it("ignores output that grew without moving the viewport", () => {
    // A burst: the same scrollTop, more content, so the distance to the bottom
    // grew. That is not the reader scrolling.
    assert.equal(followAfterScroll(metrics(600, 1000), metrics(600, 1400), true), null);
  });

  it("ignores the transient upward gap of a programmatic tail scroll", () => {
    // The scroll event can be dispatched after the content grew again: the
    // viewport is now above the tail, but it only ever moved down.
    assert.equal(followAfterScroll(metrics(600, 1000), metrics(640, 2200), true), null);
  });

  it("does nothing when follow is already paused", () => {
    assert.equal(followAfterScroll(metrics(600, 1000), metrics(400, 1000), false), null);
  });

  it("has no movement to read on the first sample", () => {
    assert.equal(followAfterScroll(null, metrics(100, 1000), true), null);
  });

  it("still resumes on the first sample when it lands at the tail", () => {
    assert.equal(followAfterScroll(null, metrics(600, 1000), false), true);
  });

  it("honours a caller-supplied threshold", () => {
    assert.equal(followAfterScroll(metrics(600, 1000), metrics(520, 1000), true, 100), null);
  });
});
