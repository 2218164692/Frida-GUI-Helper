/**
 * Auto-follow decision for the log canvas.
 *
 * Following the tail is easy to get subtly wrong, so the rule is here rather
 * than in the scroll handler. The failure mode it exists to prevent: output
 * arrives faster than the browser dispatches `scroll` events, so `scrollHeight`
 * grows while `scrollTop` stays put. A handler that only compared the distance
 * from the bottom would read that growth as "the reader scrolled up" and pause
 * follow in the middle of a burst.
 *
 * So a pause requires **upward movement of `scrollTop` itself** — the one thing
 * only a reader gesture does. A programmatic tail scroll moves it down, and
 * arriving output does not move it at all.
 *
 * Pure: the caller passes the three numbers the DOM exposes.
 */

/** Distance from the bottom that still counts as "at the tail". */
export const TAIL_THRESHOLD_PX = 24;

/** A movement smaller than this is rounding, not a gesture. */
const MOVEMENT_EPSILON_PX = 1;

/** The three numbers a scroll position is decided from. */
export interface ScrollMetrics {
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
}

/** How far the viewport is from the newest line. */
export function distanceFromBottom(metrics: ScrollMetrics): number {
  return metrics.scrollHeight - metrics.scrollTop - metrics.clientHeight;
}

/** True when the viewport is close enough to the tail to be following it. */
export function isAtTail(
  metrics: ScrollMetrics,
  threshold: number = TAIL_THRESHOLD_PX
): boolean {
  return distanceFromBottom(metrics) <= threshold;
}

/**
 * The follow state a scroll sample implies, or `null` for "no change".
 *
 * - at the tail → resume follow (unless it is already on);
 * - above the tail and the reader moved up → pause;
 * - above the tail with `scrollTop` unchanged or increased → no change.
 *
 * With no previous sample, only the tail check applies: there is no movement to
 * read yet.
 */
export function followAfterScroll(
  previous: ScrollMetrics | null,
  current: ScrollMetrics,
  follow: boolean,
  threshold: number = TAIL_THRESHOLD_PX
): boolean | null {
  if (isAtTail(current, threshold)) {
    return follow ? null : true;
  }

  if (previous === null || !follow) {
    return null;
  }

  return current.scrollTop < previous.scrollTop - MOVEMENT_EPSILON_PX ? false : null;
}
