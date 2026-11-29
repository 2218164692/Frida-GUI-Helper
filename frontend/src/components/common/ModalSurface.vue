<script setup lang="ts">
/**
 * The one modal surface: scrim, focus trap, Escape, and focus restore.
 *
 * Dialogs own their content and their actions; this component owns the behaviour
 * every overlay must have. It stays mounted while closed so the element that
 * opened it can be refocused when it closes. A dialog that wants a specific
 * field focused on open marks it `data-autofocus`; the palette uses that for its
 * search box, so no caller re-implements an initial-focus rule.
 *
 * The Tab rule itself lives in `domain/focus-trap.ts`: a `tabindex="-1"` element
 * is focusable but not a tab stop, so the palette's arrow-only rows can never
 * receive Tab, and a modal with a single tab stop (its search box) wraps onto
 * that stop in both directions instead of letting focus leave the overlay.
 */

import { nextTick, ref, watch } from "vue";
import { TAB_STOP_SELECTOR, nextTabStop, tabStops } from "../../domain/focus-trap";

const props = withDefaults(
  defineProps<{
    open: boolean;
    title: string;
    widthClass?: string;
  }>(),
  { widthClass: "max-w-2xl" }
);

const emit = defineEmits<{ close: [] }>();

const panel = ref<HTMLElement | null>(null);
let previous: HTMLElement | null = null;

/** One panel control with the facts the trap decides on. */
interface DomTabStop {
  element: HTMLElement;
  tabIndex: number;
  visible: boolean;
  disabled: boolean;
}

/** The panel's tab stops, in document order; `tabindex="-1"` is excluded twice. */
function focusStops(root: HTMLElement): DomTabStop[] {
  return tabStops(
    Array.from(root.querySelectorAll<HTMLElement>(TAB_STOP_SELECTOR)).map((element) => ({
      element,
      tabIndex: element.tabIndex,
      visible: element.offsetParent !== null,
      disabled: element.matches(":disabled")
    }))
  );
}

watch(
  () => props.open,
  async (open) => {
    if (open) {
      previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      await nextTick();
      const initial = panel.value?.querySelector<HTMLElement>("[data-autofocus]");
      (initial ?? panel.value)?.focus();
      return;
    }

    previous?.focus();
    previous = null;
  }
);

function onKeydown(event: KeyboardEvent): void {
  if (event.key === "Escape") {
    event.preventDefault();
    emit("close");
    return;
  }

  if (event.key !== "Tab") {
    return;
  }

  const root = panel.value;
  if (root === null) {
    return;
  }

  const stops = focusStops(root);
  const active = document.activeElement;
  const index =
    active instanceof HTMLElement
      ? stops.findIndex((stop) => stop.element === active)
      : -1;
  const decision = nextTabStop(stops.length, index, event.shiftKey);

  if (decision.kind === "none") {
    event.preventDefault();
    root.focus();
    return;
  }

  if (decision.kind === "stop") {
    event.preventDefault();
    stops[decision.index]?.element.focus();
  }

  // `default` lets the browser advance, which is correct mid-dialog; the ends
  // wrap above so focus never leaves the overlay.
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-overlay-scrim p-4"
      @mousedown.self="emit('close')"
      @keydown="onKeydown"
    >
      <div
        ref="panel"
        tabindex="-1"
        role="dialog"
        aria-modal="true"
        :aria-label="title"
        class="mt-[6vh] mb-6 w-full rounded-lg border border-border bg-surface-raised outline-none"
        :class="widthClass"
      >
        <slot />
      </div>
    </div>
  </Teleport>
</template>
