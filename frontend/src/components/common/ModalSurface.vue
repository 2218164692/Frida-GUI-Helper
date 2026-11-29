<script setup lang="ts">
/**
 * The one modal surface: scrim, focus trap, Escape, and focus restore.
 *
 * Dialogs own their content and their actions; this component owns the behaviour
 * every overlay must have. It stays mounted while closed so the element that
 * opened it can be refocused when it closes.
 */

import { nextTick, ref, watch } from "vue";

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

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

watch(
  () => props.open,
  async (open) => {
    if (open) {
      previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      await nextTick();
      panel.value?.focus();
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

  const items = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
    (element) => element.offsetParent !== null
  );

  if (items.length === 0) {
    event.preventDefault();
    root.focus();
    return;
  }

  const first = items[0];
  const last = items[items.length - 1];
  const active = document.activeElement;

  if (event.shiftKey && (active === first || active === root)) {
    event.preventDefault();
    last?.focus();
  } else if (!event.shiftKey && active === last) {
    event.preventDefault();
    first?.focus();
  }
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
