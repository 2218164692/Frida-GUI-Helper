<script setup lang="ts">
/**
 * Extra Frida CLI flags: a compact trigger and the one-line field behind it.
 *
 * The flags belong to the header because they change the next run, next to the
 * mode and the inject button — but a permanent input there would cost forty pixels
 * of width for a field most runs leave empty. The badge is the count, so a
 * non-empty field is visible at a glance even while the panel is closed.
 *
 * What the field holds is one command line; the run store tokenises it for the
 * request, so a quoted path with a space stays one argument. The panel is where
 * that tokenisation is shown back to the user, because a silently re-split flag is
 * exactly the bug this preview prevents.
 */

import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import { Terminal, X } from "@lucide/vue";
import { t } from "../../stores/locale";
import {
  runExtraArgs,
  runExtraArgsRaw,
  setRunExtraArgs
} from "../../stores/run";

const open = ref(false);
const root = ref<HTMLElement | null>(null);
const field = ref<HTMLInputElement | null>(null);

const count = computed(() => runExtraArgs.value.length);
const flags = computed(() => runExtraArgs.value);

function close(): void {
  open.value = false;
}

function onPointerDown(event: PointerEvent): void {
  const element = root.value;
  if (element !== null && !element.contains(event.target as Node)) {
    close();
  }
}

function onInput(event: Event): void {
  setRunExtraArgs((event.target as HTMLInputElement).value);
}

function clear(): void {
  setRunExtraArgs("");
  field.value?.focus();
}

watch(open, (isOpen) => {
  if (isOpen) {
    document.addEventListener("pointerdown", onPointerDown, true);
    void nextTick(() => field.value?.focus());
    return;
  }

  document.removeEventListener("pointerdown", onPointerDown, true);
});

onBeforeUnmount(() => {
  document.removeEventListener("pointerdown", onPointerDown, true);
});
</script>

<template>
  <div ref="root" class="relative shrink-0" @keydown.escape="close()">
    <button
      type="button"
      class="flex items-center gap-1 rounded-md border px-1.5 py-1 text-[11.5px] transition-colors duration-150"
      :class="
        open || count > 0
          ? 'border-border bg-surface text-text'
          : 'border-border text-text-muted hover:bg-surface hover:text-text'
      "
      :aria-expanded="open"
      :title="t('header.extraArgsTitle')"
      :aria-label="t('header.extraArgsAria')"
      @click="open = !open"
    >
      <Terminal :size="13" :stroke-width="1.5" />
      <span v-if="count > 0" class="font-mono text-[10px] text-accent">{{ count }}</span>
    </button>

    <div
      v-if="open"
      class="absolute right-0 top-full z-30 mt-1 w-72 space-y-1.5 rounded-md border border-border bg-surface-raised p-2"
    >
      <label class="flex items-center gap-1.5 rounded border border-border bg-surface px-1.5 py-0.5">
        <Terminal :size="11" :stroke-width="1.5" class="shrink-0 text-text-muted" />
        <input
          ref="field"
          :value="runExtraArgsRaw"
          type="text"
          spellcheck="false"
          :placeholder="t('header.extraArgsPlaceholder')"
          :aria-label="t('header.extraArgsAria')"
          class="min-w-0 flex-1 bg-surface font-mono text-[11px] text-text outline-none placeholder:text-text-disabled"
          @input="onInput"
        />
        <button
          v-if="runExtraArgsRaw !== ''"
          type="button"
          class="shrink-0 text-text-muted transition-colors duration-150 hover:text-text"
          :title="t('header.extraArgsClear')"
          :aria-label="t('header.extraArgsClear')"
          @click="clear()"
        >
          <X :size="11" :stroke-width="1.5" />
        </button>
      </label>

      <div class="flex flex-wrap items-center gap-1">
        <code
          v-for="flag in flags"
          :key="flag"
          class="rounded border border-border bg-surface px-1 py-0.5 font-mono text-[10px] text-text-muted"
        >
          {{ flag }}
        </code>
        <span v-if="flags.length === 0" class="font-mono text-[10px] text-text-disabled">
          {{ t("header.extraArgsEmpty") }}
        </span>
        <span v-else class="ml-auto font-mono text-[10px] text-text-muted">
          {{ t("header.extraArgsCount", { count: flags.length }) }}
        </span>
      </div>

      <p class="text-[10.5px] leading-relaxed text-text-muted">
        {{ t("header.extraArgsHint") }}
      </p>
    </div>
  </div>
</template>
