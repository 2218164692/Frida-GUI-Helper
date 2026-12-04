<script setup lang="ts">
/**
 * Ctrl+K command palette: instant search over the catalog, keyboard-first.
 *
 * The catalog (`domain/command-catalog.ts`) decides what a row is and whether it
 * can run; `stores/palette.ts` decides what running it does. This component owns
 * only what is visible: the query, the highlighted row, and the disabled-reason
 * hint. Focus is not owned here — `ModalSurface` traps Tab, handles Escape, and
 * restores the trigger element; the `data-autofocus` input is its initial target.
 *
 * `Enter` runs the highlighted row, so a diagnostic closes the palette and the
 * drawer opens underneath it with the streamed lines already in place.
 */

import { computed, nextTick, ref, watch } from "vue";
import { CornerDownLeft, Loader2, Search } from "@lucide/vue";
import {
  COMMAND_CATALOG,
  firstEnabledIndex,
  groupCommands,
  layoutCommands,
  stepEnabledIndex,
  type PaletteCommand,
  type PaletteGroup
} from "../../domain/command-catalog";
import { t, tDynamic } from "../../stores/locale";
import {
  executePaletteCommand,
  paletteError,
  paletteRunningId,
  paletteState
} from "../../stores/palette";
import { closePalette, workbenchPaletteOpen } from "../../stores/workbench";
import ModalSurface from "../common/ModalSurface.vue";

const open = computed(() => workbenchPaletteOpen.value);
const state = computed(() => paletteState.value);
const running = computed(() => paletteRunningId.value !== null);
const runningId = computed(() => paletteRunningId.value);
const lastError = computed(() => paletteError.value);

const query = ref("");
const activeIndex = ref(0);
const list = ref<HTMLElement | null>(null);

function commandTitle(command: PaletteCommand): string {
  return tDynamic(`palette.cmd.${command.id}.title`, command.title);
}

function commandDescription(command: PaletteCommand): string {
  return tDynamic(`palette.cmd.${command.id}.desc`, command.description);
}

function groupLabel(group: PaletteGroup): string {
  return tDynamic(`palette.group.${group}`, group);
}

/**
 * One layout for both jobs: `sections` is what renders, `rows` is what the
 * keyboard walks. Matches both canonical English catalog entries and localized
 * Chinese titles/descriptions so users can search in either language.
 */
const layout = computed(() => {
  const trimmed = query.value.trim();
  if (trimmed === "") {
    return layoutCommands("");
  }

  const base = layoutCommands(trimmed);
  const tokens = trimmed.toLowerCase().split(/\s+/);
  const extra = COMMAND_CATALOG.filter((command) => {
    if (base.rows.some((row) => row.id === command.id)) {
      return false;
    }
    const haystack = [
      command.id,
      command.title,
      command.description,
      commandTitle(command),
      commandDescription(command),
      ...command.keywords
    ]
      .join(" ")
      .toLowerCase();
    return tokens.every((token) => haystack.includes(token));
  });

  if (extra.length === 0) {
    return base;
  }

  const sections = groupCommands([...base.rows, ...extra]);
  return { sections, rows: sections.flatMap((section) => section.commands) };
});
const rows = computed(() => layout.value.rows);
const active = computed<PaletteCommand | null>(() => rows.value[activeIndex.value] ?? null);
const activeId = computed(() =>
  active.value === null ? undefined : `palette-option-${active.value.id}`
);

/** Rendered rows, each carrying its position in `rows` — i.e. its DOM order. */
const sections = computed(() => {
  let offset = 0;

  return layout.value.sections.map((section) => {
    const start = offset;
    offset += section.commands.length;

    return {
      group: section.group,
      items: section.commands.map((command, index) => ({ command, index: start + index }))
    };
  });
});

const empty = computed(() => sections.value.length === 0);

function revealActive(): void {
  void nextTick(() => {
    list.value?.querySelector<HTMLElement>('[data-active="true"]')?.scrollIntoView({
      block: "nearest"
    });
  });
}

/** A fresh open starts from an empty query and the first runnable row. */
watch(open, (isOpen) => {
  if (!isOpen) {
    return;
  }

  query.value = "";
  activeIndex.value = firstEnabledIndex(rows.value, state.value);
  revealActive();
});

watch(query, () => {
  activeIndex.value = firstEnabledIndex(rows.value, state.value);
  revealActive();
});

/** A device that appears while the palette is open can free a disabled row. */
watch(state, () => {
  const current = active.value;
  if (current === null || !current.enabled(state.value)) {
    activeIndex.value = firstEnabledIndex(rows.value, state.value);
  }
});

function move(delta: 1 | -1): void {
  activeIndex.value = stepEnabledIndex(rows.value, activeIndex.value, delta, state.value);
  revealActive();
}

function highlight(index: number): void {
  activeIndex.value = index;
}

async function run(command: PaletteCommand | null): Promise<void> {
  if (command === null || running.value || !command.enabled(state.value)) {
    return;
  }

  // A navigation row can open another `ModalSurface` (pre-flight, save profile).
  // Close this one first and let it restore focus to the real trigger, so the
  // dialog opening next records that element instead of the palette's input and
  // nothing steals focus back afterwards.
  if (command.group === "Navigation") {
    closePalette();
    await nextTick();
    await executePaletteCommand(command);
    return;
  }

  // An operation keeps the palette up while it runs, so its spinner is visible;
  // the drawer has already been revealed underneath it.
  await executePaletteCommand(command);
  closePalette();
}

function onKeydown(event: KeyboardEvent): void {
  switch (event.key) {
    case "ArrowDown":
      event.preventDefault();
      move(1);
      return;
    case "ArrowUp":
      event.preventDefault();
      move(-1);
      return;
    case "Enter":
      event.preventDefault();
      void run(active.value);
      return;
    case "Escape":
      event.preventDefault();
      closePalette();
      return;
    default:
  }
}

/** The short reason a row cannot run, from the catalog's own predicate. */
function reasonOf(command: PaletteCommand): string | null {
  return command.disabledReason(state.value) === null
    ? null
    : t("palette.deviceRequiredReason");
}

const total = COMMAND_CATALOG.length;
</script>

<template>
  <ModalSurface
    :open="open"
    :title="t('palette.title')"
    width-class="max-w-xl"
    @close="closePalette()"
  >
    <!-- The handler sits on the root so ArrowUp/ArrowDown/Enter keep working
         wherever focus is; WAI-ARIA combobox focus itself stays in the input. -->
    <div @keydown="onKeydown">
      <div class="flex items-center gap-2 border-b border-border px-3 py-2.5">
        <Search :size="15" :stroke-width="1.5" class="shrink-0 text-text-muted" />
        <input
          v-model="query"
          data-autofocus
          type="text"
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-results"
          aria-autocomplete="list"
          :aria-activedescendant="activeId"
          :aria-label="t('palette.searchAria')"
          :placeholder="t('palette.searchPlaceholder')"
          autocomplete="off"
          spellcheck="false"
          class="min-w-0 flex-1 bg-transparent text-[13px] text-text placeholder:text-text-muted focus:outline-none"
        />
        <kbd
          class="shrink-0 rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-text-muted"
        >
          esc
        </kbd>
      </div>

      <div
        id="palette-results"
        ref="list"
        role="listbox"
        :aria-label="t('palette.listAria')"
        class="max-h-[52vh] overflow-y-auto p-1"
      >
        <div v-for="section in sections" :key="section.group" class="mb-1 last:mb-0">
          <p
            class="px-2 py-1 font-mono text-[10px] uppercase tracking-[0.08em] text-text-muted"
            role="presentation"
          >
            {{ groupLabel(section.group) }}
          </p>

          <button
            v-for="item in section.items"
            :id="`palette-option-${item.command.id}`"
            :key="item.command.id"
            type="button"
            tabindex="-1"
            role="option"
            :aria-selected="item.index === activeIndex"
            :aria-disabled="!item.command.enabled(state)"
            :disabled="!item.command.enabled(state)"
            :data-active="item.index === activeIndex"
            class="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left transition-colors duration-150"
            :class="
              item.index === activeIndex
                ? 'bg-surface-hover text-text'
                : 'text-text-muted hover:bg-surface-hover hover:text-text'
            "
            :title="reasonOf(item.command) ?? commandDescription(item.command)"
            @mouseenter="highlight(item.index)"
            @click="run(item.command)"
          >
            <span class="min-w-0 flex-1">
              <span class="block truncate text-[12.5px]">{{ commandTitle(item.command) }}</span>
              <span class="block truncate text-[10.5px] text-text-muted">
                {{ commandDescription(item.command) }}
              </span>
            </span>

            <Loader2
              v-if="running && runningId === item.command.id"
              :size="13"
              :stroke-width="1.5"
              class="shrink-0 animate-spin text-accent"
            />
            <span
              v-else-if="reasonOf(item.command) !== null"
              class="shrink-0 font-mono text-[10px] text-text-disabled"
              >{{ t("palette.needsDevice") }}</span
            >
            <span v-else class="shrink-0 font-mono text-[10px] text-text-disabled">
              {{ item.command.id }}
            </span>
          </button>
        </div>

        <p
          v-if="empty"
          class="px-3 py-6 text-center text-[11.5px] text-text-muted"
          role="presentation"
        >
          {{ t("palette.empty", { query }) }}
        </p>
      </div>

      <div
        class="flex items-center gap-3 border-t border-border px-3 py-1.5 text-[10.5px] text-text-muted"
      >
        <span class="font-mono">{{ rows.length }}/{{ total }}</span>
        <span
          v-if="lastError !== null"
          class="min-w-0 truncate text-destructive"
          :title="lastError.detail ?? lastError.message"
        >
          {{ t("palette.lastRunFailed", { message: lastError.message }) }}
        </span>
        <span class="ml-auto flex items-center gap-1">
          <kbd class="rounded border border-border px-1 font-mono">↑</kbd>
          <kbd class="rounded border border-border px-1 font-mono">↓</kbd>
          {{ t("palette.move") }}
        </span>
        <span class="flex items-center gap-1">
          <CornerDownLeft :size="11" :stroke-width="1.5" />
          {{ t("palette.run") }}
        </span>
      </div>
    </div>
  </ModalSurface>
</template>
