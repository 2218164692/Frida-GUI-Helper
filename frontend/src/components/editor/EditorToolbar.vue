<script setup lang="ts">
/**
 * Editor toolbar: the document's name, Find, Format, Save, and the `@frida-gui`
 * status badge.
 *
 * The badge is the only place the schema state is summarised outside the
 * parameter panel: it says whether the script declares parameters, how many, and
 * whether the last parse failed, and clicking it shows or hides the panel. Find
 * and Format are intents, because this component must not hold an `EditorView`.
 */

import { computed } from "vue";
import {
  Bookmark,
  ChevronRight,
  CircleAlert,
  FileCode2,
  Loader2,
  Map,
  Save,
  Search,
  SlidersHorizontal,
  Wand2
} from "@lucide/vue";
import {
  editorBookmarks,
  editorDirty,
  editorMinimapVisible,
  editorScriptName,
  setEditorName,
  toggleMinimap
} from "../../stores/editor";
import { t } from "../../stores/locale";
import {
  parameterError,
  parameterSchema,
  parametersParsing
} from "../../stores/params";
import { scriptBusy, saveCurrentScript } from "../../stores/scripts";
import { toggleParameters, workbenchParametersOpen } from "../../stores/workbench";

const emit = defineEmits<{
  find: [];
  format: [];
  bookmark: [];
  nextBookmark: [];
}>();

const schema = computed(() => parameterSchema.value);
const parsing = computed(() => parametersParsing.value);
const error = computed(() => parameterError.value);
const parametersOpen = computed(() => workbenchParametersOpen.value);
const parameterCount = computed(() => schema.value?.parameters.length ?? 0);
const dirty = computed(() => editorDirty.value);
const bookmarkCount = computed(() => editorBookmarks.value.length);
const minimap = computed(() => editorMinimapVisible.value);

const badgeTone = computed<"error" | "ready" | "muted">(() => {
  if (error.value !== null) {
    return "error";
  }

  return parameterCount.value > 0 ? "ready" : "muted";
});

const badgeLabel = computed(() => {
  if (error.value !== null) {
    return t("editor.badgeError");
  }

  if (schema.value === null) {
    return t("editor.badgeNone");
  }

  return t("editor.badgeCount", { count: parameterCount.value });
});

const badgeTitle = computed(() => {
  if (error.value !== null) {
    return error.value.message;
  }

  if (schema.value === null) {
    return t("editor.badgeNoneTitle");
  }

  const name = schema.value.name.trim();
  return t("editor.badgeReadyTitle", {
    name: name === "" ? t("editor.badgeDefaultName") : name
  });
});

function rename(event: Event): void {
  setEditorName((event.target as HTMLInputElement).value);
}

async function save(): Promise<void> {
  await saveCurrentScript();
}
</script>

<template>
  <div class="flex h-9 shrink-0 items-center gap-1.5 border-b border-border bg-chrome px-2.5">
    <FileCode2 :size="13" :stroke-width="1.5" class="shrink-0 text-text-muted" />

    <span
      v-if="dirty"
      class="shrink-0 text-[8px] leading-none text-warning"
      :title="t('editor.unsavedTitle')"
      :aria-label="t('editor.unsavedTitle')"
      >●</span
    >

    <input
      :value="editorScriptName"
      :aria-label="t('editor.nameAria')"
      spellcheck="false"
      class="min-w-0 max-w-[16rem] flex-1 rounded bg-transparent px-1 py-0.5 font-mono text-[11.5px] text-text outline-none hover:bg-surface focus:bg-surface"
      @change="rename"
    />

    <button
      type="button"
      class="flex h-6 shrink-0 items-center gap-1 rounded border px-1.5 text-[10.5px] transition-colors duration-150"
      :class="{
        'border-border text-text-muted hover:bg-surface hover:text-text': badgeTone === 'muted',
        'border-border text-success hover:bg-surface': badgeTone === 'ready',
        'border-border text-destructive hover:bg-surface': badgeTone === 'error'
      }"
      :title="badgeTitle"
      :aria-pressed="parametersOpen"
      :aria-label="t('editor.toggleParamsAria')"
      @click="toggleParameters()"
    >
      <Loader2 v-if="parsing" :size="11" :stroke-width="1.5" class="animate-spin" />
      <CircleAlert v-else-if="badgeTone === 'error'" :size="11" :stroke-width="1.5" />
      <SlidersHorizontal v-else :size="11" :stroke-width="1.5" />
      <span class="font-mono">{{ badgeLabel }}</span>
    </button>

    <span class="flex-1" />

    <button
      type="button"
      class="flex h-6 items-center gap-1 rounded px-1.5 text-[11px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
      :title="t('editor.findTitle')"
      :aria-label="t('editor.findAria')"
      @click="emit('find')"
    >
      <Search :size="12" :stroke-width="1.5" />
      <span>{{ t("editor.find") }}</span>
    </button>

    <button
      type="button"
      class="flex h-6 items-center gap-1 rounded px-1.5 text-[11px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
      :title="t('editor.formatTitle')"
      :aria-label="t('editor.formatAria')"
      @click="emit('format')"
    >
      <Wand2 :size="12" :stroke-width="1.5" />
      <span>{{ t("editor.format") }}</span>
    </button>

    <span class="h-4 w-px bg-border" />

    <button
      type="button"
      class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
      :title="t('editor.bookmarkToggle')"
      :aria-label="t('editor.bookmarkToggle')"
      @click="emit('bookmark')"
    >
      <Bookmark :size="12" :stroke-width="1.5" />
    </button>

    <button
      type="button"
      class="flex h-6 items-center gap-0.5 rounded px-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
      :title="t('editor.bookmarkNext')"
      :aria-label="t('editor.bookmarkNext')"
      @click="emit('nextBookmark')"
    >
      <ChevronRight :size="12" :stroke-width="1.5" />
      <span v-if="bookmarkCount > 0" class="font-mono text-warning">{{ bookmarkCount }}</span>
    </button>

    <button
      type="button"
      class="flex h-6 w-6 items-center justify-center rounded transition-colors duration-150 hover:bg-surface"
      :class="minimap ? 'text-text' : 'text-text-muted hover:text-text'"
      :title="t('editor.minimapToggle')"
      :aria-label="t('editor.minimapToggle')"
      :aria-pressed="minimap"
      @click="toggleMinimap()"
    >
      <Map :size="12" :stroke-width="1.5" />
    </button>

    <span class="h-4 w-px bg-border" />

    <button
      type="button"
      class="flex h-6 items-center gap-1 rounded px-1.5 text-[11px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
      :disabled="scriptBusy"
      :title="t('editor.saveTitle')"
      :aria-label="t('editor.saveAria')"
      @click="save()"
    >
      <Loader2 v-if="scriptBusy" :size="12" :stroke-width="1.5" class="animate-spin" />
      <Save v-else :size="12" :stroke-width="1.5" />
      <span>{{ t("editor.save") }}</span>
      <span v-if="dirty" class="text-[8px] leading-none text-warning">●</span>
    </button>
  </div>
</template>
