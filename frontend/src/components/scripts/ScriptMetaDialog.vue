<script setup lang="ts">
/**
 * Script metadata: the name, description, tags, and star of a saved script.
 *
 * The dialog never shows or accepts the source — the editor owns that, and a
 * rename must not become a second way to overwrite what is on screen. Tags are
 * typed into one free-form field and normalised by `domain/script-catalog.ts`
 * before the store writes them, so the preview here is the exact list that will
 * be stored.
 */

import { computed, nextTick, ref, watch } from "vue";
import { Loader2, Save, Star, Tags, X } from "@lucide/vue";
import { MAX_TAGS, formatTags, parseTags } from "../../domain/script-catalog";
import { t } from "../../stores/locale";
import { saveScriptMetadata, scriptError } from "../../stores/scripts";
import type { LocalScript } from "../../ipc/types";
import ModalSurface from "../common/ModalSurface.vue";

const props = defineProps<{ open: boolean; script: LocalScript | null }>();

const emit = defineEmits<{ close: [] }>();

const name = ref("");
const description = ref("");
const tagField = ref("");
const favorite = ref(false);
const saving = ref(false);
const saveError = ref<string | null>(null);
const nameInput = ref<HTMLInputElement | null>(null);

const target = computed(() => props.script);
const tags = computed(() => parseTags(tagField.value));
const trimmedName = computed(() => name.value.trim());
const tagBudget = computed(() =>
  t("scriptMeta.tagBudget", { count: tags.value.length, max: MAX_TAGS })
);
const canSave = computed(
  () => target.value !== null && trimmedName.value !== "" && !saving.value
);

function close(): void {
  emit("close");
}

async function save(): Promise<void> {
  if (!canSave.value || target.value === null) {
    return;
  }

  saveError.value = null;
  saving.value = true;

  // A previous command's error must not surface as this save's failure: only a
  // freshly written store error describes what just went wrong.
  const known = scriptError.value;

  try {
    const saved = await saveScriptMetadata(target.value.id, {
      name: trimmedName.value,
      description: description.value,
      tags: tags.value,
      favorite: favorite.value
    });

    if (saved !== null) {
      close();
      return;
    }

    const error = scriptError.value;
    saveError.value =
      error !== null && error !== known ? error.message : t("scriptMeta.saveError");
  } finally {
    saving.value = false;
  }
}

watch(
  () => props.open,
  async (open) => {
    if (!open) {
      return;
    }

    const script = props.script;
    name.value = script?.name ?? "";
    description.value = script?.description ?? "";
    tagField.value = script === null ? "" : formatTags(script.tags);
    favorite.value = script?.favorite ?? false;
    saving.value = false;
    saveError.value = null;

    await nextTick();
    nameInput.value?.select();
  }
);
</script>

<template>
  <ModalSurface :open="open" :title="t('scriptMeta.title')" width-class="max-w-lg" @close="close">
    <form @submit.prevent="save()">
      <header class="flex items-center gap-2.5 border-b border-border px-4 py-3">
        <Tags :size="16" :stroke-width="1.5" class="shrink-0 text-accent" />
        <div class="min-w-0 flex-1">
          <h2 class="text-[13.5px] font-medium">{{ t("scriptMeta.title") }}</h2>
          <p class="truncate text-[11px] text-text-muted">
            {{ t("scriptMeta.subtitle") }}
          </p>
        </div>
        <button
          type="button"
          class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          :aria-label="t('scriptMeta.closeAria')"
          :title="t('common.close')"
          @click="close()"
        >
          <X :size="15" :stroke-width="1.5" />
        </button>
      </header>

      <div class="space-y-2.5 px-4 py-3">
        <label class="block">
          <span
            class="mb-1 block text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase"
          >
            {{ t("scriptMeta.name") }}
          </span>
          <input
            ref="nameInput"
            v-model="name"
            type="text"
            :placeholder="t('scriptMeta.namePlaceholder')"
            :aria-label="t('scriptMeta.namePlaceholder')"
            spellcheck="false"
            class="w-full rounded-md border border-border bg-surface px-2 py-1.5 text-[12.5px] outline-none placeholder:text-text-muted"
          />
        </label>

        <label class="block">
          <span
            class="mb-1 block text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase"
          >
            {{ t("scriptMeta.description") }}
          </span>
          <textarea
            v-model="description"
            rows="2"
            :placeholder="t('scriptMeta.descriptionPlaceholder')"
            :aria-label="t('scriptMeta.description')"
            class="w-full resize-y rounded-md border border-border bg-surface px-2 py-1.5 text-[12px] leading-snug outline-none placeholder:text-text-muted"
          ></textarea>
        </label>

        <label class="block">
          <span class="mb-1 flex items-baseline gap-2">
            <span class="text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase">
              {{ t("scriptMeta.tags") }}
            </span>
            <span class="flex-1 font-mono text-[10px] text-text-muted">{{ tagBudget }}</span>
          </span>
          <input
            v-model="tagField"
            type="text"
            placeholder="java, hook, ssl"
            :aria-label="t('scriptMeta.tagsAria')"
            spellcheck="false"
            class="w-full rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-[11.5px] outline-none placeholder:text-text-muted"
          />
        </label>

        <div v-if="tags.length > 0" class="flex flex-wrap gap-1">
          <span
            v-for="tag in tags"
            :key="tag"
            class="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-text-muted"
          >
            {{ tag }}
          </span>
        </div>

        <label class="flex items-center gap-2 text-[11.5px] text-text-muted">
          <input v-model="favorite" type="checkbox" class="h-3 w-3 accent-accent" />
          <Star
            :size="12"
            :stroke-width="1.5"
            :class="favorite ? 'text-warning' : 'text-text-muted'"
          />
          {{ t("scriptMeta.pin") }}
        </label>

        <p
          v-if="saveError !== null"
          role="alert"
          class="rounded border border-border bg-destructive-surface px-2 py-1 text-[11px] text-destructive"
        >
          {{ saveError }}
        </p>

        <p
          v-if="target === null"
          class="rounded border border-border bg-warning-surface px-2 py-1 text-[11px] text-warning"
        >
          {{ t("scriptMeta.noScript") }}
        </p>
      </div>

      <footer class="flex items-center justify-end gap-1.5 border-t border-border px-4 py-2.5">
        <button
          type="button"
          class="rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          @click="close()"
        >
          {{ t("common.cancel") }}
        </button>
        <button
          type="submit"
          class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-[11.5px] font-medium text-accent-foreground transition-opacity duration-150 disabled:opacity-45"
          :disabled="!canSave"
        >
          <Loader2 v-if="saving" :size="12" :stroke-width="1.5" class="animate-spin" />
          <Save v-else :size="12" :stroke-width="1.5" />
          {{ saving ? t("common.saving") : t("scriptMeta.saveButton") }}
        </button>
      </footer>
    </form>
  </ModalSurface>
</template>
