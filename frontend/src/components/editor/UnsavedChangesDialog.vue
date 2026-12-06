<script setup lang="ts">
/**
 * The three-way question asked before a dirty tab closes.
 *
 * The store owns the question (`editorPendingConfirm`), including what the two
 * answers do, because closing must work from the tab strip, the keyboard, and the
 * window itself. This file only renders it and keeps the button busy while a save
 * is in flight, so a double click cannot close the tab twice.
 *
 * "Save & continue" is the primary action and the one the overlay focuses first:
 * the destructive path is deliberately one click further away, but it is never
 * hidden — a save that keeps failing must not trap the user.
 */

import { computed, ref } from "vue";
import { Loader2, Save, Trash2 } from "@lucide/vue";
import {
  dismissEditorConfirm,
  editorPendingConfirm
} from "../../stores/editor";
import { t } from "../../stores/locale";
import ModalSurface from "../common/ModalSurface.vue";

const saving = ref(false);

const request = computed(() => editorPendingConfirm.value);
const open = computed(() => request.value !== null);
const title = computed(() => request.value?.title ?? t("editor.unsavedTitle"));
const message = computed(() => request.value?.message ?? "");

async function saveAndContinue(): Promise<void> {
  const pending = request.value;
  if (pending === null || saving.value) {
    return;
  }

  saving.value = true;
  try {
    await pending.onSave();
  } catch {
    // A save handler that throws has already reported through the alert banner.
    // The tab must survive, so the question closes and the document stays open.
  } finally {
    // The store clears the question on success; a failed save clears it too, so
    // the tab survives the attempt instead of closing with the error.
    dismissEditorConfirm();
    saving.value = false;
  }
}

function discard(): void {
  const pending = request.value;
  if (pending === null) {
    return;
  }

  pending.onDiscard();
  dismissEditorConfirm();
}

function cancel(): void {
  dismissEditorConfirm();
}
</script>

<template>
  <ModalSurface
    :open="open"
    :title="title"
    width-class="max-w-md"
    @close="cancel()"
  >
    <header class="flex items-center gap-1.5 border-b border-border px-4 py-2.5">
      <h2 class="min-w-0 flex-1 truncate text-[12.5px] font-medium text-text">{{ title }}</h2>
    </header>

    <div class="px-4 py-3">
      <p class="text-[12px] leading-relaxed text-text-muted">{{ message }}</p>
    </div>

    <footer class="flex items-center justify-end gap-1.5 border-t border-border px-4 py-2.5">
      <button
        type="button"
        class="rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:opacity-45"
        :disabled="saving"
        @click="cancel()"
      >
        {{ t("editor.cancel") }}
      </button>

      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] text-destructive transition-colors duration-150 hover:bg-destructive-surface disabled:opacity-45"
        :disabled="saving"
        @click="discard()"
      >
        <Trash2 :size="12" :stroke-width="1.5" />
        {{ t("editor.discardChanges") }}
      </button>

      <button
        type="button"
        data-autofocus
        class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1 text-[11.5px] font-medium text-accent-foreground transition-opacity duration-150 disabled:opacity-45"
        :disabled="saving"
        @click="saveAndContinue()"
      >
        <Loader2 v-if="saving" :size="12" :stroke-width="1.5" class="animate-spin" />
        <Save v-else :size="12" :stroke-width="1.5" />
        {{ t("editor.saveAndContinue") }}
      </button>
    </footer>
  </ModalSurface>
</template>
