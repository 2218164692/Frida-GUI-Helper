<script setup lang="ts">
/**
 * Local script library: open a saved script into the editor, save the current
 * document, or delete one.
 *
 * The list is the library; the editor document is the single copy of the source,
 * so opening a script and then saving it updates the same record.
 */

import { onMounted } from "vue";
import { Loader2, RefreshCw, Save, Trash2 } from "@lucide/vue";
import { editorScriptId } from "../../stores/editor";
import {
  deleteScript,
  openScript,
  refreshScripts,
  saveCurrentScript,
  scriptBusy,
  scriptError,
  scriptListState
} from "../../stores/scripts";
import { recordNote } from "../../stores/workbench";
import type { LocalScript } from "../../ipc/types";

function open(script: LocalScript): void {
  if (openScript(script.id) !== null) {
    recordNote(`script loaded · ${script.name}`, "info", "script");
  }
}

async function save(): Promise<void> {
  const saved = await saveCurrentScript();
  if (saved !== null) {
    recordNote(`script saved · ${saved.name}`, "info", "script");
  }
}

async function remove(script: LocalScript): Promise<void> {
  const removed = await deleteScript(script.id);
  recordNote(
    removed ? `script deleted · ${script.name}` : "the script could not be deleted",
    removed ? "info" : "error",
    "script"
  );
}

onMounted(() => {
  void refreshScripts();
});
</script>

<template>
  <div class="px-1.5 pb-2">
    <div class="mb-1 flex items-center gap-1">
      <button
        type="button"
        class="flex min-w-0 flex-1 items-center justify-center gap-1.5 rounded border border-border px-1.5 py-1 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="scriptBusy"
        title="Save the editor document as a local script"
        @click="save()"
      >
        <Loader2 v-if="scriptBusy" :size="11" :stroke-width="1.5" class="animate-spin" />
        <Save v-else :size="11" :stroke-width="1.5" />
        Save current
      </button>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        title="Refresh local scripts"
        aria-label="Refresh local scripts"
        @click="refreshScripts()"
      >
        <RefreshCw :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <p
      v-if="scriptError !== null"
      class="mb-1 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10.5px] text-destructive"
    >
      {{ scriptError.message }}
    </p>

    <p v-if="scriptListState.length === 0" class="px-1 py-2 text-[11.5px] text-text-muted">
      No local scripts yet. Save the editor document to keep it here.
    </p>

    <ul v-else class="space-y-0.5">
      <li
        v-for="script in scriptListState"
        :key="script.id"
        class="group flex items-center gap-1 rounded px-1 py-1 transition-colors duration-150 hover:bg-surface"
        :class="script.id === editorScriptId ? 'bg-surface-raised' : ''"
      >
        <button
          type="button"
          class="min-w-0 flex-1 text-left"
          :title="`Open ${script.name}`"
          @click="open(script)"
        >
          <span class="block truncate text-[12px]">{{ script.name }}</span>
          <span class="block truncate font-mono text-[10px] text-text-muted">
            {{ script.tags.length === 0 ? script.origin : script.tags.join(" · ") }}
          </span>
        </button>
        <button
          type="button"
          class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100 hover:bg-destructive-surface hover:text-destructive focus-visible:opacity-100"
          title="Delete this script"
          aria-label="Delete script"
          @click="remove(script)"
        >
          <Trash2 :size="12" :stroke-width="1.5" />
        </button>
      </li>
    </ul>
  </div>
</template>
