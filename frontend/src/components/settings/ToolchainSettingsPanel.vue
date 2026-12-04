<script setup lang="ts">
/**
 * Toolchain tab: the resolution snapshot, one explicit managed install, and the
 * download sources the resolver reads.
 *
 * Composed rather than monolithic: a snapshot with its rejected candidates and a
 * digest-verified install are each a screenful, so they are their own components
 * and this file owns only the third block — the `Settings` document fields —
 * plus the one error line all three share.
 *
 * The mirror, proxy, and managed directory go through `updateSettings`, which
 * refuses a value that cannot be a URL *before* anything is written; when the
 * backend still refuses one (an unusable proxy), the document is re-read and the
 * fields show what survived rather than what was typed.
 */

import { computed, ref, watch } from "vue";
import { FolderCog } from "@lucide/vue";
import { t } from "../../stores/locale";
import { toolchainError } from "../../stores/toolchain";
import { updateSettings, workspaceSettings } from "../../stores/workspace";
import ManagedInstallPanel from "./ManagedInstallPanel.vue";
import ToolchainSnapshotPanel from "./ToolchainSnapshotPanel.vue";

const managedDir = ref("");
const mirrorBaseUrl = ref("");
const proxyUrl = ref("");
const seeded = ref(false);
const saving = ref(false);
const notice = ref<{ tone: "ok" | "error"; text: string } | null>(null);

const error = computed(() => toolchainError.value);

// A draft starts from the persisted document, once: a later write must not
// overwrite what the user is typing.
watch(
  workspaceSettings,
  (document) => {
    if (document === null || seeded.value) {
      return;
    }

    managedDir.value = document.managedDir;
    mirrorBaseUrl.value = document.mirrorBaseUrl;
    proxyUrl.value = document.proxyUrl;
    seeded.value = true;
  },
  { immediate: true }
);

async function saveConfig(): Promise<void> {
  saving.value = true;

  try {
    const outcome = await updateSettings({
      managedDir: managedDir.value,
      mirrorBaseUrl: mirrorBaseUrl.value,
      proxyUrl: proxyUrl.value
    });

    if (outcome.status === "saved") {
      // The backend normalises: a blank mirror becomes the official releases URL,
      // paths are trimmed. Show what was stored, not what was typed.
      managedDir.value = outcome.settings.managedDir;
      mirrorBaseUrl.value = outcome.settings.mirrorBaseUrl;
      proxyUrl.value = outcome.settings.proxyUrl;
      notice.value = { tone: "ok", text: t("settings.toolchain.saved") };
      return;
    }

    notice.value = { tone: "error", text: outcome.error.message };

    if (outcome.status === "failed") {
      // The backend rolled the value back; show what survived, not what was typed.
      const persisted = workspaceSettings.value;
      managedDir.value = persisted?.managedDir ?? "";
      mirrorBaseUrl.value = persisted?.mirrorBaseUrl ?? "";
      proxyUrl.value = persisted?.proxyUrl ?? "";
    }
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <div class="space-y-4 px-4 py-3">
    <ToolchainSnapshotPanel />

    <p
      v-if="error !== null"
      class="rounded-md border border-destructive bg-destructive-surface px-2.5 py-1.5 text-[11.5px] text-destructive"
    >
      {{ error.message }}
    </p>

    <ManagedInstallPanel />

    <!-- Mirror, proxy, managed directory -->
    <section class="space-y-2 border-t border-border pt-3">
      <div class="flex items-center gap-2">
        <FolderCog :size="13" :stroke-width="1.5" class="shrink-0 text-accent" />
        <h3 class="text-[12.5px] font-medium">{{ t("settings.toolchain.sources") }}</h3>
        <span class="font-mono text-[10px] text-text-muted">settings.json</span>
      </div>

      <div class="space-y-2.5">
        <label class="flex flex-col gap-1">
          <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            {{ t("settings.toolchain.mirrorLabel") }}
          </span>
          <input
            v-model="mirrorBaseUrl"
            type="text"
            spellcheck="false"
            class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
            :placeholder="t('settings.toolchain.mirrorPlaceholder')"
          />
        </label>

        <label class="flex flex-col gap-1">
          <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            {{ t("settings.toolchain.proxyLabel") }}
          </span>
          <input
            v-model="proxyUrl"
            type="text"
            spellcheck="false"
            class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
            placeholder="http://127.0.0.1:7890"
          />
        </label>

        <label class="flex flex-col gap-1">
          <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            {{ t("settings.toolchain.managedDirLabel") }}
          </span>
          <input
            v-model="managedDir"
            type="text"
            spellcheck="false"
            class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
            :placeholder="t('settings.toolchain.managedDirPlaceholder')"
          />
        </label>
      </div>

      <div class="flex items-center gap-2">
        <button
          type="button"
          class="rounded-md border border-border px-2.5 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
          :disabled="saving"
          :title="t('settings.toolchain.saveTitle')"
          @click="saveConfig()"
        >
          {{ t("settings.toolchain.save") }}
        </button>
        <p
          v-if="notice !== null"
          class="font-mono text-[10px]"
          :class="notice.tone === 'ok' ? 'text-success' : 'text-destructive'"
        >
          {{ notice.text }}
        </p>
      </div>

      <p class="text-[10.5px] leading-relaxed text-text-muted">
        {{ t("settings.toolchain.offlineHint") }}
      </p>
    </section>
  </div>
</template>
