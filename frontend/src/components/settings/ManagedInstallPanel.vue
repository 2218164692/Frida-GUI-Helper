<script setup lang="ts">
/**
 * Managed install: one explicit `toolchain_prepare`, verified by digest.
 *
 * The button stays disabled until an archive URL and its SHA-256 both exist,
 * because the backend fails closed without the digest — a click that can only
 * end in `checksum_mismatch` is not a useful button. Progress is the same
 * `runtime:progress` stream the server cache shows, folded per `jobId`.
 */

import { computed, ref } from "vue";
import { Download, Loader2, Wrench } from "@lucide/vue";
import { jobsFor } from "../../domain/runtime-progress";
import { t } from "../../stores/locale";
import {
  prepareManagedTool,
  toolchainBusy,
  toolchainJobs
} from "../../stores/toolchain";
import type { Tool } from "../../ipc/types";
import ProgressRow from "./ProgressRow.vue";

/** Only these two have a managed install. */
const PREPARE_TOOLS: readonly Tool[] = ["adb", "frida"];

const TOOL_LABELS: Record<Tool, string> = {
  adb: "adb",
  frida: "frida",
  frida_ps: "frida-ps"
};

const tool = ref<Tool>("frida");
const version = ref("");
const url = ref("");
const digest = ref("");
const notice = ref<string | null>(null);

const busy = computed(() => toolchainBusy.value);
const progress = computed(() => jobsFor(toolchainJobs.value, ["adb", "frida"], 3));
const ready = computed(
  () => url.value.trim() !== "" && digest.value.trim() !== "" && !busy.value
);

async function prepare(): Promise<void> {
  notice.value = null;

  const next = await prepareManagedTool({
    tool: tool.value,
    version: version.value.trim() === "" ? null : version.value.trim(),
    url: url.value.trim(),
    digest: digest.value.trim()
  });

  if (next !== null) {
    notice.value = t("settings.managed.prepared", { tool: TOOL_LABELS[tool.value] });
  }
}
</script>

<template>
  <section class="space-y-2">
    <div class="flex items-center gap-2">
      <Download :size="13" :stroke-width="1.5" class="shrink-0 text-accent" />
      <h3 class="text-[12.5px] font-medium">{{ t("settings.managed.heading") }}</h3>
      <span class="font-mono text-[10px] text-text-muted">{{ t("settings.managed.badge") }}</span>
    </div>

    <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
      <label class="flex flex-col gap-1">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.managed.tool") }}
        </span>
        <select
          v-model="tool"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none focus-visible:border-accent"
        >
          <option v-for="entry in PREPARE_TOOLS" :key="entry" :value="entry">
            {{ TOOL_LABELS[entry] }}
          </option>
        </select>
      </label>

      <label class="flex flex-col gap-1">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.managed.version") }}
        </span>
        <input
          v-model="version"
          type="text"
          spellcheck="false"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
          :placeholder="t('settings.managed.versionPlaceholder')"
        />
      </label>

      <label class="flex flex-col gap-1 sm:col-span-2">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.managed.archiveUrl") }}
        </span>
        <input
          v-model="url"
          type="text"
          spellcheck="false"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
          placeholder="https://mirror.example/adb-35.0.2-windows.zip"
        />
      </label>

      <label class="flex flex-col gap-1 sm:col-span-2">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.managed.digest") }}
        </span>
        <input
          v-model="digest"
          type="text"
          spellcheck="false"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
          :placeholder="t('settings.managed.digestPlaceholder')"
        />
      </label>
    </div>

    <div class="flex items-center gap-2">
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="!ready"
        :title="
          ready ? t('settings.managed.prepareReadyTitle') : t('settings.managed.prepareBlockedTitle')
        "
        @click="prepare()"
      >
        <Loader2 v-if="busy" :size="12" :stroke-width="1.5" class="animate-spin" />
        <Wrench v-else :size="12" :stroke-width="1.5" />
        {{ t("settings.managed.prepare") }}
      </button>
      <p v-if="notice !== null" class="font-mono text-[10px] text-success">{{ notice }}</p>
    </div>

    <ul v-if="progress.length > 0" class="divide-y divide-border rounded-md border border-border">
      <ProgressRow v-for="job in progress" :key="job.jobId" :job="job" />
    </ul>
  </section>
</template>
