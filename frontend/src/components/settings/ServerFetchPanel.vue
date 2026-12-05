<script setup lang="ts">
/**
 * Server cache panel: one device ABI, one verified `frida-server`, no bundle.
 *
 * v1.0.9 shipped four server binaries and asked which one to push. This panel is
 * the replacement (docs/ARCHITECTURE.md §5.3): the ABI the device actually
 * reports is the only one fetched, into `AppCache/toolchain/server/<version>/<abi>/`,
 * and a cache hit re-verifies its digest instead of downloading again.
 *
 * Three rules the form keeps:
 *
 * - **The request is composed here and nowhere else.** `server_ensure` is
 *   explicit; nothing on this screen fires on mount, on ABI change, or on blur.
 * - **A digest is optional only when the cache can prove the artifact.** The
 *   backend fails closed without one, so the hint says so before the click rather
 *   than reporting `checksum_mismatch` afterwards.
 * - **Progress is the event stream.** The rows below are the same
 *   `runtime:progress` events the terminal shows, folded per `jobId` — so a
 *   resolve, download, verify, and install are visible as they happen.
 */

import { computed, ref } from "vue";
import { Download, HardDriveDownload, Loader2, ShieldCheck } from "@lucide/vue";
import { formatBytes, jobsFor } from "../../domain/runtime-progress";
import { t } from "../../stores/locale";
import {
  ensureServerArtifact,
  toolchainArtifact,
  toolchainBusy,
  toolchainError,
  toolchainJobs
} from "../../stores/toolchain";
import { workbenchHandshake } from "../../stores/workbench";
import ConnectionSettingsPanel from "./ConnectionSettingsPanel.vue";
import ProgressRow from "./ProgressRow.vue";

/** The four ABIs the backend accepts, with the asset suffix it derives. */
const ABIS = [
  { value: "arm64-v8a", asset: "android-arm64" },
  { value: "armeabi-v7a", asset: "android-arm" },
  { value: "x86", asset: "android-x86" },
  { value: "x86_64", asset: "android-x86_64" }
] as const;

const abi = ref<string>(ABIS[0].value);
const version = ref("");
const url = ref("");
const digest = ref("");

const busy = computed(() => toolchainBusy.value);
const error = computed(() => toolchainError.value);
const artifact = computed(() => toolchainArtifact.value);
const jobs = computed(() => jobsFor(toolchainJobs.value, ["server"], 4));
const cliVersion = computed(() => workbenchHandshake.value?.info.fridaTargetVersion ?? null);
const assetHint = computed(
  () => ABIS.find((entry) => entry.value === abi.value)?.asset ?? "android-arm64"
);
const requestVersion = computed(
  () => version.value.trim() || cliVersion.value || t("settings.server.cliVersion")
);

async function fetchArtifact(): Promise<void> {
  await ensureServerArtifact({
    abi: abi.value,
    version: version.value.trim() === "" ? null : version.value.trim(),
    url: url.value.trim() === "" ? null : url.value.trim(),
    digest: digest.value.trim() === "" ? null : digest.value.trim()
  });
}
</script>

<template>
  <div class="space-y-4 px-4 py-3">
    <!-- Where the workbench connects: a USB serial, or a remote -H endpoint. -->
    <ConnectionSettingsPanel class="border-b border-border pb-4" />

    <section class="space-y-2">
      <div class="flex items-center gap-2">
        <HardDriveDownload :size="14" :stroke-width="1.5" class="shrink-0 text-accent" />
        <h3 class="text-[12.5px] font-medium">{{ t("settings.server.heading") }}</h3>
      </div>
      <p class="text-[11.5px] leading-relaxed text-text-muted">
        {{ t("settings.server.descPrefix") }}
        <code class="font-mono text-[10.5px]">getprop ro.product.cpu.abi</code>.
      </p>
    </section>

    <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
      <label class="flex flex-col gap-1">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.server.abi") }}
        </span>
        <select
          v-model="abi"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none focus-visible:border-accent"
        >
          <option v-for="entry in ABIS" :key="entry.value" :value="entry.value">
            {{ entry.value }} · {{ entry.asset }}
          </option>
        </select>
      </label>

      <label class="flex flex-col gap-1">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.server.version") }}
        </span>
        <input
          v-model="version"
          type="text"
          spellcheck="false"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
          :placeholder="cliVersion ?? t('settings.server.versionPlaceholder')"
        />
      </label>

      <label class="flex flex-col gap-1 sm:col-span-2">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.server.url") }}
        </span>
        <input
          v-model="url"
          type="text"
          spellcheck="false"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
          :placeholder="
            t('settings.server.urlPlaceholder', { version: requestVersion, asset: assetHint })
          "
        />
      </label>

      <label class="flex flex-col gap-1 sm:col-span-2">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.server.digest") }}
        </span>
        <input
          v-model="digest"
          type="text"
          spellcheck="false"
          class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
          :placeholder="t('settings.server.digestPlaceholder')"
        />
      </label>
    </div>

    <div class="flex items-center gap-2">
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
        :disabled="busy"
        :title="t('settings.server.fetchTitle')"
        @click="fetchArtifact()"
      >
        <Loader2 v-if="busy" :size="12" :stroke-width="1.5" class="animate-spin" />
        <Download v-else :size="12" :stroke-width="1.5" />
        {{ t("settings.server.fetch") }}
      </button>
      <p class="font-mono text-[10px] text-text-muted">
        {{ requestVersion }} · {{ assetHint }}
      </p>
    </div>

    <p
      v-if="error !== null"
      class="rounded-md border border-destructive bg-destructive-surface px-2.5 py-1.5 text-[11.5px] text-destructive"
    >
      {{ error.message }}
    </p>

    <section
      v-if="artifact !== null"
      class="rounded-md border border-border bg-surface px-2.5 py-2"
    >
      <div class="flex items-center gap-2">
        <ShieldCheck :size="13" :stroke-width="1.5" class="shrink-0 text-success" />
        <span class="text-[11.5px]">{{ t("settings.server.verified") }}</span>
        <span
          class="ml-auto rounded border px-1.5 py-0.5 font-mono text-[9.5px] tracking-[0.06em] uppercase"
          :class="
            artifact.fromCache
              ? 'border-success text-success'
              : 'border-accent text-accent'
          "
        >
          {{ artifact.fromCache ? t("settings.server.cacheHit") : t("settings.server.downloaded") }}
        </span>
      </div>
      <dl class="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[10.5px]">
        <dt class="text-text-muted">{{ t("settings.server.fieldVersion") }}</dt>
        <dd>{{ artifact.version }}</dd>
        <dt class="text-text-muted">{{ t("settings.server.fieldAbi") }}</dt>
        <dd>{{ artifact.abi }}</dd>
        <dt class="text-text-muted">{{ t("settings.server.fieldSize") }}</dt>
        <dd>{{ formatBytes(artifact.size) }}</dd>
        <dt class="text-text-muted">{{ t("settings.server.fieldSha256") }}</dt>
        <dd class="truncate" :title="artifact.sha256">{{ artifact.sha256 }}</dd>
        <dt class="text-text-muted">{{ t("settings.server.fieldPath") }}</dt>
        <dd class="truncate" :title="artifact.path">{{ artifact.path }}</dd>
      </dl>
    </section>

    <section v-if="jobs.length > 0" class="rounded-md border border-border">
      <p
        class="border-b border-border px-3 py-1.5 font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase"
      >
        {{ t("settings.server.progressHeading") }}
      </p>
      <ul class="divide-y divide-border">
        <ProgressRow v-for="job in jobs" :key="job.jobId" :job="job" />
      </ul>
    </section>
  </div>
</template>
