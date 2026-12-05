<script setup lang="ts">
/**
 * About panel: the build's identity, the software update, and the project links.
 *
 * The three regions are deliberately separate:
 *
 * - **Identity** is read from the handshake (`get_app_info`), so the version on
 *   screen is the version the binary reports — never a constant in the bundle.
 * - **Update** delegates everything to `stores/updater.ts`: the check, the
 *   verified install, and the progress rows. Nothing here composes a request, so a
 *   button cannot install a release the user was not shown.
 * - **Links** call `openProjectUrl`, never `<a target="_blank">`: a Tauri webview
 *   that navigates itself away from the workbench is a security problem, so the
 *   backend's two-origin allowlist decides what may open.
 *
 * Release notes are Markdown from a third party, so they render as plain,
 * pre-wrapped text. Nothing here uses `v-html`.
 */

import { computed } from "vue";
import {
  Bug,
  Download,
  ExternalLink,
  FolderGit2,
  Loader2,
  Package,
  RefreshCw,
  ShieldCheck
} from "@lucide/vue";
import { formatBytes } from "../../domain/runtime-progress";
import { t } from "../../stores/locale";
import {
  checkForUpdates,
  installUpdate,
  openProjectUrl,
  updaterChecking,
  updaterCheckResult,
  updaterError,
  updaterInstallOutcome,
  updaterInstalling,
  updaterJobs
} from "../../stores/updater";
import { workbenchHandshake } from "../../stores/workbench";
import ProgressRow from "./ProgressRow.vue";

const REPOSITORY_URL = "https://github.com/2218164692/Frida-GUI-Helper";
const RELEASES_URL = `${REPOSITORY_URL}/releases`;
const ISSUES_URL = `${REPOSITORY_URL}/issues`;

const info = computed(() => workbenchHandshake.value?.info ?? null);
const version = computed(() => info.value?.version ?? "—");
const fridaVersion = computed(() => info.value?.fridaTargetVersion ?? "—");
const platform = computed(() => info.value?.platform ?? "—");
const arch = computed(() => info.value?.arch ?? "—");

const checking = computed(() => updaterChecking.value);
const installing = computed(() => updaterInstalling.value);
const result = computed(() => updaterCheckResult.value);
const outcome = computed(() => updaterInstallOutcome.value);
const error = computed(() => updaterError.value);
const jobs = computed(() => updaterJobs.value);

const notes = computed(() => result.value?.notes.trim() ?? "");
const installerLabel = computed(() => {
  const release = result.value;
  if (release === null) {
    return "";
  }

  return t("settings.about.installer", {
    name: release.installerName,
    size: formatBytes(release.installerSize)
  });
});
const shortSha = computed(() => outcome.value?.sha256.slice(0, 16) ?? "");

async function check(): Promise<void> {
  await checkForUpdates();
}

async function install(): Promise<void> {
  await installUpdate();
}

async function open(url: string): Promise<void> {
  await openProjectUrl(url);
}
</script>

<template>
  <div class="space-y-4 px-4 py-3">
    <section class="flex items-start gap-3">
      <img
        src="/favicon.png"
        alt=""
        class="h-10 w-10 shrink-0 rounded-xl border border-border"
      />
      <div class="min-w-0 flex-1 space-y-0.5">
        <p class="text-[13px] font-medium">Frida GUI Helper</p>
        <p class="font-mono text-[10.5px] text-text-muted">
          v{{ version }} · {{ t("settings.about.fridaTarget") }} v{{ fridaVersion }}
        </p>
        <p class="font-mono text-[10.5px] text-text-muted">
          {{ t("settings.about.platform") }} {{ platform }} · {{ arch }}
        </p>
        <p class="font-mono text-[9.5px] tracking-[0.06em] text-text-muted uppercase">
          {{ t("settings.about.license") }}
        </p>
      </div>
    </section>

    <section class="space-y-2 border-t border-border pt-3">
      <div class="flex items-center gap-2">
        <Download :size="13" :stroke-width="1.5" class="shrink-0 text-accent" />
        <h3 class="text-[12.5px] font-medium">{{ t("settings.about.updateHeading") }}</h3>
      </div>
      <p class="text-[11.5px] leading-relaxed text-text-muted">
        {{ t("settings.about.updateDesc") }}
      </p>

      <div class="flex flex-wrap items-center gap-2">
        <button
          type="button"
          class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
          :disabled="checking || installing"
          @click="check()"
        >
          <Loader2 v-if="checking" :size="12" :stroke-width="1.5" class="animate-spin" />
          <RefreshCw v-else :size="12" :stroke-width="1.5" />
          {{ checking ? t("settings.about.checking") : t("settings.about.check") }}
        </button>
        <span class="font-mono text-[10px] text-text-muted">v{{ version }}</span>
      </div>

      <p
        v-if="error !== null"
        class="rounded-md border border-destructive bg-destructive-surface px-2.5 py-1.5 text-[11.5px] text-destructive"
      >
        {{ error.message }}
      </p>

      <p
        v-if="result !== null && !result.updateAvailable"
        class="inline-flex items-center gap-1.5 rounded-md border border-border bg-success-surface px-2 py-1 font-mono text-[10.5px] text-success"
      >
        <ShieldCheck :size="12" :stroke-width="1.5" />
        {{ t("settings.about.upToDate", { version: result.latestVersion }) }}
      </p>

      <section
        v-if="result !== null && result.updateAvailable"
        class="space-y-2 rounded-md border border-border bg-surface px-2.5 py-2"
      >
        <div class="flex flex-wrap items-baseline gap-x-2">
          <span
            class="rounded border border-accent px-1.5 py-0.5 font-mono text-[9.5px] tracking-[0.06em] text-accent uppercase"
          >
            {{ t("settings.about.available", { version: result.latestVersion }) }}
          </span>
          <span class="min-w-0 flex-1 truncate text-[11.5px]" :title="result.releaseName">
            {{ result.releaseName }}
          </span>
        </div>
        <p class="font-mono text-[10px] text-text-muted">
          {{ t("settings.about.currentVersion", { version: result.currentVersion }) }} ·
          {{ t("settings.about.published", { time: result.publishedAt }) }}
        </p>
        <p class="truncate font-mono text-[10px] text-text-muted" :title="installerLabel">
          {{ installerLabel }}
        </p>

        <div v-if="notes !== ''" class="space-y-1">
          <p class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            {{ t("settings.about.notesHeading") }}
          </p>
          <pre
            class="max-h-40 overflow-y-auto rounded-md border border-border bg-code-background px-2 py-1.5 font-mono text-[10px] whitespace-pre-wrap text-text-muted"
            >{{ notes }}</pre
          >
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
            :disabled="installing"
            @click="install()"
          >
            <Loader2 v-if="installing" :size="12" :stroke-width="1.5" class="animate-spin" />
            <Download v-else :size="12" :stroke-width="1.5" />
            {{
              installing ? t("settings.about.installing") : t("settings.about.downloadAndInstall")
            }}
          </button>
          <button
            type="button"
            class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
            @click="open(result.releaseUrl)"
          >
            <ExternalLink :size="12" :stroke-width="1.5" />
            {{ t("settings.about.openRelease") }}
          </button>
        </div>
      </section>

      <section v-if="jobs.length > 0" class="rounded-md border border-border">
        <p
          class="border-b border-border px-3 py-1.5 font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase"
        >
          {{ t("settings.about.progressHeading") }}
        </p>
        <ul class="divide-y divide-border">
          <ProgressRow v-for="job in jobs" :key="job.jobId" :job="job" />
        </ul>
      </section>

      <section
        v-if="outcome !== null"
        class="space-y-1 rounded-md border border-border bg-surface px-2.5 py-2"
      >
        <div class="flex items-center gap-1.5">
          <ShieldCheck :size="12" :stroke-width="1.5" class="shrink-0 text-success" />
          <span class="text-[11.5px]">
            {{
              outcome.launched
                ? t("settings.about.installedLaunched", { sha256: shortSha })
                : t("settings.about.installedManual", { sha256: shortSha })
            }}
          </span>
        </div>
        <p class="text-[11px] leading-relaxed text-text-muted">
          {{ t("settings.about.manualHint") }}
        </p>
        <div class="flex flex-wrap items-center gap-2">
          <span
            class="min-w-0 flex-1 truncate font-mono text-[10px] text-text-muted"
            :title="outcome.installerPath"
          >
            {{ outcome.installerPath }}
          </span>
          <button
            type="button"
            class="flex items-center gap-1.5 rounded-md border border-border px-2 py-0.5 text-[11px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
            @click="open(outcome.releaseUrl)"
          >
            <ExternalLink :size="11" :stroke-width="1.5" />
            {{ t("settings.about.openRelease") }}
          </button>
        </div>
      </section>
    </section>

    <section class="space-y-2 border-t border-border pt-3">
      <h3 class="text-[12.5px] font-medium">{{ t("settings.about.communityHeading") }}</h3>
      <p class="text-[11.5px] leading-relaxed text-text-muted">
        {{ t("settings.about.communityDesc") }}
      </p>
      <div class="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          @click="open(REPOSITORY_URL)"
        >
          <FolderGit2 :size="12" :stroke-width="1.5" />
          {{ t("settings.about.githubRepo") }}
        </button>
        <button
          type="button"
          class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          @click="open(RELEASES_URL)"
        >
          <Package :size="12" :stroke-width="1.5" />
          {{ t("settings.about.githubReleases") }}
        </button>
        <button
          type="button"
          class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          @click="open(ISSUES_URL)"
        >
          <Bug :size="12" :stroke-width="1.5" />
          {{ t("settings.about.githubIssues") }}
        </button>
      </div>
    </section>
  </div>
</template>
