<script setup lang="ts">
/**
 * Settings dialog: six tabs over the configuration that is not about the script
 * — the shell's own preferences, the toolchain, the server cache (with the USB or
 * remote connection that reaches it), the built-in MCP endpoint, diagnostics, and
 * the About tab with the software update.
 *
 * The tabs are a catalog (`domain/settings-tabs.ts`) and the selection is window
 * state in the workbench store, so a recovery action can open the dialog on the
 * tab its failure is about. This file owns layout and the General/Diagnostics
 * bodies; the two download panels are their own components, because a toolchain
 * snapshot with its probe attempts and a verified single-ABI server artifact are
 * each a screenful.
 *
 * Two rules matter here:
 *
 * - **Every write is explicit.** No field saves on blur: the pre-inject gate and
 *   the theme apply immediately (they are one click), while the toolchain panel
 *   has its own Save and its own Prepare, and the bundle export has its own
 *   destination.
 * - **The export reports what it redacted.** The count is the reason to trust the
 *   archive, so it is shown beside the file size instead of a bare "done".
 */

import { computed, watch, type Component } from "vue";
import {
  Download,
  FileArchive,
  Globe,
  Info,
  Loader2,
  Monitor,
  Moon,
  Plug,
  ScrollText,
  Settings,
  ShieldCheck,
  Sun,
  X
} from "@lucide/vue";
import { formatBytes } from "../../domain/runtime-progress";
import { SETTINGS_TABS, type SettingsTabId } from "../../domain/settings-tabs";
import {
  bundleBusy,
  bundleDestination,
  bundleError,
  bundleOutcome,
  clearBundleOutcome,
  exportBundle,
  setBundleDestination
} from "../../stores/diagnostics";
import { localeMode, setLocale, t, type LocaleMode, type MessageKey } from "../../stores/locale";
import { preflightAutoBeforeInject } from "../../stores/preflight";
import { themeMode } from "../../stores/theme";
import { setAutoPreflight, setThemeMode } from "../../stores/workspace";
import {
  selectSettingsTab,
  workbenchHandshake,
  workbenchSettingsTab
} from "../../stores/workbench";
import type { Theme } from "../../ipc/types";
import ModalSurface from "../common/ModalSurface.vue";
import AboutSettingsPanel from "./AboutSettingsPanel.vue";
import LoggingSettingsSection from "./LoggingSettingsSection.vue";
import McpSettingsPanel from "./McpSettingsPanel.vue";
import ServerFetchPanel from "./ServerFetchPanel.vue";
import ToolchainSettingsPanel from "./ToolchainSettingsPanel.vue";

const props = defineProps<{ open: boolean }>();

const emit = defineEmits<{ close: [] }>();

interface ThemeChoice {
  id: Theme;
  labelKey: MessageKey;
  icon: Component;
}

const THEMES: readonly ThemeChoice[] = [
  { id: "dark", labelKey: "theme.dark", icon: Moon },
  { id: "light", labelKey: "theme.light", icon: Sun },
  { id: "system", labelKey: "theme.system", icon: Monitor }
];

interface LocaleChoice {
  id: LocaleMode;
  labelKey: MessageKey;
  icon: Component;
}

const LOCALES: readonly LocaleChoice[] = [
  { id: "system", labelKey: "locale.system", icon: Monitor },
  { id: "zh-CN", labelKey: "locale.zh-CN", icon: Globe },
  { id: "en", labelKey: "locale.en", icon: Globe }
];

const TAB_ICONS: Record<SettingsTabId, Component> = {
  general: Settings,
  toolchain: ScrollText,
  server: Download,
  mcp: Plug,
  diagnostics: FileArchive,
  about: Info
};

const TAB_LABEL_KEYS: Record<SettingsTabId, MessageKey> = {
  general: "settings.tab.general",
  toolchain: "settings.tab.toolchain",
  server: "settings.tab.server",
  mcp: "settings.tab.mcp",
  diagnostics: "settings.tab.diagnostics",
  about: "settings.tab.about"
};

const TAB_SUMMARY_KEYS: Record<SettingsTabId, MessageKey> = {
  general: "settings.tab.general.summary",
  toolchain: "settings.tab.toolchain.summary",
  server: "settings.tab.server.summary",
  mcp: "settings.tab.mcp.summary",
  diagnostics: "settings.tab.diagnostics.summary",
  about: "settings.tab.about.summary"
};

const tab = computed(() => workbenchSettingsTab.value);
const busy = computed(() => bundleBusy.value);
const destination = computed(() => bundleDestination.value);
const outcome = computed(() => bundleOutcome.value);
const error = computed(() => bundleError.value);
const autoGate = computed(() => preflightAutoBeforeInject.value);
const theme = computed(() => themeMode.value);
const locale = computed(() => localeMode.value);
const appVersion = computed(() => workbenchHandshake.value?.info.version ?? "2.0");
const canExport = computed(() => !busy.value && destination.value.trim() !== "");

function close(): void {
  emit("close");
}

function onTheme(id: Theme): void {
  setThemeMode(id);
}

function onLocale(id: LocaleMode): void {
  setLocale(id);
}

function onAutoGate(event: Event): void {
  setAutoPreflight((event.target as HTMLInputElement).checked);
}

function onDestination(event: Event): void {
  setBundleDestination((event.target as HTMLInputElement).value);
}

async function writeBundle(): Promise<void> {
  await exportBundle();
}

// A reopened dialog starts from no archive row: the last export is a fact about a
// file that may since have been moved, and the destination is what matters.
watch(
  () => props.open,
  (open) => {
    if (open) {
      clearBundleOutcome();
    }
  }
);
</script>

<template>
  <ModalSurface :open="open" :title="t('settings.title')" width-class="max-w-3xl" @close="close">
    <header class="flex items-center gap-2.5 border-b border-border px-4 py-3">
      <Settings :size="17" :stroke-width="1.5" class="shrink-0 text-accent" />
      <div class="min-w-0 flex-1">
        <h2 class="text-[13.5px] font-medium">{{ t("settings.title") }}</h2>
        <p class="truncate font-mono text-[10.5px] text-text-muted">
          {{ t("settings.subtitle") }}
        </p>
      </div>
      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :aria-label="t('settings.closeAria')"
        :title="t('common.close')"
        @click="close()"
      >
        <X :size="15" :stroke-width="1.5" />
      </button>
    </header>

    <nav
      class="flex items-center gap-1 border-b border-border px-2 py-1.5"
      role="tablist"
      :aria-label="t('settings.sectionsAria')"
    >
      <button
        v-for="entry in SETTINGS_TABS"
        :key="entry.id"
        type="button"
        role="tab"
        :aria-selected="entry.id === tab"
        :title="t(TAB_SUMMARY_KEYS[entry.id])"
        class="flex items-center gap-1.5 rounded-md px-2 py-1 text-[11.5px] transition-colors duration-150"
        :class="
          entry.id === tab
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:bg-surface hover:text-text'
        "
        @click="selectSettingsTab(entry.id)"
      >
        <component :is="TAB_ICONS[entry.id]" :size="12" :stroke-width="1.5" />
        {{ t(TAB_LABEL_KEYS[entry.id]) }}
      </button>
      <span class="ml-auto pr-1 font-mono text-[9.5px] text-text-muted">settings.json</span>
    </nav>

    <div class="max-h-[66vh] overflow-y-auto">
      <!-- General -->
      <div v-if="tab === 'general'" class="space-y-4 px-4 py-3">
        <section class="space-y-2">
          <h3 class="text-[12.5px] font-medium">{{ t("settings.language") }}</h3>
          <div class="flex items-center gap-1.5">
            <button
              v-for="choice in LOCALES"
              :key="choice.id"
              type="button"
              class="flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11.5px] transition-colors duration-150"
              :class="
                choice.id === locale
                  ? 'border-accent bg-accent-surface text-accent'
                  : 'border-border text-text-muted hover:bg-surface hover:text-text'
              "
              :aria-pressed="choice.id === locale"
              @click="onLocale(choice.id)"
            >
              <component :is="choice.icon" :size="12" :stroke-width="1.5" />
              {{ t(choice.labelKey) }}
            </button>
          </div>
          <p class="text-[11.5px] leading-relaxed text-text-muted">
            {{ t("settings.languageHint") }}
          </p>
        </section>

        <section class="space-y-2 border-t border-border pt-3">
          <h3 class="text-[12.5px] font-medium">{{ t("settings.theme") }}</h3>
          <div class="flex items-center gap-1.5">
            <button
              v-for="choice in THEMES"
              :key="choice.id"
              type="button"
              class="flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11.5px] transition-colors duration-150"
              :class="
                choice.id === theme
                  ? 'border-accent bg-accent-surface text-accent'
                  : 'border-border text-text-muted hover:bg-surface hover:text-text'
              "
              :aria-pressed="choice.id === theme"
              @click="onTheme(choice.id)"
            >
              <component :is="choice.icon" :size="12" :stroke-width="1.5" />
              {{ t(choice.labelKey) }}
            </button>
          </div>
          <p class="text-[11.5px] leading-relaxed text-text-muted">
            {{ t("settings.themeHint") }}
          </p>
        </section>

        <LoggingSettingsSection />
        <section class="space-y-2 border-t border-border pt-3">
          <h3 class="text-[12.5px] font-medium">{{ t("settings.injection") }}</h3>
          <label class="flex items-start gap-2 text-[11.5px]">
            <input
              type="checkbox"
              class="mt-0.5 h-3.5 w-3.5"
              :checked="autoGate"
              @change="onAutoGate"
            />
            <span>
              {{ t("settings.autoPreflightLabel") }}
              <span class="block text-text-muted">
                {{ t("settings.autoPreflightHint") }}
              </span>
            </span>
          </label>
        </section>

        <section class="space-y-1 border-t border-border pt-3">
          <h3 class="text-[12.5px] font-medium">{{ t("settings.storage") }}</h3>
          <p class="text-[11.5px] leading-relaxed text-text-muted">
            {{ t("settings.storageHintPrefix") }}
            <code class="font-mono text-[10.5px]">settings.json</code>
            {{ t("settings.storageHintSuffix") }}
          </p>
        </section>
      </div>

      <ToolchainSettingsPanel v-else-if="tab === 'toolchain'" />
      <ServerFetchPanel v-else-if="tab === 'server'" />
      <McpSettingsPanel v-else-if="tab === 'mcp'" />

      <!-- Diagnostics -->
      <div v-else-if="tab === 'diagnostics'" class="space-y-4 px-4 py-3">
        <section class="space-y-2">
          <div class="flex items-center gap-2">
            <ShieldCheck :size="13" :stroke-width="1.5" class="shrink-0 text-success" />
            <h3 class="text-[12.5px] font-medium">{{ t("settings.diagnostics.heading") }}</h3>
          </div>
          <p class="text-[11.5px] leading-relaxed text-text-muted">
            {{ t("settings.diagnostics.desc") }}
          </p>
        </section>

        <label class="flex flex-col gap-1">
          <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            {{ t("settings.diagnostics.destLabel") }}
          </span>
          <input
            :value="destination"
            data-autofocus
            type="text"
            spellcheck="false"
            class="h-7 rounded-md border border-border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
            placeholder="D:\diagnostics\frida-bundle.zip"
            @input="onDestination"
          />
          <span class="font-mono text-[9.5px] text-text-muted">
            {{ t("settings.diagnostics.destHint") }}
          </span>
        </label>

        <div class="flex items-center gap-2">
          <button
            type="button"
            class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
            :disabled="!canExport"
            :title="
              canExport
                ? t('settings.diagnostics.exportReadyTitle')
                : t('settings.diagnostics.exportBlockedTitle')
            "
            @click="writeBundle()"
          >
            <Loader2 v-if="busy" :size="12" :stroke-width="1.5" class="animate-spin" />
            <FileArchive v-else :size="12" :stroke-width="1.5" />
            {{ t("settings.diagnostics.export") }}
          </button>
          <p class="font-mono text-[10px] text-text-muted">diagnostics_bundle</p>
        </div>

        <p
          v-if="error !== null"
          class="rounded-md border border-destructive bg-destructive-surface px-2.5 py-1.5 text-[11.5px] text-destructive"
        >
          {{ error.message }}
        </p>

        <section
          v-if="outcome !== null"
          class="rounded-md border border-border bg-surface px-2.5 py-2"
        >
          <div class="flex items-baseline gap-2">
            <span class="text-[11.5px]">{{ t("settings.diagnostics.written") }}</span>
            <span class="font-mono text-[10.5px] text-success">
              {{ t("settings.diagnostics.redactions", { count: outcome.redactions }) }}
            </span>
            <span class="ml-auto font-mono text-[10px] text-text-muted">
              {{ formatBytes(outcome.sizeBytes) }}
            </span>
          </div>
          <p class="mt-1 truncate font-mono text-[10px] text-text-muted" :title="outcome.path">
            {{ outcome.path }}
          </p>
        </section>
      </div>

      <AboutSettingsPanel v-else-if="tab === 'about'" />
    </div>

    <footer
      class="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border px-4 py-2 font-mono text-[10px] text-text-muted"
    >
      <span>{{ t("settings.footer") }}</span>
      <span class="ml-auto">frida-gui-helper {{ appVersion }}</span>
    </footer>
  </ModalSurface>
</template>
