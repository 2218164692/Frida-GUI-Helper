<script setup lang="ts">
/**
 * Settings dialog: four tabs over the two halves of configuration that are not
 * about the script — the shell's own preferences, and the toolchain.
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
  Loader2,
  Monitor,
  Moon,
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
import ServerFetchPanel from "./ServerFetchPanel.vue";
import ToolchainSettingsPanel from "./ToolchainSettingsPanel.vue";

const props = defineProps<{ open: boolean }>();

const emit = defineEmits<{ close: [] }>();

interface ThemeChoice {
  id: Theme;
  label: string;
  icon: Component;
}

const THEMES: readonly ThemeChoice[] = [
  { id: "dark", label: "Dark", icon: Moon },
  { id: "light", label: "Light", icon: Sun },
  { id: "system", label: "System", icon: Monitor }
];

const TAB_ICONS: Record<SettingsTabId, Component> = {
  general: Settings,
  toolchain: ScrollText,
  server: Download,
  diagnostics: FileArchive
};

const tab = computed(() => workbenchSettingsTab.value);
const busy = computed(() => bundleBusy.value);
const destination = computed(() => bundleDestination.value);
const outcome = computed(() => bundleOutcome.value);
const error = computed(() => bundleError.value);
const autoGate = computed(() => preflightAutoBeforeInject.value);
const theme = computed(() => themeMode.value);
const appVersion = computed(() => workbenchHandshake.value?.info.version ?? "2.0");
const canExport = computed(() => !busy.value && destination.value.trim() !== "");

function close(): void {
  emit("close");
}

function onTheme(id: Theme): void {
  setThemeMode(id);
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
  <ModalSurface :open="open" title="Settings" width-class="max-w-3xl" @close="close">
    <header class="flex items-center gap-2.5 border-b border-border px-4 py-3">
      <Settings :size="17" :stroke-width="1.5" class="shrink-0 text-accent" />
      <div class="min-w-0 flex-1">
        <h2 class="text-[13.5px] font-medium">Settings</h2>
        <p class="truncate font-mono text-[10.5px] text-text-muted">
          preferences · toolchain · server cache · diagnostics
        </p>
      </div>
      <button
        type="button"
        class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        aria-label="Close settings"
        title="Close"
        @click="close()"
      >
        <X :size="15" :stroke-width="1.5" />
      </button>
    </header>

    <nav
      class="flex items-center gap-1 border-b border-border px-2 py-1.5"
      role="tablist"
      aria-label="Settings sections"
    >
      <button
        v-for="entry in SETTINGS_TABS"
        :key="entry.id"
        type="button"
        role="tab"
        :aria-selected="entry.id === tab"
        :title="entry.summary"
        class="flex items-center gap-1.5 rounded-md px-2 py-1 text-[11.5px] transition-colors duration-150"
        :class="
          entry.id === tab
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:bg-surface hover:text-text'
        "
        @click="selectSettingsTab(entry.id)"
      >
        <component :is="TAB_ICONS[entry.id]" :size="12" :stroke-width="1.5" />
        {{ entry.label }}
      </button>
      <span class="ml-auto pr-1 font-mono text-[9.5px] text-text-muted">settings.json</span>
    </nav>

    <div class="max-h-[66vh] overflow-y-auto">
      <!-- General -->
      <div v-if="tab === 'general'" class="space-y-4 px-4 py-3">
        <section class="space-y-2">
          <h3 class="text-[12.5px] font-medium">Theme</h3>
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
              {{ choice.label }}
            </button>
          </div>
          <p class="text-[11.5px] leading-relaxed text-text-muted">
            Dark is the default. Every surface reads from the same tokens, so the switch
            repaints without a reload.
          </p>
        </section>

        <section class="space-y-2 border-t border-border pt-3">
          <h3 class="text-[12.5px] font-medium">Injection</h3>
          <label class="flex items-start gap-2 text-[11.5px]">
            <input
              type="checkbox"
              class="mt-0.5 h-3.5 w-3.5"
              :checked="autoGate"
              @change="onAutoGate"
            />
            <span>
              Run the seven pre-flight checks before every injection
              <span class="block text-text-muted">
                Off by default, so Inject stays one click. The checks run in the pre-flight
                dialog either way.
              </span>
            </span>
          </label>
        </section>

        <section class="space-y-1 border-t border-border pt-3">
          <h3 class="text-[12.5px] font-medium">Storage</h3>
          <p class="text-[11.5px] leading-relaxed text-text-muted">
            Preferences are written to one file, <code class="font-mono text-[10.5px]">settings.json</code>,
            through one serialised write. A value the backend refuses is rolled back there and
            the dialog shows the value that survived.
          </p>
        </section>
      </div>

      <ToolchainSettingsPanel v-else-if="tab === 'toolchain'" />
      <ServerFetchPanel v-else-if="tab === 'server'" />

      <!-- Diagnostics -->
      <div v-else class="space-y-4 px-4 py-3">
        <section class="space-y-2">
          <div class="flex items-center gap-2">
            <ShieldCheck :size="13" :stroke-width="1.5" class="shrink-0 text-success" />
            <h3 class="text-[12.5px] font-medium">Redacted support bundle</h3>
          </div>
          <p class="text-[11.5px] leading-relaxed text-text-muted">
            One archive with the application log ring, the toolchain snapshot, the build
            version, and the device facts this host knows. Serials, usernames, home paths, temp
            paths, and registered tokens are replaced before anything is written.
          </p>
        </section>

        <label class="flex flex-col gap-1">
          <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            Destination archive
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
            a missing .zip suffix is appended by the backend
          </span>
        </label>

        <div class="flex items-center gap-2">
          <button
            type="button"
            class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
            :disabled="!canExport"
            :title="
              canExport
                ? 'Write the redacted archive'
                : 'Choose a destination archive first'
            "
            @click="writeBundle()"
          >
            <Loader2 v-if="busy" :size="12" :stroke-width="1.5" class="animate-spin" />
            <FileArchive v-else :size="12" :stroke-width="1.5" />
            Export bundle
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
            <span class="text-[11.5px]">Bundle written</span>
            <span class="font-mono text-[10.5px] text-success">
              {{ outcome.redactions }} redaction{{ outcome.redactions === 1 ? "" : "s" }}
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
    </div>

    <footer
      class="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border px-4 py-2 font-mono text-[10px] text-text-muted"
    >
      <span>esc closes · focus stays in this dialog</span>
      <span class="ml-auto">frida-gui-helper {{ appVersion }}</span>
    </footer>
  </ModalSurface>
</template>
