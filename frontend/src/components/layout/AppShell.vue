<script setup lang="ts">
/**
 * Three-region composition root: collapsible sidebar, workbench column, and a
 * resizable terminal drawer. Layout geometry lives here; nothing else does.
 */

import { defineAsyncComponent, ref } from "vue";
import Sidebar from "./Sidebar.vue";
import WorkbenchHeader from "./WorkbenchHeader.vue";
import TerminalDrawer from "./TerminalDrawer.vue";
import { DEFAULT_SCRIPT } from "../editor/default-script";
import type { SectionId } from "./sections";
import { resolvedTheme } from "../../stores/theme";
import type { AppInfoHandshake } from "../../ipc/types";

defineProps<{ handshake: AppInfoHandshake | null }>();

// Lazily loaded so the first paint does not pay for CodeMirror.
const CodeMirrorEditor = defineAsyncComponent(() => import("../editor/CodeMirrorEditor.vue"));

const source = ref(DEFAULT_SCRIPT);
const section = ref<SectionId>("targets");
const sidebarCollapsed = ref(false);
const terminalCollapsed = ref(false);
const terminalHeight = ref(216);
const notes = ref<readonly string[]>([]);

function toggleSidebar(): void {
  sidebarCollapsed.value = !sidebarCollapsed.value;
}

function toggleTerminal(): void {
  terminalCollapsed.value = !terminalCollapsed.value;
}

function selectSection(next: SectionId): void {
  section.value = next;
  sidebarCollapsed.value = false;
}

function announcePalette(): void {
  notes.value = [
    ...notes.value,
    "Ctrl+K palette: the 18 diagnostic commands land with the command catalog (M1)."
  ];
  terminalCollapsed.value = false;
}
</script>

<template>
  <div class="shell">
    <Sidebar
      class="shell-sidebar"
      :collapsed="sidebarCollapsed"
      :active-section="section"
      :app-info="handshake?.info ?? null"
      @toggle-collapse="toggleSidebar"
      @select-section="selectSection"
    />

    <div class="shell-main">
      <WorkbenchHeader
        :section="section"
        :terminal-collapsed="terminalCollapsed"
        @toggle-terminal="toggleTerminal"
        @command-palette="announcePalette"
      />
      <div class="min-h-0 flex-1 overflow-hidden">
        <Suspense>
          <CodeMirrorEditor v-model="source" :dark="resolvedTheme === 'dark'" />
          <template #fallback>
            <div
              class="flex h-full items-center justify-center font-mono text-[11px] text-text-muted"
            >
              loading editor…
            </div>
          </template>
        </Suspense>
      </div>
    </div>

    <TerminalDrawer
      class="shell-terminal"
      :collapsed="terminalCollapsed"
      :height="terminalHeight"
      :handshake="handshake"
      :notes="notes"
      @toggle="toggleTerminal"
      @resize="terminalHeight = $event"
    />
  </div>
</template>

<style scoped>
.shell {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  grid-template-rows: minmax(0, 1fr) auto;
  grid-template-areas:
    "sidebar main"
    "sidebar terminal";
  height: 100%;
  background: var(--canvas);
}

.shell-sidebar {
  grid-area: sidebar;
}

.shell-main {
  grid-area: main;
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
}

.shell-terminal {
  grid-area: terminal;
}
</style>
