<script setup lang="ts">
/**
 * Shell only: the workbench is three regions in one grid, so this file holds the
 * composition and nothing else. Region state, the IPC handshake, and the
 * settings it renders come from the stores.
 */

import { defineAsyncComponent, ref } from "vue";
import Sidebar from "./Sidebar.vue";
import WorkbenchHeader from "./WorkbenchHeader.vue";
import TerminalDrawer from "./TerminalDrawer.vue";
import { DEFAULT_SCRIPT } from "../editor/default-script";
import { resolvedTheme } from "../../stores/theme";
import {
  openPalette,
  selectSection,
  toggleSidebar,
  toggleTerminal,
  workbenchHandshake,
  workbenchLines,
  workbenchSection,
  workbenchSidebarCollapsed,
  workbenchTerminalCollapsed
} from "../../stores/workbench";
import { setTerminalHeight, workspaceTerminalHeight } from "../../stores/workspace";

// Lazily loaded so the first paint does not pay for CodeMirror.
const CodeMirrorEditor = defineAsyncComponent(() => import("../editor/CodeMirrorEditor.vue"));

const source = ref(DEFAULT_SCRIPT);
</script>

<template>
  <div class="shell">
    <Sidebar
      class="shell-sidebar"
      :collapsed="workbenchSidebarCollapsed"
      :active-section="workbenchSection"
      :app-info="workbenchHandshake?.info ?? null"
      @toggle-collapse="toggleSidebar()"
      @select-section="selectSection"
    />

    <div class="shell-main">
      <WorkbenchHeader
        :section="workbenchSection"
        :terminal-collapsed="workbenchTerminalCollapsed"
        @toggle-terminal="toggleTerminal()"
        @command-palette="openPalette()"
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
      :collapsed="workbenchTerminalCollapsed"
      :height="workspaceTerminalHeight"
      :handshake="workbenchHandshake"
      :lines="workbenchLines"
      @toggle="toggleTerminal()"
      @resize="setTerminalHeight($event)"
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
