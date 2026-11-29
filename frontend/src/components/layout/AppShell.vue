<script setup lang="ts">
/**
 * Shell only: the three regions in one grid, plus the two overlays.
 *
 * Region state, the editor document, the run context, and every dialog flag come
 * from the stores. This file composes; it does not decide.
 */

import { defineAsyncComponent, watch } from "vue";
import Sidebar from "./Sidebar.vue";
import WorkbenchHeader from "./WorkbenchHeader.vue";
import TerminalDrawer from "./TerminalDrawer.vue";
import ParameterBar from "../params/ParameterBar.vue";
import PreflightDialog from "../preflight/PreflightDialog.vue";
import SaveProfileDialog from "../profiles/SaveProfileDialog.vue";
import { editorSource, setEditorSource } from "../../stores/editor";
import { parameterSchema, scheduleSchemaRefresh } from "../../stores/params";
import { resolvedTheme } from "../../stores/theme";
import {
  closePreflight,
  closeSaveProfile,
  toggleTerminal,
  workbenchHandshake,
  workbenchLines,
  workbenchParametersOpen,
  workbenchPreflightOpen,
  toggleParameters,
  workbenchSaveProfileOpen,
  workbenchTerminalCollapsed
} from "../../stores/workbench";
import { setTerminalHeight, workspaceTerminalHeight } from "../../stores/workspace";

// Lazily loaded so the first paint does not pay for CodeMirror.
const CodeMirrorEditor = defineAsyncComponent(() => import("../editor/CodeMirrorEditor.vue"));

watch(
  editorSource,
  (source) => {
    scheduleSchemaRefresh(source);
  },
  { immediate: true }
);

// A script that declares parameters opens the rail once, so the form is not
// something the user has to know to look for. Closing it stays closed until the
// script's schema changes to one the user has not seen.
watch(parameterSchema, (next, previous) => {
  if (previous === null && next !== null && next.parameters.length > 0) {
    toggleParameters(true);
  }
});
</script>

<template>
  <div class="shell">
    <Sidebar class="shell-sidebar" />

    <div class="shell-main">
      <WorkbenchHeader />

      <div class="relative flex min-h-0 flex-1">
        <div class="min-h-0 min-w-0 flex-1">
          <Suspense>
            <CodeMirrorEditor
              :model-value="editorSource"
              :dark="resolvedTheme === 'dark'"
              @update:model-value="setEditorSource"
            />
            <template #fallback>
              <div
                class="flex h-full items-center justify-center font-mono text-[11px] text-text-muted"
              >
                loading editor…
              </div>
            </template>
          </Suspense>
        </div>

        <ParameterBar v-if="workbenchParametersOpen" />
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

    <PreflightDialog :open="workbenchPreflightOpen" @close="closePreflight()" />
    <SaveProfileDialog :open="workbenchSaveProfileOpen" @close="closeSaveProfile()" />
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
