<script setup lang="ts">
/**
 * Shell only: the three regions in one grid, the overlays, and the global keys.
 *
 * Region state, the editor document, the run context, and every dialog flag come
 * from the stores. This file composes; it does not decide. It also owns the
 * window lifecycle — one event subscription opened on mount and released on
 * unmount — and the four shortcuts that reach past a focused region:
 *
 * | Keys          | Action                                        |
 * | ------------- | --------------------------------------------- |
 * | `Ctrl/Cmd+K`  | command palette, open or close                |
 * | `Ctrl/Cmd+B`  | collapse or expand the sidebar                |
 * | `Ctrl/Cmd+\`` | collapse or expand the terminal drawer        |
 * | `Ctrl/Cmd+,`  | open settings                                 |
 * | `Ctrl/Cmd+↵`  | inject the current script                     |
 *
 * `Ctrl+K` is checked before the palette-open guard so it can close the palette
 * it opened. A dialog that owns the screen also owns the keyboard: while
 * pre-flight, save-profile, settings, or the CodeShare review is open every
 * shortcut is inert, so `Ctrl+Enter` cannot inject behind it and `Ctrl+K` cannot
 * stack an overlay on top of it.
 * Sidebar and drawer toggles are skipped while a text field has focus, because
 * those keys belong to the field there.
 */

import { onBeforeUnmount, onMounted, watch } from "vue";
import Sidebar from "./Sidebar.vue";
import WorkbenchHeader from "./WorkbenchHeader.vue";
import RunGuardBanner from "./RunGuardBanner.vue";
import TerminalDrawer from "./TerminalDrawer.vue";
import EditorSurface from "../editor/EditorSurface.vue";
import PreflightDialog from "../preflight/PreflightDialog.vue";
import SaveProfileDialog from "../profiles/SaveProfileDialog.vue";
import CommandPalette from "../command-palette/CommandPalette.vue";
import CodeShareDialog from "../codeshare/CodeShareDialog.vue";
import SettingsDialog from "../settings/SettingsDialog.vue";
import ErrorToastBanner from "../ui/ErrorToastBanner.vue";
import { closeCodeShare, codeshareOpen } from "../../stores/codeshare";
import { parameterSchema } from "../../stores/params";
import { inject } from "../../stores/run";
import {
  closePreflight,
  closeSaveProfile,
  closeSettings,
  initWorkbench,
  openSettings,
  stopEventBridge,
  togglePalette,
  toggleSidebar,
  toggleTerminal,
  toggleParameters,
  workbenchPaletteOpen,
  workbenchPreflightOpen,
  workbenchSaveProfileOpen,
  workbenchSettingsOpen,
  workbenchTerminalCollapsed
} from "../../stores/workbench";
import {
  flushSettings,
  setTerminalHeight,
  workspaceTerminalHeight
} from "../../stores/workspace";

// A script that declares parameters opens the rail once, so the form is not
// something the user has to know to look for. Closing it stays closed until the
// script's schema changes to one the user has not seen.
watch(parameterSchema, (next, previous) => {
  if (previous === null && next !== null && next.parameters.length > 0) {
    toggleParameters(true);
  }
});

const EDITABLE = "input, textarea, select, [contenteditable='true']";

/** True when a field, not the shell, owns the keystroke. */
function inEditable(target: EventTarget | null): boolean {
  return target instanceof HTMLElement && target.closest(EDITABLE) !== null;
}

function onKeydown(event: KeyboardEvent): void {
  if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) {
    return;
  }

  if (
    workbenchPreflightOpen.value ||
    workbenchSaveProfileOpen.value ||
    workbenchSettingsOpen.value ||
    codeshareOpen.value
  ) {
    return;
  }

  const key = event.key.toLowerCase();

  if (key === "k" || event.code === "KeyK") {
    event.preventDefault();
    togglePalette();
    return;
  }

  // The palette has its own Enter and arrow handling; nothing below may fire.
  if (workbenchPaletteOpen.value) {
    return;
  }

  if (event.code === "Comma" || key === ",") {
    event.preventDefault();
    openSettings();
    return;
  }

  if (event.code === "Backquote") {
    if (!inEditable(event.target)) {
      event.preventDefault();
      toggleTerminal();
    }
    return;
  }

  if (key === "b") {
    if (!inEditable(event.target)) {
      event.preventDefault();
      toggleSidebar();
    }
    return;
  }

  if (event.key === "Enter") {
    event.preventDefault();
    void inject();
  }
}

onMounted(() => {
  window.addEventListener("keydown", onKeydown);
  void initWorkbench();
});

onBeforeUnmount(() => {
  window.removeEventListener("keydown", onKeydown);
  stopEventBridge();
  // A height drag settles into a debounced write; unmounting must not drop it.
  void flushSettings();
});
</script>

<template>
  <div class="shell">
    <Sidebar class="shell-sidebar" />

    <div class="shell-main">
      <WorkbenchHeader />
      <RunGuardBanner />

      <div class="relative flex min-h-0 flex-1">
        <EditorSurface />
      </div>
    </div>

    <TerminalDrawer
      class="shell-terminal"
      :collapsed="workbenchTerminalCollapsed"
      :height="workspaceTerminalHeight"
      @toggle="toggleTerminal()"
      @resize="setTerminalHeight($event)"
    />

    <PreflightDialog :open="workbenchPreflightOpen" @close="closePreflight()" />
    <SaveProfileDialog :open="workbenchSaveProfileOpen" @close="closeSaveProfile()" />
    <SettingsDialog :open="workbenchSettingsOpen" @close="closeSettings()" />
    <CodeShareDialog :open="codeshareOpen" @close="closeCodeShare()" />
    <CommandPalette />
    <ErrorToastBanner />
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
