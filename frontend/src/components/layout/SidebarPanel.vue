<script setup lang="ts">
/**
 * Context tree: Profiles, Targets, and Scripts as one accordion.
 *
 * The selected section is window state in the workbench store, so the sidebar
 * rails, this tree, and the header's context label always agree. Each group
 * renders its own list component; this file only owns the grouping.
 */

import { computed, type Component } from "vue";
import { BookMarked, ChevronRight, Folder, Target } from "@lucide/vue";
import { SIDEBAR_SECTIONS, type SectionId } from "../../domain/sections";
import { deviceAppsState, deviceProcessesState } from "../../stores/device";
import { t, type MessageKey } from "../../stores/locale";
import { profileListState } from "../../stores/profiles";
import { scriptListState } from "../../stores/scripts";
import { toggleSection, workbenchSection } from "../../stores/workbench";
import ProfileMenu from "../profiles/ProfileMenu.vue";
import TargetList from "../targets/TargetList.vue";
import ScriptList from "../scripts/ScriptList.vue";

const SECTION_ICONS: Record<SectionId, Component> = {
  profiles: Folder,
  targets: Target,
  scripts: BookMarked
};

const SECTION_LABEL_KEYS: Record<SectionId, MessageKey> = {
  profiles: "sidebar.section.profiles",
  targets: "sidebar.section.targets",
  scripts: "sidebar.section.scripts"
};

const SECTION_SUMMARY_KEYS: Record<SectionId, MessageKey> = {
  profiles: "sidebar.section.profiles.summary",
  targets: "sidebar.section.targets.summary",
  scripts: "sidebar.section.scripts.summary"
};

const counts = computed<Record<SectionId, number>>(() => ({
  profiles: profileListState.value.length,
  targets: deviceProcessesState.value.length + deviceAppsState.value.length,
  scripts: scriptListState.value.length
}));

function toggle(id: SectionId): void {
  toggleSection(id);
}
</script>

<template>
  <nav class="px-1.5" :aria-label="t('sidebar.workspaceContext')">
    <section v-for="group in SIDEBAR_SECTIONS" :key="group.id" class="mb-0.5">
      <button
        type="button"
        class="flex w-full items-center gap-1.5 rounded px-1.5 py-1.5 transition-colors duration-150"
        :class="
          group.id === workbenchSection
            ? 'bg-surface-raised text-text'
            : 'text-text-muted hover:bg-surface hover:text-text'
        "
        :aria-expanded="group.id === workbenchSection"
        :title="t(SECTION_SUMMARY_KEYS[group.id])"
        @click="toggle(group.id)"
      >
        <component :is="SECTION_ICONS[group.id]" :size="14" :stroke-width="1.5" class="shrink-0" />
        <span class="min-w-0 flex-1 truncate text-left text-[12px]">
          {{ t(SECTION_LABEL_KEYS[group.id]) }}
        </span>
        <span class="shrink-0 font-mono text-[10px] text-text-muted">
          {{ counts[group.id] === 0 ? "" : counts[group.id] }}
        </span>
        <ChevronRight
          :size="12"
          :stroke-width="1.5"
          class="shrink-0 text-text-muted transition-transform duration-150"
          :class="group.id === workbenchSection ? 'rotate-90' : ''"
        />
      </button>

      <div v-if="group.id === workbenchSection" class="mt-0.5 pl-2">
        <ProfileMenu v-if="group.id === 'profiles'" />
        <TargetList v-else-if="group.id === 'targets'" />
        <ScriptList v-else />
      </div>
    </section>
  </nav>
</template>
