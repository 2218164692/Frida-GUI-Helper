<script setup lang="ts">
/**
 * Save the current configuration as a run profile.
 *
 * The dialog collects only the name; everything else is the run context, already
 * mirrored in the profile request by the run store. A profile is the unit that
 * one-click re-execution loads, so the summary shows exactly what will be saved —
 * including the restored `@frida-gui` variable count and the device server path
 * the profile would pre-flight against.
 *
 * When a profile is loaded, the dialog offers both intents: "Update profile"
 * replaces it in place, and "Save as new" mints a second profile instead. The run
 * store decides which request is sent, so this file never touches an id.
 */

import { computed, nextTick, ref, watch } from "vue";
import { Loader2, Save, X } from "@lucide/vue";
import { deviceSelectedSerial } from "../../stores/device";
import { editorScriptName } from "../../stores/editor";
import { parameterValuesForProfile } from "../../stores/params";
import { profileError } from "../../stores/profiles";
import {
  runActiveServerPath,
  runDefaultProfileName,
  runInjecting,
  runMode,
  runTargetKind,
  runTargetLabel,
  runUpdatingProfile,
  saveCurrentProfile
} from "../../stores/run";
import ModalSurface from "../common/ModalSurface.vue";

const props = defineProps<{ open: boolean }>();

const emit = defineEmits<{ close: [] }>();

const name = ref("");
const input = ref<HTMLInputElement | null>(null);
const saving = ref(false);

const serial = computed(() => deviceSelectedSerial.value);
const target = computed(() => runTargetLabel.value);
const scriptName = computed(() => editorScriptName.value);
const editing = computed(() => runUpdatingProfile.value);
const variableCount = computed(() => Object.keys(parameterValuesForProfile.value).length);
const serverPath = computed(() => runActiveServerPath.value);
const canSave = computed(
  () => serial.value !== null && name.value.trim() !== "" && !saving.value && !runInjecting.value
);

function close(): void {
  emit("close");
}

async function save(asNew: boolean): Promise<void> {
  if (!canSave.value) {
    return;
  }

  saving.value = true;
  try {
    const saved = await saveCurrentProfile(name.value, { asNew });
    if (saved !== null) {
      emit("close");
    }
  } finally {
    saving.value = false;
  }
}

watch(
  () => props.open,
  async (open) => {
    if (!open) {
      return;
    }

    name.value = runDefaultProfileName.value;
    await nextTick();
    input.value?.select();
  }
);
</script>

<template>
  <ModalSurface :open="open" title="Save run profile" width-class="max-w-lg" @close="close">
    <form @submit.prevent="save(false)">
      <header class="flex items-center gap-2.5 border-b border-border px-4 py-3">
        <Save :size="16" :stroke-width="1.5" class="shrink-0 text-accent" />
        <div class="min-w-0 flex-1">
          <h2 class="text-[13.5px] font-medium">
            {{ editing ? "Update run profile" : "Save run profile" }}
          </h2>
          <p class="truncate text-[11px] text-text-muted">
            Device, target, mode, script, and parameter values.
          </p>
        </div>
        <button
          type="button"
          class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          aria-label="Close save profile dialog"
          title="Close"
          @click="close()"
        >
          <X :size="15" :stroke-width="1.5" />
        </button>
      </header>

      <div class="space-y-2 px-4 py-3">
        <label class="block">
          <span class="mb-1 block text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase">
            Profile name
          </span>
          <input
            ref="input"
            v-model="name"
            type="text"
            placeholder="Profile name"
            aria-label="Profile name"
            class="w-full rounded-md border border-border bg-surface px-2 py-1.5 text-[12.5px] outline-none placeholder:text-text-muted"
          />
        </label>

        <dl class="grid grid-cols-[88px_minmax(0,1fr)] gap-x-2 gap-y-1 font-mono text-[10.5px]">
          <dt class="text-text-muted uppercase">device</dt>
          <dd class="truncate">{{ serial ?? "no device" }}</dd>
          <dt class="text-text-muted uppercase">target</dt>
          <dd class="truncate">{{ target }} · {{ runTargetKind }}</dd>
          <dt class="text-text-muted uppercase">mode</dt>
          <dd class="truncate">{{ runMode }}</dd>
          <dt class="text-text-muted uppercase">script</dt>
          <dd class="truncate">{{ scriptName }}</dd>
          <dt class="text-text-muted uppercase">params</dt>
          <dd class="truncate">
            {{ variableCount === 0 ? "no saved values" : `${variableCount} saved` }}
          </dd>
          <dt class="text-text-muted uppercase">server</dt>
          <dd class="truncate">{{ serverPath ?? "resolved on run" }}</dd>
        </dl>

        <p
          v-if="profileError !== null"
          class="rounded border border-border bg-destructive-surface px-2 py-1 text-[11px] text-destructive"
        >
          {{ profileError.message }}
        </p>
        <p v-if="serial === null" class="text-[11px] text-warning">
          Select a device before saving a profile.
        </p>
        <p v-else-if="editing" class="text-[11px] text-text-muted">
          Updating keeps this profile's place in the list; saving as new leaves it untouched.
        </p>
      </div>

      <footer class="flex items-center justify-end gap-1.5 border-t border-border px-4 py-2.5">
        <button
          type="button"
          class="rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          @click="close()"
        >
          Cancel
        </button>

        <template v-if="editing">
          <button
            type="button"
            class="rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text transition-colors duration-150 hover:bg-surface disabled:opacity-45"
            :disabled="!canSave"
            title="Keep the loaded profile and store this configuration as a second one"
            @click="save(true)"
          >
            Save as new
          </button>
          <button
            type="submit"
            class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-[11.5px] font-medium text-accent-foreground transition-opacity duration-150 disabled:opacity-45"
            :disabled="!canSave"
            title="Replace the loaded profile with this configuration"
          >
            <Loader2 v-if="saving" :size="12" :stroke-width="1.5" class="animate-spin" />
            <Save v-else :size="12" :stroke-width="1.5" />
            {{ saving ? "Saving" : "Update profile" }}
          </button>
        </template>

        <button
          v-else
          type="submit"
          class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-[11.5px] font-medium text-accent-foreground transition-opacity duration-150 disabled:opacity-45"
          :disabled="!canSave"
        >
          <Loader2 v-if="saving" :size="12" :stroke-width="1.5" class="animate-spin" />
          <Save v-else :size="12" :stroke-width="1.5" />
          {{ saving ? "Saving" : "Save profile" }}
        </button>
      </footer>
    </form>
  </ModalSurface>
</template>
