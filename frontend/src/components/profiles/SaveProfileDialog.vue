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
import { t } from "../../stores/locale";
import { parameterValuesForProfile } from "../../stores/params";
import { profileError } from "../../stores/profiles";
import {
  runActiveServerPath,
  runDefaultProfileName,
  runExtraArgs,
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
const extraArgs = computed(() => runExtraArgs.value);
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
  <ModalSurface :open="open" :title="t('saveProfile.title')" width-class="max-w-lg" @close="close">
    <form @submit.prevent="save(false)">
      <header class="flex items-center gap-2.5 border-b border-border px-4 py-3">
        <Save :size="16" :stroke-width="1.5" class="shrink-0 text-accent" />
        <div class="min-w-0 flex-1">
          <h2 class="text-[13.5px] font-medium">
            {{ editing ? t("saveProfile.updateTitle") : t("saveProfile.title") }}
          </h2>
          <p class="truncate text-[11px] text-text-muted">
            {{ t("saveProfile.subtitle") }}
          </p>
        </div>
        <button
          type="button"
          class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          :aria-label="t('saveProfile.closeAria')"
          :title="t('common.close')"
          @click="close()"
        >
          <X :size="15" :stroke-width="1.5" />
        </button>
      </header>

      <div class="space-y-2 px-4 py-3">
        <label class="block">
          <span class="mb-1 block text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase">
            {{ t("saveProfile.nameLabel") }}
          </span>
          <input
            ref="input"
            v-model="name"
            type="text"
            :placeholder="t('saveProfile.nameLabel')"
            :aria-label="t('saveProfile.nameLabel')"
            class="w-full rounded-md border border-border bg-surface px-2 py-1.5 text-[12.5px] outline-none placeholder:text-text-muted"
          />
        </label>

        <dl class="grid grid-cols-[88px_minmax(0,1fr)] gap-x-2 gap-y-1 font-mono text-[10.5px]">
          <dt class="text-text-muted uppercase">{{ t("saveProfile.fieldDevice") }}</dt>
          <dd class="truncate">{{ serial ?? t("saveProfile.noDevice") }}</dd>
          <dt class="text-text-muted uppercase">{{ t("saveProfile.fieldTarget") }}</dt>
          <dd class="truncate">{{ target }} · {{ runTargetKind }}</dd>
          <dt class="text-text-muted uppercase">{{ t("saveProfile.fieldMode") }}</dt>
          <dd class="truncate">{{ runMode }}</dd>
          <dt class="text-text-muted uppercase">{{ t("saveProfile.fieldScript") }}</dt>
          <dd class="truncate">{{ scriptName }}</dd>
          <dt class="text-text-muted uppercase">{{ t("saveProfile.fieldParams") }}</dt>
          <dd class="truncate">
            {{
              variableCount === 0
                ? t("saveProfile.noSavedValues")
                : t("saveProfile.savedCount", { count: variableCount })
            }}
          </dd>
          <dt class="text-text-muted uppercase">{{ t("saveProfile.fieldServer") }}</dt>
          <dd class="truncate">{{ serverPath ?? t("saveProfile.resolvedOnRun") }}</dd>
          <template v-if="extraArgs.length > 0">
            <dt class="text-text-muted uppercase">{{ t("saveProfile.fieldExtraArgs") }}</dt>
            <dd class="truncate" :title="extraArgs.join(' ')">{{ extraArgs.join(" ") }}</dd>
          </template>
        </dl>

        <p
          v-if="profileError !== null"
          class="rounded border border-border bg-destructive-surface px-2 py-1 text-[11px] text-destructive"
        >
          {{ profileError.message }}
        </p>
        <p v-if="serial === null" class="text-[11px] text-warning">
          {{ t("saveProfile.selectDeviceFirst") }}
        </p>
        <p v-else-if="editing" class="text-[11px] text-text-muted">
          {{ t("saveProfile.updateHint") }}
        </p>
      </div>

      <footer class="flex items-center justify-end gap-1.5 border-t border-border px-4 py-2.5">
        <button
          type="button"
          class="rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
          @click="close()"
        >
          {{ t("common.cancel") }}
        </button>

        <template v-if="editing">
          <button
            type="button"
            class="rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text transition-colors duration-150 hover:bg-surface disabled:opacity-45"
            :disabled="!canSave"
            :title="t('saveProfile.saveAsNewTitle')"
            @click="save(true)"
          >
            {{ t("saveProfile.saveAsNew") }}
          </button>
          <button
            type="submit"
            class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-[11.5px] font-medium text-accent-foreground transition-opacity duration-150 disabled:opacity-45"
            :disabled="!canSave"
            :title="t('saveProfile.updateButtonTitle')"
          >
            <Loader2 v-if="saving" :size="12" :stroke-width="1.5" class="animate-spin" />
            <Save v-else :size="12" :stroke-width="1.5" />
            {{ saving ? t("common.saving") : t("saveProfile.updateButton") }}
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
          {{ saving ? t("common.saving") : t("saveProfile.saveButton") }}
        </button>
      </footer>
    </form>
  </ModalSurface>
</template>
