<script setup lang="ts">
/**
 * `@frida-gui` parameter panel: the form the script's schema declares.
 *
 * The panel is always mounted (only its visibility follows `open`) because it owns
 * the debounced `script_parse` refresh: an edit in the editor schedules a parse
 * 300 ms after the last keystroke whether or not the form is on screen, so the
 * toolbar badge and the next injection see the same schema.
 *
 * Every piece of form state — the committed value and the raw text a number box is
 * typing — lives in `stores/params.ts`, so the panel cannot disagree with
 * `parametersReady`. Placement is CSS-only: a right rail at ≥1280px, a
 * collapsible top panel below that (docs/ARCHITECTURE.md §7.3).
 */

import { computed, watch } from "vue";
import { Loader2, RefreshCw, RotateCcw, SlidersHorizontal, X } from "@lucide/vue";
import ParameterField from "./ParameterField.vue";
import type { ScriptParameter } from "../../ipc/types";
import { editorSource } from "../../stores/editor";
import { t } from "../../stores/locale";
import {
  parameterDrafts,
  parameterError,
  parameterIssues,
  parameterSchema,
  parameterValuesState,
  parametersParsing,
  refreshSchema,
  resetParameterValues,
  scheduleSchemaRefresh,
  setParameterDraft,
  setParameterValue
} from "../../stores/params";
import { toggleParameters } from "../../stores/workbench";

const props = defineProps<{ open: boolean }>();

const schema = computed(() => parameterSchema.value);
const parsing = computed(() => parametersParsing.value);
const issues = computed(() => parameterIssues.value);
const error = computed(() => parameterError.value);

/** The schema refresh is debounced here, so the panel is the only owner. */
watch(
  editorSource,
  (source) => {
    scheduleSchemaRefresh(source);
  },
  { immediate: true }
);

const missing = computed(() =>
  Object.values(issues.value).filter((issue) => issue.kind === "required")
);

/**
 * The hint a control shows.
 *
 * A required parameter is already named by the "Fill in" summary, so it does not
 * repeat under the field; a bad number or an undeclared option points at its own
 * control, which the summary cannot.
 */
function fieldIssue(parameter: ScriptParameter) {
  const issue = issues.value[parameter.name];
  return issue !== undefined && issue.kind !== "required" ? issue : null;
}

function textOf(parameter: ScriptParameter): string {
  const draft = parameterDrafts.value[parameter.name];
  if (draft !== undefined) {
    return draft;
  }

  const value = parameterValuesState.value[parameter.name];
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

function isOn(parameter: ScriptParameter): boolean {
  return parameterValuesState.value[parameter.name] === true;
}

function onText(parameter: ScriptParameter, text: string): void {
  setParameterDraft(parameter.name, text);
}

function onToggle(parameter: ScriptParameter): void {
  setParameterValue(parameter.name, !isOn(parameter));
}

function refresh(): void {
  void refreshSchema(editorSource.value);
}
</script>

<template>
  <aside v-show="props.open" class="param-panel" :aria-label="t('params.aria')">
    <div class="panel-header">
      <SlidersHorizontal :size="13" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <p class="min-w-0 flex-1 truncate text-[11.5px] font-medium">
        {{ schema === null ? t("params.title") : schema.name.trim() || t("params.title") }}
      </p>
      <span v-if="schema !== null" class="shrink-0 font-mono text-[10px] text-text-muted">
        {{ schema.parameters.length }}
      </span>

      <button
        type="button"
        class="panel-icon"
        :disabled="schema === null || parsing"
        :title="t('params.resetTitle')"
        :aria-label="t('params.resetAria')"
        @click="resetParameterValues()"
      >
        <RotateCcw :size="12" :stroke-width="1.5" />
      </button>

      <button
        type="button"
        class="panel-icon"
        :disabled="parsing"
        :title="t('params.reparseTitle')"
        :aria-label="t('params.reparseAria')"
        @click="refresh()"
      >
        <Loader2 v-if="parsing" :size="12" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw v-else :size="12" :stroke-width="1.5" />
      </button>

      <button
        type="button"
        class="panel-icon"
        :title="t('params.hide')"
        :aria-label="t('params.hide')"
        @click="toggleParameters(false)"
      >
        <X :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto px-2.5 py-2">
      <p v-if="schema === null && !parsing" class="text-[11.5px] text-text-muted">
        {{ t("params.emptyPrefix") }} <span class="font-mono">@frida-gui</span> {{ t("params.emptySuffix") }}
      </p>

      <div v-else-if="schema !== null" class="space-y-2.5">
        <p v-if="schema.description !== ''" class="text-[10.5px] leading-snug text-text-muted">
          {{ schema.description }}
        </p>

        <ParameterField
          v-for="parameter in schema.parameters"
          :key="parameter.name"
          :parameter="parameter"
          :text="textOf(parameter)"
          :on="isOn(parameter)"
          :issue="fieldIssue(parameter)"
          @text="onText(parameter, $event)"
          @toggle="onToggle(parameter)"
        />
      </div>

      <p v-if="parsing" class="mt-2 flex items-center gap-1.5 text-[10.5px] text-text-muted">
        <Loader2 :size="11" :stroke-width="1.5" class="animate-spin" />
        {{ t("params.parsing") }}
      </p>

      <p
        v-if="missing.length > 0"
        class="mt-2 rounded border border-border bg-warning-surface px-1.5 py-1 text-[10.5px] text-warning"
      >
        {{
          t("params.fillIn", {
            fields: missing.map((issue) => issue.message.replace(" is required", "")).join(", ")
          })
        }}
      </p>

      <p
        v-if="error !== null"
        class="mt-2 rounded border border-border bg-destructive-surface px-1.5 py-1 text-[10.5px] text-destructive"
      >
        {{ error.message }}
      </p>
    </div>
  </aside>
</template>

<style scoped>
/*
 * Placement lives here so the editor container only has to lay out two boxes:
 * a top panel below 1280px, a right rail above it. Colours stay in tokens.
 */
.param-panel {
  display: flex;
  flex-direction: column;
  flex: 0 0 auto;
  min-height: 0;
  max-height: 40vh;
  border-bottom: 1px solid var(--border);
  background: var(--chrome);
}

@media (min-width: 1280px) {
  .param-panel {
    width: 300px;
    max-height: none;
    height: 100%;
    border-bottom: none;
    border-left: 1px solid var(--border);
  }
}

@media (max-width: 1279.98px) {
  /* Below the rail breakpoint the panel is the collapsible top panel. */
  .param-panel {
    order: -1;
  }
}

.panel-header {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 0.375rem;
  height: 2.25rem;
  padding: 0 0.375rem 0 0.625rem;
  border-bottom: 1px solid var(--border);
}

.panel-icon {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 1.5rem;
  height: 1.5rem;
  border-radius: 0.25rem;
  color: var(--text-muted);
  transition: color 150ms ease, background-color 150ms ease;
}

.panel-icon:hover:not(:disabled) {
  background: var(--surface);
  color: var(--text);
}

.panel-icon:disabled {
  color: var(--text-disabled);
}
</style>
