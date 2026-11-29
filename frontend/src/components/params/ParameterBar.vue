<script setup lang="ts">
/**
 * Parameter rail: a form generated from the script's `@frida-gui` schema.
 *
 * The schema is parsed by the backend and debounced by the parameter store; this
 * component renders one control per declared parameter and writes every edit
 * back to that store. Values are typed there, so a number field submits a number,
 * not a string the renderer would refuse.
 */

import { computed } from "vue";
import { Loader2, RefreshCw, SlidersHorizontal } from "@lucide/vue";
import type { ScriptParameter } from "../../ipc/types";
import { editorSource } from "../../stores/editor";
import {
  parameterError,
  parameterMissingRequired,
  parameterSchema,
  parameterValuesState,
  parametersParsing,
  refreshSchema,
  setParameterValue
} from "../../stores/params";

const schema = computed(() => parameterSchema.value);
const parsing = computed(() => parametersParsing.value);
const missing = computed(() => parameterMissingRequired.value);
const error = computed(() => parameterError.value);

function valueOf(parameter: ScriptParameter): unknown {
  return parameterValuesState.value[parameter.name];
}

function textValue(parameter: ScriptParameter): string {
  const value = valueOf(parameter);
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

function isOn(parameter: ScriptParameter): boolean {
  return valueOf(parameter) === true;
}

function onText(parameter: ScriptParameter, event: Event): void {
  setParameterValue(parameter.name, (event.target as HTMLInputElement).value);
}

function onToggle(parameter: ScriptParameter): void {
  setParameterValue(parameter.name, !isOn(parameter));
}

function refresh(): void {
  void refreshSchema(editorSource.value);
}
</script>

<template>
  <aside
    class="flex h-full w-[300px] shrink-0 flex-col border-l border-border bg-chrome max-lg:absolute max-lg:inset-y-0 max-lg:right-0 max-lg:z-20 max-lg:w-[280px]"
    aria-label="Script parameters"
  >
    <div class="flex h-9 shrink-0 items-center gap-1.5 border-b border-border px-2.5">
      <SlidersHorizontal :size="13" :stroke-width="1.5" class="shrink-0 text-text-muted" />
      <p class="min-w-0 flex-1 truncate text-[11.5px] font-medium">Parameters</p>
      <span v-if="schema !== null" class="shrink-0 font-mono text-[10px] text-text-muted">
        {{ schema.parameters.length }}
      </span>
      <button
        type="button"
        class="flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="parsing"
        title="Re-parse @frida-gui metadata"
        aria-label="Re-parse parameters"
        @click="refresh()"
      >
        <Loader2 v-if="parsing" :size="12" :stroke-width="1.5" class="animate-spin" />
        <RefreshCw v-else :size="12" :stroke-width="1.5" />
      </button>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto px-2.5 py-2">
      <p v-if="schema === null && !parsing" class="text-[11.5px] text-text-muted">
        This script declares no <span class="font-mono">@frida-gui</span> parameters.
      </p>

      <div v-else-if="schema !== null" class="space-y-2.5">
        <div v-if="schema.name !== '' || schema.description !== ''">
          <p class="truncate text-[11.5px] font-medium">{{ schema.name || "Script parameters" }}</p>
          <p v-if="schema.description !== ''" class="text-[10.5px] text-text-muted">
            {{ schema.description }}
          </p>
        </div>

        <label
          v-for="parameter in schema.parameters"
          :key="parameter.name"
          class="block"
        >
          <span class="flex items-baseline gap-1">
            <span class="min-w-0 flex-1 truncate text-[11px]">{{ parameter.label }}</span>
            <span v-if="parameter.required" class="shrink-0 font-mono text-[9.5px] text-warning">
              required
            </span>
          </span>
          <span
            v-if="parameter.description !== undefined && parameter.description !== ''"
            class="mb-1 block text-[10px] leading-snug text-text-muted"
          >
            {{ parameter.description }}
          </span>

          <input
            v-if="parameter.type === 'string'"
            type="text"
            :value="textValue(parameter)"
            :placeholder="parameter.placeholder ?? ''"
            :aria-label="parameter.label"
            class="w-full rounded border border-border bg-surface px-1.5 py-1 font-mono text-[11px] outline-none placeholder:text-text-muted"
            @input="onText(parameter, $event)"
          />

          <input
            v-else-if="parameter.type === 'number'"
            type="number"
            :value="textValue(parameter)"
            :placeholder="parameter.placeholder ?? ''"
            :aria-label="parameter.label"
            class="w-full rounded border border-border bg-surface px-1.5 py-1 font-mono text-[11px] outline-none placeholder:text-text-muted"
            @input="onText(parameter, $event)"
          />

          <select
            v-else-if="parameter.type === 'select'"
            :value="textValue(parameter)"
            :aria-label="parameter.label"
            class="w-full rounded border border-border bg-surface px-1.5 py-1 font-mono text-[11px] outline-none"
            @change="onText(parameter, $event)"
          >
            <option v-if="!parameter.required" value="">—</option>
            <option
              v-for="option in parameter.options ?? []"
              :key="option"
              :value="option"
            >
              {{ option }}
            </option>
          </select>

          <button
            v-else
            type="button"
            role="switch"
            :aria-checked="isOn(parameter)"
            :aria-label="parameter.label"
            class="flex w-full items-center justify-between rounded border border-border px-1.5 py-1 text-[11px] transition-colors duration-150 hover:bg-surface"
            @click="onToggle(parameter)"
          >
            <span class="font-mono text-text-muted">{{ isOn(parameter) ? "true" : "false" }}</span>
            <span
              class="flex h-3.5 w-6 items-center rounded-full border border-border px-0.5"
              :class="isOn(parameter) ? 'justify-end bg-accent' : 'justify-start bg-surface'"
            >
              <span
                class="h-2.5 w-2.5 rounded-full"
                :class="isOn(parameter) ? 'bg-accent-foreground' : 'bg-text-muted'"
              />
            </span>
          </button>
        </label>
      </div>

      <p v-if="parsing" class="mt-2 flex items-center gap-1.5 text-[10.5px] text-text-muted">
        <Loader2 :size="11" :stroke-width="1.5" class="animate-spin" />
        parsing metadata…
      </p>

      <p
        v-if="missing.length > 0"
        class="mt-2 rounded border border-border bg-warning-surface px-1.5 py-1 text-[10.5px] text-warning"
      >
        Fill in: {{ missing.map((parameter) => parameter.label).join(", ") }}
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
