<script setup lang="ts">
/**
 * One `@frida-gui` control: text, number, select, or switch, plus its inline
 * hint.
 *
 * Presentation only. `stores/params.ts` owns both the committed value and the raw
 * text a number box is typing; this component renders what it is handed and
 * reports the raw input, which is what lets the hint point at one control.
 */

import type { ParameterIssue } from "../../domain/param-form";
import type { ScriptParameter } from "../../ipc/types";
import { t } from "../../stores/locale";

const props = defineProps<{
  parameter: ScriptParameter;
  /** Text a string, number, or select control shows. */
  text: string;
  /** Switch position, for a boolean parameter. */
  on: boolean;
  issue: ParameterIssue | null;
}>();

const emit = defineEmits<{ text: [value: string]; toggle: [] }>();

function onInput(event: Event): void {
  emit("text", (event.target as HTMLInputElement | HTMLSelectElement).value);
}
</script>

<template>
  <div>
    <div class="flex items-baseline gap-1">
      <label :for="`param-${props.parameter.name}`" class="min-w-0 flex-1 truncate text-[11px]">
        {{ props.parameter.label }}
      </label>
      <span v-if="props.parameter.required" class="shrink-0 font-mono text-[9.5px] text-warning">
        {{ t("common.required") }}
      </span>
    </div>

    <p
      v-if="props.parameter.description !== undefined && props.parameter.description !== ''"
      class="mb-1 text-[10px] leading-snug text-text-muted"
    >
      {{ props.parameter.description }}
    </p>

    <!--
      A number is a text box with `inputmode="decimal"` on purpose: a native
      number input silently drops text it cannot parse, which would hide the
      half-typed value the inline hint is there to explain.
    -->
    <input
      v-if="props.parameter.type === 'string' || props.parameter.type === 'number'"
      :id="`param-${props.parameter.name}`"
      type="text"
      :inputmode="props.parameter.type === 'number' ? 'decimal' : undefined"
      :value="props.text"
      :placeholder="props.parameter.placeholder ?? ''"
      :aria-label="props.parameter.label"
      :aria-invalid="props.issue !== null"
      autocomplete="off"
      spellcheck="false"
      class="field"
      @input="onInput"
    />

    <select
      v-else-if="props.parameter.type === 'select'"
      :id="`param-${props.parameter.name}`"
      :value="props.text"
      :aria-label="props.parameter.label"
      :aria-invalid="props.issue !== null"
      class="field"
      @change="onInput"
    >
      <option v-if="!props.parameter.required" value="">—</option>
      <option v-else-if="props.text === ''" value="" disabled>{{ t("common.choose") }}</option>
      <option v-for="option in props.parameter.options ?? []" :key="option" :value="option">
        {{ option }}
      </option>
    </select>

    <button
      v-else
      :id="`param-${props.parameter.name}`"
      type="button"
      role="switch"
      :aria-checked="props.on"
      :aria-label="props.parameter.label"
      class="field flex items-center justify-between transition-colors duration-150 hover:bg-surface-hover"
      @click="emit('toggle')"
    >
      <span class="font-mono text-text-muted">{{ props.on ? "true" : "false" }}</span>
      <span
        class="flex h-3.5 w-6 items-center rounded-full border border-border px-0.5"
        :class="props.on ? 'justify-end bg-accent' : 'justify-start bg-surface'"
      >
        <span
          class="h-2.5 w-2.5 rounded-full"
          :class="props.on ? 'bg-accent-foreground' : 'bg-text-muted'"
        />
      </span>
    </button>

    <p
      v-if="props.issue !== null"
      class="mt-0.5 text-[10px] leading-snug text-destructive"
      role="alert"
    >
      {{ props.issue.message }}
    </p>
  </div>
</template>

<style scoped>
.field {
  width: 100%;
  border-radius: 0.25rem;
  border: 1px solid var(--border);
  background: var(--surface);
  padding: 0.25rem 0.375rem;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text);
  outline: none;
}

.field:focus {
  border-color: var(--accent);
}

.field[aria-invalid="true"] {
  border-color: var(--destructive);
}

.field::placeholder {
  color: var(--text-muted);
}
</style>
