<script setup lang="ts">
/**
 * One `runtime:progress` job as a row: phase, stage, bar, bytes, and message.
 *
 * Purely presentational — the job arrives already folded by
 * `domain/runtime-progress.ts`, labels included, so this file decides colour and
 * layout only. The two install panels share it, which is why a download looks the
 * same whether it is a managed `frida` tool or a `frida-server` ABI.
 */

import { computed } from "vue";
import { CircleCheck, CircleX, Loader2 } from "@lucide/vue";
import type { RuntimeJob, RuntimeJobStatus } from "../../domain/runtime-progress";

const props = defineProps<{ job: RuntimeJob }>();

interface Tone {
  bar: string;
  label: string;
  icon: typeof CircleCheck;
  spin: boolean;
}

const TONES: Record<RuntimeJobStatus, Tone> = {
  active: { bar: "bg-accent", label: "text-accent", icon: Loader2, spin: true },
  done: { bar: "bg-success", label: "text-success", icon: CircleCheck, spin: false },
  failed: { bar: "bg-destructive", label: "text-destructive", icon: CircleX, spin: false }
};

const tone = computed(() => TONES[props.job.status]);
const width = computed(() => (props.job.percent === null ? null : `${props.job.percent}%`));
const percentLabel = computed(() =>
  props.job.percent === null ? "—" : `${props.job.percent}%`
);
const amount = computed(() =>
  props.job.totalLabel === null
    ? props.job.downloadedLabel
    : `${props.job.downloadedLabel} / ${props.job.totalLabel}`
);
</script>

<template>
  <li class="px-3 py-2">
    <div class="flex items-center gap-2">
      <component
        :is="tone.icon"
        :size="12"
        :stroke-width="1.5"
        class="shrink-0"
        :class="[tone.label, tone.spin ? 'animate-spin' : '']"
      />
      <span class="font-mono text-[10px] tracking-[0.08em] uppercase" :class="tone.label">
        {{ job.phase }}
      </span>
      <span class="min-w-0 flex-1 truncate font-mono text-[10.5px] text-text-muted">
        {{ job.stage }}
      </span>
      <span class="shrink-0 font-mono text-[10px] text-text-muted">{{ percentLabel }}</span>
    </div>

    <div class="mt-1 h-1 w-full overflow-hidden rounded-full bg-border">
      <div
        v-if="width !== null"
        class="h-full rounded-full transition-[width] duration-150"
        :class="tone.bar"
        :style="{ width }"
      />
      <div v-else class="h-full w-1/3 rounded-full animate-pulse" :class="tone.bar" />
    </div>

    <div class="mt-1 flex flex-wrap items-baseline gap-x-2 font-mono text-[10px] text-text-muted">
      <span>{{ amount }}</span>
      <span v-if="job.abi !== null">{{ job.abi }}</span>
      <span v-if="job.version !== null">v{{ job.version }}</span>
      <span v-if="job.message !== null" class="min-w-0 truncate text-warning">
        {{ job.message }}
      </span>
    </div>
  </li>
</template>
