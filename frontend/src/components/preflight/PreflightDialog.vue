<script setup lang="ts">
/**
 * Pre-flight dialog: all seven checks in `CheckId::ALL` order, each failure's
 * repair, a re-run, and the persisted auto-pre-flight preference.
 *
 * The report is read-only evidence; the only write here is `preflight_repair`,
 * and only for the check whose button was pressed. The preference writes through
 * the workspace store, which persists it with `settings_save`.
 */

import { computed, watch } from "vue";
import {
  Circle,
  CircleCheck,
  CircleX,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Wrench,
  X
} from "@lucide/vue";
import {
  ensurePreflight,
  preflightAutoBeforeInject,
  preflightError,
  preflightRepairingId,
  preflightReportFor,
  preflightRunning,
  repairCheck,
  runPreflight
} from "../../stores/preflight";
import { deviceSelectedSerial, refreshServerStatus } from "../../stores/device";
import { t, tDynamic, type MessageKey } from "../../stores/locale";
import { preflightContext } from "../../stores/run";
import { setAutoPreflight } from "../../stores/workspace";
import {
  preflightRows,
  preflightPassCount,
  type PreflightRow
} from "../../domain/preflight";
import type { CheckStatus } from "../../ipc/types";
import ModalSurface from "../common/ModalSurface.vue";

const props = defineProps<{ open: boolean }>();

const emit = defineEmits<{ close: [] }>();

interface RowStatus {
  labelKey: MessageKey;
  className: string;
  icon: typeof CircleCheck;
}

const STATUS: Record<CheckStatus, RowStatus> = {
  pass: { labelKey: "preflight.status.pass", className: "text-success", icon: CircleCheck },
  fail: { labelKey: "preflight.status.fail", className: "text-destructive", icon: CircleX }
};

const NOT_REPORTED: RowStatus = {
  labelKey: "preflight.status.notReported",
  className: "text-text-muted",
  icon: Circle
};

const context = computed(() => preflightContext());
const report = computed(() => {
  const value = preflightReportFor(context.value);
  return value !== null && value.deviceSerial === deviceSelectedSerial.value ? value : null;
});
const rows = computed<PreflightRow[]>(() => preflightRows(report.value));
const running = computed(() => preflightRunning.value);
const repairingId = computed(() => preflightRepairingId.value);
const auto = computed(() => preflightAutoBeforeInject.value);
const passed = computed(() => preflightPassCount(report.value));
const error = computed(() => preflightError.value);

function statusOf(row: PreflightRow): RowStatus {
  return row.check === null ? NOT_REPORTED : STATUS[row.check.status];
}

function rowLabel(row: PreflightRow): string {
  return tDynamic(`preflight.check.${row.id}`, row.label);
}

function timeLabel(value: string | null): string {
  if (value === null) {
    return t("preflight.never");
  }

  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleTimeString();
}

function close(): void {
  emit("close");
}

async function reRun(): Promise<void> {
  const current = context.value;
  if (current !== null) {
    await runPreflight(current);
  }
}

async function repair(row: PreflightRow): Promise<void> {
  const current = context.value;
  if (current !== null) {
    await repairCheck(row.id, current);
    await refreshServerStatus();
  }
}

function onAuto(event: Event): void {
  setAutoPreflight((event.target as HTMLInputElement).checked);
}

watch(
  () => props.open,
  async (open) => {
    if (!open) {
      return;
    }

    const current = preflightContext();
    if (current !== null) {
      await ensurePreflight(current);
    }
  }
);
</script>

<template>
  <ModalSurface :open="open" :title="t('preflight.dialogTitle')" width-class="max-w-3xl" @close="close">
      <header class="flex items-center gap-2.5 border-b border-border px-4 py-3">
          <ShieldCheck :size="17" :stroke-width="1.5" class="shrink-0 text-accent" />
          <div class="min-w-0 flex-1">
            <h2 class="text-[13.5px] font-medium">{{ t("preflight.heading") }}</h2>
            <p class="truncate font-mono text-[10.5px] text-text-muted">
              {{ report?.deviceSerial ?? context?.serial ?? t("preflight.noDevice") }}
              <template v-if="report !== null">
                {{ t("preflight.summary", { passed, time: timeLabel(report.checkedAt) }) }}
              </template>
            </p>
          </div>
          <button
            type="button"
            class="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
            :disabled="running || context === null"
            :title="t('preflight.rerunTitle')"
            @click="reRun()"
          >
            <Loader2 v-if="running" :size="12" :stroke-width="1.5" class="animate-spin" />
            <RefreshCw v-else :size="12" :stroke-width="1.5" />
            {{ t("preflight.rerun") }}
          </button>
          <button
            type="button"
            class="flex h-7 w-7 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
            :aria-label="t('preflight.closeAria')"
            :title="t('common.close')"
            @click="close()"
          >
            <X :size="15" :stroke-width="1.5" />
          </button>
        </header>

        <label
          class="flex items-center gap-2 border-b border-border px-4 py-2 text-[11.5px] text-text-muted"
        >
          <input
            type="checkbox"
            class="h-3.5 w-3.5 accent-accent"
            :checked="auto"
            @change="onAuto"
          />
          {{ t("preflight.autoLabel") }}
          <span class="ml-auto font-mono text-[10px]">{{ t("preflight.savedHint") }}</span>
        </label>

        <p
          v-if="error !== null"
          class="border-b border-border bg-destructive-surface px-4 py-2 text-[11.5px] text-destructive"
        >
          {{ error.message }}
        </p>

        <p
          v-if="context === null && report === null"
          class="px-4 py-6 text-[12px] text-text-muted"
        >
          {{ t("preflight.selectDeviceFirst") }}
        </p>

        <ul v-else class="divide-y divide-border">
          <li
            v-for="row in rows"
            :key="row.id"
            class="flex items-start gap-2.5 px-4 py-2.5"
          >
            <component
              :is="statusOf(row).icon"
              :size="14"
              :stroke-width="1.5"
              class="mt-0.5 shrink-0"
              :class="statusOf(row).className"
            />
            <div class="min-w-0 flex-1">
              <div class="flex items-baseline gap-2">
                <span class="text-[12px]">{{ rowLabel(row) }}</span>
                <span class="font-mono text-[10px]" :class="statusOf(row).className">
                  {{ t(statusOf(row).labelKey) }}
                </span>
              </div>
              <p class="text-[11.5px] text-text-muted">
                {{ row.check === null ? t("preflight.missingCheck") : row.check.message }}
              </p>
              <p
                v-if="row.check !== null && row.check.status === 'fail' && row.check.action !== null"
                class="mt-0.5 text-[11px] text-warning"
              >
                {{ row.check.action }}
              </p>
            </div>
            <button
              v-if="row.check !== null && row.check.status === 'fail' && row.check.action !== null"
              type="button"
              class="flex shrink-0 items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
              :disabled="running || repairingId !== null || context === null"
              :title="row.check.action"
              @click="repair(row)"
            >
              <Loader2
                v-if="repairingId === row.id"
                :size="12"
                :stroke-width="1.5"
                class="animate-spin"
              />
              <Wrench v-else :size="12" :stroke-width="1.5" />
              {{ t("preflight.repair") }}
            </button>
          </li>
        </ul>

        <footer
          class="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border px-4 py-2 font-mono text-[10px] text-text-muted"
        >
          <span>abi {{ report?.abi ?? "—" }}</span>
          <span>cli {{ report?.cliVersion ?? "—" }}</span>
          <span>server {{ report?.serverVersion ?? "—" }}</span>
          <span class="truncate">path {{ report?.serverPath ?? "—" }}</span>
          <span class="ml-auto flex items-center gap-1.5">
            <Circle :size="10" :stroke-width="1.5" />
            {{ t("preflight.footerReadOnly") }}
          </span>
        </footer>
      </ModalSurface>
</template>
