<script setup lang="ts">
/**
 * The review inspector: the whole source, the fingerprint it hashes to, and the
 * two actions that may adopt it.
 *
 * Read-only on purpose. The panel exists so a third-party script can be read
 * before it reaches the editor, so the source is rendered in full in a monospace
 * block rather than summarised, and the SHA-256 digest sits directly under it —
 * the same digest the trust call records. When the state is `changed` the
 * callout is the loud element on the panel: the user already reviewed an earlier
 * version of this project, and nothing from that review carries over.
 *
 * Presentational only: every fact arrives as a prop and every action leaves as an
 * emit, so the store decides whether adoption is allowed. The labels are the
 * contract with the store's `trustAndLoad` / `trustAndSave`.
 */

import { computed, onBeforeUnmount, ref } from "vue";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Copy,
  Info,
  Loader2,
  Lock,
  Save,
  ShieldCheck
} from "@lucide/vue";
import {
  formatFingerprint,
  normalizeFingerprint,
  reviewGate,
  trustPresentation,
  type TrustTone
} from "../../domain/codeshare";
import { t, tDynamic } from "../../stores/locale";
import type { SharedProject } from "../../ipc/types";

const props = defineProps<{
  project: SharedProject;
  busy: boolean;
}>();

const emit = defineEmits<{
  back: [];
  "trust-load": [];
  "trust-save": [];
}>();

const presentation = computed(() => trustPresentation(props.project.trustState));
const trustLabel = computed(() =>
  tDynamic(`codeshare.trust.${presentation.value.state}.label`, presentation.value.label)
);
const trustSummary = computed(() =>
  tDynamic(`codeshare.trust.${presentation.value.state}.summary`, presentation.value.summary)
);
const trustCallout = computed(() =>
  presentation.value.callout === null
    ? null
    : tDynamic(`codeshare.trust.${presentation.value.state}.callout`, presentation.value.callout)
);
const gate = computed(() => reviewGate(props.project.trustState));

/** The digest the trust call would record; `null` when the payload is malformed. */
const digest = computed(() => normalizeFingerprint(props.project.fingerprint));
const digestValid = computed(() => digest.value !== null);
const fingerprint = computed(() => formatFingerprint(props.project.fingerprint));

/**
 * What the footer states, which is not the same sentence in both states: a
 * trusted project may be adopted, an unreviewed or changed one may not.
 */
const footerNote = computed(() =>
  gate.value.requiresReview ? t("codeshare.footerReview") : t("codeshare.footerTrusted")
);
const lineCount = computed(() => props.project.source.split("\n").length);
const byteCount = computed(() => new TextEncoder().encode(props.project.source).length);

/** Badge styling per trust tone; every value is a token utility. */
const BADGE_CLASS: Record<TrustTone, string> = {
  neutral: "border-border bg-surface text-text-muted",
  success: "border-border bg-success-surface text-success",
  warning: "border-warning bg-warning-surface text-warning"
};

/** Callout styling per trust tone; `success` has no callout. */
const CALLOUT_CLASS: Record<TrustTone, string> = {
  neutral: "border-border bg-surface text-text-muted",
  success: "border-border bg-success-surface text-success",
  warning: "border-warning bg-warning-surface text-warning"
};

const copied = ref(false);
/** A host without the async clipboard API gets no button, rather than a dead one. */
const canCopy = computed(
  () => typeof navigator !== "undefined" && navigator.clipboard !== undefined
);
let copyTimer: ReturnType<typeof setTimeout> | null = null;

/** Copies the raw digest, not the grouped display, so a paste compares equal. */
async function copyFingerprint(): Promise<void> {
  if (navigator.clipboard === undefined) {
    return;
  }

  await navigator.clipboard.writeText(digest.value ?? props.project.fingerprint);
  copied.value = true;

  if (copyTimer !== null) {
    clearTimeout(copyTimer);
  }
  copyTimer = setTimeout(() => {
    copied.value = false;
    copyTimer = null;
  }, 1600);
}

onBeforeUnmount(() => {
  if (copyTimer !== null) {
    clearTimeout(copyTimer);
  }
});
</script>

<template>
  <section class="flex min-h-0 flex-col" :aria-label="t('codeshare.reviewAria')">
    <header class="flex flex-wrap items-center gap-2 border-b border-border px-4 py-2.5">
      <button
        type="button"
        class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text"
        :title="t('codeshare.back')"
        :aria-label="t('codeshare.back')"
        @click="emit('back')"
      >
        <ArrowLeft :size="15" :stroke-width="1.5" />
      </button>

      <div class="min-w-0 flex-1">
        <h3 class="truncate text-[13px] font-medium">{{ project.name }}</h3>
        <p class="truncate font-mono text-[10.5px] text-text-muted">
          {{
            t("codeshare.projectStats", {
              ref: project.reference,
              version: project.fridaVersion,
              likes: project.likes
            })
          }}
        </p>
      </div>

      <span
        class="shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] tracking-[0.04em] uppercase"
        :class="BADGE_CLASS[presentation.tone]"
        :title="trustSummary"
      >
        {{ trustLabel }}
      </span>
    </header>

    <div class="min-h-0 flex-1 space-y-2 overflow-y-auto px-4 py-3">
      <div
        v-if="trustCallout !== null"
        class="flex gap-2 rounded-md border px-2.5 py-2"
        :class="CALLOUT_CLASS[presentation.tone]"
        role="note"
      >
        <AlertTriangle
          v-if="presentation.state === 'changed'"
          :size="14"
          :stroke-width="1.5"
          class="mt-0.5 shrink-0"
        />
        <Info v-else :size="14" :stroke-width="1.5" class="mt-0.5 shrink-0" />
        <div class="min-w-0">
          <p v-if="presentation.state === 'changed'" class="text-[11.5px] font-medium">
            {{ t("codeshare.changedHeading") }}
          </p>
          <p class="text-[11px] leading-relaxed">{{ trustCallout }}</p>
        </div>
      </div>

      <p
        v-if="!digestValid"
        class="rounded-md border border-border bg-destructive-surface px-2.5 py-2 text-[10.5px] leading-relaxed text-destructive"
        role="alert"
      >
        {{ t("codeshare.invalidDigest") }}
      </p>

      <div class="rounded-md border border-border bg-surface">
        <div class="flex items-center gap-2 border-b border-border px-2.5 py-1.5">
          <ShieldCheck :size="13" :stroke-width="1.5" class="shrink-0 text-text-muted" />
          <p class="min-w-0 flex-1 font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
            {{ t("codeshare.fingerprintHeading") }}
          </p>
          <span class="shrink-0 font-mono text-[9.5px] text-text-muted">
            {{ t("codeshare.fingerprintScope") }}
          </span>
          <button
            v-if="canCopy"
            type="button"
            class="flex h-5 w-5 shrink-0 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
            :title="copied ? t('common.copied') : t('codeshare.copyFingerprint')"
            :aria-label="copied ? t('codeshare.fingerprintCopied') : t('codeshare.copyFingerprint')"
            @click="copyFingerprint()"
          >
            <Check v-if="copied" :size="11" :stroke-width="1.5" class="text-success" />
            <Copy v-else :size="11" :stroke-width="1.5" />
          </button>
        </div>
        <p
          class="px-2.5 py-2 font-mono text-[11px] leading-relaxed break-all text-text select-all"
          :title="project.fingerprint"
          :data-fingerprint="project.fingerprint"
        >
          {{ fingerprint }}
        </p>
      </div>

      <div class="overflow-hidden rounded-md border border-border bg-code-background">
        <div
          class="flex items-center gap-2 border-b border-border bg-surface px-2.5 py-1.5 text-[9.5px] text-text-muted"
        >
          <Lock :size="11" :stroke-width="1.5" class="shrink-0" />
          <span class="font-mono tracking-[0.08em] uppercase">{{ t("codeshare.sourceReadOnly") }}</span>
          <span class="min-w-0 flex-1" />
          <span class="shrink-0 font-mono">
            {{ t("codeshare.sourceStats", { lines: lineCount, bytes: byteCount }) }}
          </span>
        </div>
        <pre
          class="max-h-[42vh] overflow-auto px-2.5 py-2 font-mono text-[11px] leading-relaxed text-text"
          :aria-label="t('codeshare.sourceAria')"
          tabindex="0"
        >{{ project.source }}</pre>
      </div>

      <p class="truncate font-mono text-[10px] text-text-muted">{{ project.url }}</p>
      <p v-if="project.description !== ''" class="text-[11px] leading-relaxed text-text-muted">
        {{ project.description }}
      </p>
    </div>

    <footer class="flex flex-wrap items-center gap-2 border-t border-border px-4 py-2.5">
      <p class="min-w-0 flex-1 text-[10.5px] text-text-muted">{{ footerNote }}</p>
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] text-text-muted transition-colors duration-150 hover:bg-surface hover:text-text disabled:opacity-45"
        :disabled="busy || !digestValid"
        :title="t('codeshare.trustLoadTitle')"
        @click="emit('trust-load')"
      >
        <Loader2 v-if="busy" :size="12" :stroke-width="1.5" class="animate-spin" />
        <ShieldCheck v-else :size="12" :stroke-width="1.5" />
        {{ t("codeshare.trustLoad") }}
      </button>
      <button
        type="button"
        class="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-[11.5px] font-medium text-accent-foreground transition-opacity duration-150 disabled:opacity-45"
        :disabled="busy || !digestValid"
        :title="t('codeshare.trustSaveTitle')"
        @click="emit('trust-save')"
      >
        <Loader2 v-if="busy" :size="12" :stroke-width="1.5" class="animate-spin" />
        <Save v-else :size="12" :stroke-width="1.5" />
        {{ t("codeshare.trustSave") }}
      </button>
    </footer>
  </section>
</template>
