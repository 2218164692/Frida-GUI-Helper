<script setup lang="ts">
/**
 * The MCP server's editable configuration: auto-start, port, and auth policy.
 *
 * A child of the MCP panel because a draft is state the listener's status must
 * never overwrite. The draft is seeded from the persisted document once; a save
 * writes through `stores/workspace.ts` (one `settings_save`, merged onto the
 * document so the bearer token survives), and `stores/mcp.ts` restarts a running
 * listener only when the port actually moved.
 *
 * `requireAuth` is a `v-model` because the panel needs it too: the token section
 * belongs to whichever policy is selected or in force.
 */

import { computed, ref, watch } from "vue";
import {
  DEFAULT_MCP_PORT,
  MCP_MAX_PORT,
  MCP_MIN_PORT,
  validateMcpPort
} from "../../domain/mcp-config";
import { t } from "../../stores/locale";
import { mcpBusy, saveMcpSettings } from "../../stores/mcp";
import { workspaceSettings } from "../../stores/workspace";

const requireAuth = defineModel<boolean>("requireAuth", { required: true });

const portDraft = ref(String(DEFAULT_MCP_PORT));
const autoStartDraft = ref(false);
const seeded = ref(false);
const saving = ref(false);
const notice = ref<{ tone: "ok" | "error"; text: string } | null>(null);

const busy = computed(() => mcpBusy.value);
const portProblem = computed(() =>
  validateMcpPort(portDraft.value) === null
    ? t("settings.mcp.portInvalid", { min: MCP_MIN_PORT, max: MCP_MAX_PORT })
    : null
);

// Seeded once from the persisted document: a later save must not overwrite the
// draft the user is still editing.
watch(
  workspaceSettings,
  (document) => {
    const block = document?.mcp;
    if (block === undefined || seeded.value) {
      return;
    }

    portDraft.value = String(block.port);
    autoStartDraft.value = block.enabled;
    requireAuth.value = block.requireAuth;
    seeded.value = true;
  },
  { immediate: true }
);

async function save(): Promise<void> {
  const port = validateMcpPort(portDraft.value);
  if (port === null) {
    notice.value = { tone: "error", text: portProblem.value ?? "" };
    return;
  }

  saving.value = true;

  try {
    const outcome = await saveMcpSettings({
      enabled: autoStartDraft.value,
      port,
      requireAuth: requireAuth.value
    });

    if (outcome.status === "saved") {
      portDraft.value = String(outcome.settings.mcp?.port ?? port);
      notice.value = { tone: "ok", text: t("settings.mcp.saved") };
      return;
    }

    notice.value = { tone: "error", text: outcome.error.message };
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <section class="space-y-2 border-t border-border pt-3">
    <h3 class="text-[12.5px] font-medium">{{ t("settings.mcp.serverHeading") }}</h3>

    <label class="flex items-start gap-2 text-[11.5px]">
      <input v-model="autoStartDraft" type="checkbox" class="mt-0.5 h-3.5 w-3.5" />
      <span>
        {{ t("settings.mcp.autoStart") }}
        <span class="block text-text-muted">{{ t("settings.mcp.autoStartHint") }}</span>
      </span>
    </label>

    <label class="flex flex-col gap-1">
      <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
        {{ t("settings.mcp.portLabel") }}
      </span>
      <input
        v-model="portDraft"
        type="text"
        inputmode="numeric"
        spellcheck="false"
        class="h-7 w-32 rounded-md border bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-text-disabled focus-visible:border-accent"
        :class="portProblem === null ? 'border-border' : 'border-destructive'"
        :placeholder="String(DEFAULT_MCP_PORT)"
      />
      <span
        class="font-mono text-[9.5px]"
        :class="portProblem === null ? 'text-text-muted' : 'text-destructive'"
      >
        {{ portProblem ?? t("settings.mcp.portHint") }}
      </span>
    </label>

    <label class="flex items-start gap-2 text-[11.5px]">
      <input v-model="requireAuth" type="checkbox" class="mt-0.5 h-3.5 w-3.5" />
      <span>
        {{ t("settings.mcp.requireAuth") }}
        <span class="block text-text-muted">{{ t("settings.mcp.requireAuthHint") }}</span>
      </span>
    </label>

    <div class="flex items-center gap-2">
      <button
        type="button"
        class="rounded-md border border-border px-2.5 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
        :disabled="saving || busy"
        :title="t('settings.mcp.saveTitle')"
        @click="save()"
      >
        {{ t("settings.mcp.save") }}
      </button>
      <p
        v-if="notice !== null"
        class="font-mono text-[10px]"
        :class="notice.tone === 'ok' ? 'text-success' : 'text-destructive'"
      >
        {{ notice.text }}
      </p>
    </div>
  </section>
</template>
