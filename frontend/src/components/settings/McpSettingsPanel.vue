<script setup lang="ts">
/**
 * MCP tab: the live endpoint, the configuration behind it, the bearer token, and
 * the snippet an external agent needs.
 *
 * One screen because the four facts belong together: whether the listener is up,
 * what port and auth policy it is using, the secret an agent presents, and the
 * exact text to paste. Every action is a store action — nothing here invokes, and
 * nothing here formats an `AppError`.
 *
 * The two editable regions are children: the configuration form owns its own
 * drafts (so a save cannot overwrite what the user is typing), and the client
 * snippet owns its own tab and clipboard. This file renders the live status and
 * the token, which are read-only facts about the listener.
 */

import { computed, onMounted, ref } from "vue";
import { Check, Copy, Eye, EyeOff, KeyRound, Loader2, Play, Plug, RefreshCw, Square } from "@lucide/vue";
import { maskMcpToken } from "../../domain/mcp-config";
import { t } from "../../stores/locale";
import {
  mcpBusy,
  mcpError,
  mcpRunning,
  mcpStatusState,
  refreshMcpStatus,
  rotateMcpToken,
  startMcpServer,
  stopMcpServer
} from "../../stores/mcp";
import McpClientConfigPanel from "./McpClientConfigPanel.vue";
import McpConfigForm from "./McpConfigForm.vue";

const requireAuthDraft = ref(true);
const tokenVisible = ref(false);
const copied = ref<string | null>(null);

let copyTimer: ReturnType<typeof setTimeout> | null = null;

const status = computed(() => mcpStatusState.value);
const busy = computed(() => mcpBusy.value);
const running = computed(() => mcpRunning.value);
const error = computed(() => mcpError.value);
const serverError = computed(() => status.value?.lastError ?? null);
const lastTool = computed(() => status.value?.lastTool ?? null);
const lastCallAt = computed(() => status.value?.lastCallAt ?? null);
const requireAuth = computed(() => status.value?.requireAuth ?? requireAuthDraft.value);
const token = computed(() => status.value?.authToken ?? "");
const endpoint = computed(
  () => status.value?.endpointUrl ?? `http://127.0.0.1:${status.value?.port ?? 27045}/mcp`
);
const tokenPreview = computed(() =>
  tokenVisible.value ? token.value : maskMcpToken(token.value)
);

onMounted(() => {
  void refreshMcpStatus();
});

function flashCopy(key: string): void {
  copied.value = key;
  if (copyTimer !== null) {
    clearTimeout(copyTimer);
  }
  copyTimer = setTimeout(() => {
    copied.value = null;
  }, 1500);
}

async function copyText(key: string, value: string): Promise<void> {
  if (typeof navigator === "undefined" || navigator.clipboard === undefined) {
    return;
  }

  try {
    await navigator.clipboard.writeText(value);
    flashCopy(key);
  } catch {
    copied.value = null;
  }
}

/** One button for both directions: a stopped listener starts, a live one stops. */
async function toggle(): Promise<void> {
  if (running.value) {
    await stopMcpServer();
    return;
  }

  await startMcpServer();
}

async function rotate(): Promise<void> {
  const answer = await rotateMcpToken();
  if (answer !== null) {
    // The new token is the point of rotating, so reveal it once.
    tokenVisible.value = true;
  }
}
</script>

<template>
  <div class="space-y-4 px-4 py-3">
    <section class="rounded-md border border-border bg-surface px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2">
        <Plug :size="13" :stroke-width="1.5" class="shrink-0 text-accent" />
        <h3 class="text-[12.5px] font-medium">{{ t("settings.mcp.heading") }}</h3>
        <span
          class="flex items-center gap-1.5 rounded-full border border-border px-2 py-0.5 text-[10.5px]"
          :class="running ? 'text-success' : 'text-text-muted'"
        >
          <span class="h-1.5 w-1.5 rounded-full" :class="running ? 'bg-success' : 'bg-text-disabled'" />
          {{ running ? t("settings.mcp.running") : t("settings.mcp.stopped") }}
        </span>
        <button
          type="button"
          class="ml-auto flex h-6 w-6 items-center justify-center rounded text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text disabled:text-text-disabled"
          :disabled="busy"
          :title="t('settings.mcp.refresh')"
          :aria-label="t('settings.mcp.refreshAria')"
          @click="refreshMcpStatus()"
        >
          <Loader2 v-if="busy" :size="12" :stroke-width="1.5" class="animate-spin" />
          <RefreshCw v-else :size="12" :stroke-width="1.5" />
        </button>
      </div>

      <p class="mt-1.5 text-[11px] leading-relaxed text-text-muted">{{ t("settings.mcp.desc") }}</p>

      <div class="mt-2 flex items-center gap-1.5">
        <span class="font-mono text-[9.5px] tracking-[0.08em] text-text-muted uppercase">
          {{ t("settings.mcp.endpoint") }}
        </span>
        <code class="truncate font-mono text-[11px]">{{ endpoint }}</code>
        <button
          type="button"
          class="ml-auto flex shrink-0 items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
          @click="copyText('url', endpoint)"
        >
          <Check v-if="copied === 'url'" :size="10" :stroke-width="1.5" class="text-success" />
          <Copy v-else :size="10" :stroke-width="1.5" />
          {{ copied === "url" ? t("settings.mcp.copied") : t("settings.mcp.copyUrl") }}
        </button>
      </div>

      <p class="mt-1 font-mono text-[10px] text-text-muted">
        {{ t("settings.mcp.stats", { tools: status?.toolCount ?? 0, calls: status?.totalCalls ?? 0 }) }}
        <template v-if="lastTool !== null">
          · {{ t("settings.mcp.lastCall", { tool: lastTool, time: lastCallAt ?? "—" }) }}
        </template>
      </p>

      <div class="mt-2 flex items-center gap-1.5">
        <button
          type="button"
          class="flex items-center gap-1.5 rounded-md border border-accent bg-accent-surface px-2.5 py-1 text-[11.5px] text-accent transition-colors duration-150 hover:bg-surface disabled:border-border disabled:text-text-disabled"
          :disabled="busy"
          @click="toggle()"
        >
          <Play :size="11" :stroke-width="1.5" />
          {{ running ? t("settings.mcp.restart") : t("settings.mcp.start") }}
        </button>
        <button
          v-if="running"
          type="button"
          class="flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11.5px] transition-colors duration-150 hover:bg-surface hover:text-text disabled:text-text-disabled"
          :disabled="busy"
          @click="stopMcpServer()"
        >
          <Square :size="11" :stroke-width="1.5" />
          {{ t("settings.mcp.stop") }}
        </button>
        <span class="ml-auto font-mono text-[10px] text-text-muted">mcp_status</span>
      </div>

      <div
        v-if="error !== null || serverError !== null"
        class="mt-2 space-y-1 rounded-md border border-destructive bg-destructive-surface px-2.5 py-1.5 text-[11px] text-destructive"
      >
        <p v-if="error !== null">{{ error.message }}</p>
        <p v-if="serverError !== null">
          {{ t("settings.mcp.lastError") }} · {{ serverError }}
        </p>
      </div>
    </section>

    <McpConfigForm v-model:require-auth="requireAuthDraft" />

    <section v-if="requireAuth || requireAuthDraft" class="space-y-2 border-t border-border pt-3">
      <div class="flex items-center gap-2">
        <KeyRound :size="13" :stroke-width="1.5" class="shrink-0 text-accent" />
        <h3 class="text-[12.5px] font-medium">{{ t("settings.mcp.tokenHeading") }}</h3>
        <span class="font-mono text-[10px] text-text-muted">Authorization: Bearer</span>
      </div>

      <div class="flex flex-wrap items-center gap-1.5">
        <code
          class="min-w-0 flex-1 truncate rounded-md border border-border bg-code-background px-2 py-1 font-mono text-[11px]"
        >
          {{ tokenPreview }}
        </code>
        <button
          type="button"
          class="flex items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
          @click="tokenVisible = !tokenVisible"
        >
          <EyeOff v-if="tokenVisible" :size="10" :stroke-width="1.5" />
          <Eye v-else :size="10" :stroke-width="1.5" />
          {{ tokenVisible ? t("settings.mcp.hide") : t("settings.mcp.show") }}
        </button>
        <button
          type="button"
          class="flex items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
          @click="copyText('token', token)"
        >
          <Check v-if="copied === 'token'" :size="10" :stroke-width="1.5" class="text-success" />
          <Copy v-else :size="10" :stroke-width="1.5" />
          {{ copied === "token" ? t("settings.mcp.copied") : t("settings.mcp.copyToken") }}
        </button>
        <button
          type="button"
          class="rounded border border-border px-1.5 py-0.5 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text disabled:text-text-disabled"
          :disabled="busy"
          :title="t('settings.mcp.rotateTitle')"
          @click="rotate()"
        >
          {{ t("settings.mcp.rotate") }}
        </button>
      </div>

      <p class="text-[10.5px] leading-relaxed text-text-muted">{{ t("settings.mcp.tokenHint") }}</p>
    </section>

    <p v-else class="rounded-md border border-border bg-surface px-2.5 py-1.5 text-[11px] text-text-muted">
      {{ t("settings.mcp.tokenOff") }}
    </p>

    <McpClientConfigPanel
      :endpoint-url="endpoint"
      :require-auth="requireAuth"
      :auth-token="token"
    />
  </div>
</template>
