<script setup lang="ts">
/**
 * The generated client configuration: four tabs, one `<pre>`, one copy button.
 *
 * A child of the MCP panel because the snippet is a different kind of fact from
 * the listener's state: the panel owns starting, stopping, and persisting, and
 * this file owns only "what do I paste into my agent". The three inputs are props
 * rather than store reads so the snippet always matches the port and auth policy
 * the panel is currently showing — including a draft the user has not saved yet.
 *
 * The text itself comes from `domain/mcp-config.ts`; nothing is assembled here.
 */

import { computed, ref } from "vue";
import { Check, Copy } from "@lucide/vue";
import {
  MCP_CLIENTS,
  formatMcpClientConfig,
  type McpClientKind
} from "../../domain/mcp-config";
import { t } from "../../stores/locale";

const props = defineProps<{
  endpointUrl: string;
  requireAuth: boolean;
  authToken: string;
}>();

const selectedClient = ref<McpClientKind>("claude-code");
const copied = ref(false);

let copyTimer: ReturnType<typeof setTimeout> | null = null;

const config = computed(() =>
  formatMcpClientConfig(selectedClient.value, {
    endpointUrl: props.endpointUrl,
    requireAuth: props.requireAuth,
    authToken: props.authToken
  })
);

async function copyConfig(): Promise<void> {
  if (typeof navigator === "undefined" || navigator.clipboard === undefined) {
    return;
  }

  try {
    await navigator.clipboard.writeText(config.value);
    copied.value = true;
    if (copyTimer !== null) {
      clearTimeout(copyTimer);
    }
    copyTimer = setTimeout(() => {
      copied.value = false;
    }, 1500);
  } catch {
    copied.value = false;
  }
}
</script>

<template>
  <section class="space-y-2 border-t border-border pt-3">
    <h3 class="text-[12.5px] font-medium">{{ t("settings.mcp.clientsHeading") }}</h3>

    <div class="flex flex-wrap items-center gap-1">
      <button
        v-for="client in MCP_CLIENTS"
        :key="client.id"
        type="button"
        class="rounded-md border px-2 py-0.5 text-[11px] transition-colors duration-150"
        :class="
          client.id === selectedClient
            ? 'border-accent bg-accent-surface text-accent'
            : 'border-border text-text-muted hover:bg-surface hover:text-text'
        "
        :aria-pressed="client.id === selectedClient"
        @click="selectedClient = client.id"
      >
        {{ client.label }}
      </button>
      <button
        type="button"
        class="ml-auto flex items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[10.5px] text-text-muted transition-colors duration-150 hover:bg-surface-hover hover:text-text"
        :aria-label="t('settings.mcp.copyConfigAria')"
        @click="copyConfig()"
      >
        <Check v-if="copied" :size="10" :stroke-width="1.5" class="text-success" />
        <Copy v-else :size="10" :stroke-width="1.5" />
        {{ copied ? t("settings.mcp.copied") : t("settings.mcp.copyConfig") }}
      </button>
    </div>

    <pre
      class="max-h-56 overflow-auto rounded-md border border-border bg-code-background px-2.5 py-2 font-mono text-[10.5px] leading-relaxed"
    >{{ config }}</pre>

    <p class="text-[10.5px] leading-relaxed text-text-muted">{{ t("settings.mcp.clientsHint") }}</p>
  </section>
</template>
