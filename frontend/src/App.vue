<script setup lang="ts">
import { onMounted, ref } from "vue";
import AppShell from "./components/layout/AppShell.vue";
import { getAppInfo } from "./ipc/client";
import type { AppInfoHandshake } from "./ipc/types";

const handshake = ref<AppInfoHandshake | null>(null);

onMounted(async () => {
  handshake.value = await getAppInfo();
});
</script>

<template>
  <AppShell :handshake="handshake" />
</template>
