<script setup lang="ts">
import type { Severity } from "@/api/analysis";

defineProps<{ severity: Severity | null | undefined }>();
const CLS: Record<string, string> = {
  critical: "bg-red-600/25 text-red-300 ring-red-500/50",
  high: "bg-orange-500/20 text-orange-300 ring-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 ring-sky-500/40",
  info: "bg-ink-700 text-ink-300 ring-ink-600",
};
</script>

<template>
  <span v-if="severity" :class="['inline-flex rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset', CLS[severity]]">
    {{ severity }}
  </span>
</template>
