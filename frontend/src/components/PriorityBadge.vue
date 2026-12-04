<script setup lang="ts">
import type { Priority } from "@/api/types";

const DOT: Record<Priority, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
};
defineProps<{ priority: Priority }>();
</script>

<template>
  <span class="inline-flex items-center gap-1.5 text-xs capitalize text-ink-200">
    <span :class="['h-2 w-2 rounded-full', DOT[priority]]" />{{ priority }}
  </span>
</template>
