<script setup lang="ts">
import type { InvestigationStatus } from "@/api/types";

const STYLES: Record<InvestigationStatus, string> = {
  open: "bg-sky-500/10 text-sky-300 ring-sky-500/30",
  investigating: "bg-blue-500/10 text-blue-300 ring-blue-500/30",
  escalated: "bg-red-500/10 text-red-300 ring-red-500/30",
  contained: "bg-amber-500/10 text-amber-300 ring-amber-500/30",
  resolved: "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30",
  closed: "bg-ink-600/30 text-ink-300 ring-ink-500/40",
};
defineProps<{ status: InvestigationStatus }>();
</script>

<template>
  <span :class="['inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset', STYLES[status]]">
    {{ status }}
  </span>
</template>
