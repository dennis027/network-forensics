<script setup lang="ts">
import { TRIAGE_LABELS, type TriageStatus } from "@/api/analysis";

defineProps<{ status: TriageStatus }>();
const CLS: Record<TriageStatus, string> = {
  open: "text-ink-200 bg-ink-700",
  investigating: "text-accent-300 bg-accent-600/20",
  true_positive: "text-red-200 bg-red-600/25",
  benign: "text-emerald-200 bg-emerald-600/20",
  false_positive: "text-ink-300 bg-ink-800 line-through",
};
</script>

<template>
  <span :class="['inline-flex rounded-md px-2 py-0.5 text-xs font-medium', CLS[status]]">{{ TRIAGE_LABELS[status] }}</span>
</template>
