<script setup lang="ts">
import type { AnalysisSummary } from "@/api/types";

defineProps<{ job: AnalysisSummary | null }>();
</script>

<template>
  <span v-if="!job" class="text-xs text-ink-500">Not analysed</span>
  <span v-else-if="job.status === 'succeeded'" class="text-xs text-emerald-300">Analysed</span>
  <span v-else-if="job.status === 'failed'" class="text-xs text-red-300" :title="job.error">Analysis failed</span>
  <span v-else class="inline-flex items-center gap-2 text-xs text-sky-300">
    <span class="h-1 w-16 overflow-hidden rounded bg-ink-800">
      <span class="block h-full bg-sky-400 transition-all" :style="{ width: `${job.progress}%` }" />
    </span>
    {{ job.status === "queued" ? "Queued" : job.stage || "Running" }}
  </span>
</template>
