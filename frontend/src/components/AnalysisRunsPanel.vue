<script setup lang="ts">
// Provenance of every analysis run: tool versions, capture metadata, rows loaded and the
// SHA-256 of each raw Zeek log, so a number in a report can be traced to its source.
import { onMounted, ref } from "vue";
import { api } from "@/api/client";
import type { AnalysisJob } from "@/api/telemetry";
import { formatDateTime, formatDuration, formatNumber } from "@/utils/format";

const props = defineProps<{ evidenceId: string; investigationId: string }>();
const jobs = ref<AnalysisJob[]>([]);
const open = ref<number | null>(null);

async function load() {
  jobs.value = await api.get<AnalysisJob[]>(`/api/evidence/${props.evidenceId}/analysis/`);
}
onMounted(load);
defineExpose({ load });

const TONE: Record<string, string> = {
  succeeded: "text-emerald-300", failed: "text-red-300", running: "text-sky-300", queued: "text-ink-300",
};
</script>

<template>
  <section v-if="jobs.length">
    <div class="mb-2 flex items-center justify-between">
      <h3 class="panel-title">Analysis runs</h3>
      <RouterLink
        v-if="jobs[0].status === 'succeeded'"
        class="text-xs text-accent-400 hover:underline"
        :to="{ name: 'traffic', query: { investigation: investigationId, evidence: evidenceId } }"
      >Open in Traffic Explorer →</RouterLink>
    </div>
    <ul class="divide-y divide-ink-800 rounded-md border border-ink-700">
      <li v-for="j in jobs" :key="j.id" class="px-3 py-2">
        <button class="flex w-full items-center gap-3 text-left" @click="open = open === j.id ? null : j.id">
          <span :class="['w-20 text-xs font-medium capitalize', TONE[j.status]]">{{ j.status }}</span>
          <span class="text-xs text-ink-300">{{ formatDateTime(j.created_at) }}</span>
          <span class="mono text-xs text-ink-500">{{ j.pipeline_version }}</span>
          <span class="ml-auto text-xs text-ink-400">{{ j.duration_seconds !== null ? formatDuration(j.duration_seconds) : j.stage }}</span>
        </button>
        <p v-if="j.error" class="mt-1 text-xs text-red-300">{{ j.error }}</p>
        <div v-if="open === j.id && j.stats.capture" class="mt-2 space-y-2 text-xs">
          <div class="flex flex-wrap gap-x-4 gap-y-1 text-ink-300">
            <span>{{ formatNumber(j.stats.capture.packets) }} packets</span>
            <span>link type {{ j.stats.capture.link_type }}</span>
            <span>span {{ formatDuration(j.stats.capture.duration_seconds) }}</span>
            <span>{{ j.stats.extracted_files ?? 0 }} files extracted</span>
            <span v-if="j.requested_by">requested by {{ j.requested_by }}</span>
          </div>
          <table class="w-full">
            <thead><tr><th class="table-th !px-1 !py-1">Log</th><th class="table-th !px-1 !py-1">Rows</th><th class="table-th !px-1 !py-1">Skipped</th><th class="table-th !px-1 !py-1">SHA-256</th></tr></thead>
            <tbody>
              <tr v-for="(v, name) in j.stats.logs" :key="name">
                <td class="mono px-1 text-ink-200">{{ name }}</td>
                <td class="px-1 text-ink-200">{{ formatNumber(v.rows) }}</td>
                <td :class="['px-1', v.skipped ? 'text-amber-300' : 'text-ink-500']">{{ v.skipped }}</td>
                <td class="mono px-1 text-ink-500" :title="j.stats.log_sha256?.[name]">{{ j.stats.log_sha256?.[name]?.slice(0, 16) ?? "—" }}</td>
              </tr>
            </tbody>
          </table>
          <div class="text-ink-500">
            <div v-for="(v, tool) in j.stats.tools" :key="tool"><span class="text-ink-400">{{ tool }}:</span> {{ v }}</div>
          </div>
        </div>
      </li>
    </ul>
  </section>
</template>
