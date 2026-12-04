<script setup lang="ts">
// Detection summary for one investigation, with entry points into every analysis view.
import { onMounted, ref } from "vue";
import { api } from "@/api/client";
import { SEVERITIES, type DetectionSummary } from "@/api/analysis";
import AppIcon from "./AppIcon.vue";
import SeverityBadge from "./SeverityBadge.vue";

const props = defineProps<{ investigationId: string }>();
const summary = ref<DetectionSummary | null>(null);

onMounted(async () => {
  summary.value = await api.get<DetectionSummary>("/api/detections/summary/", { investigation: props.investigationId }).catch(() => null);
});

const q = { investigation: props.investigationId };
const LINKS = [
  { to: "/detections", label: "Detections", icon: "alert" },
  { to: "/timeline", label: "Timeline", icon: "timeline" },
  { to: "/graph", label: "Network graph", icon: "graph" },
  { to: "/hunting", label: "Threat hunting", icon: "hunt" },
  { to: "/traffic", label: "Traffic explorer", icon: "traffic" },
  { to: "/reports", label: "Reports", icon: "report" },
];
</script>

<template>
  <section class="panel">
    <div class="panel-header">
      <h2 class="panel-title">Detections</h2>
      <span v-if="summary" class="text-xs text-ink-500">{{ summary.total }} total<template v-if="summary.suppressed"> · {{ summary.suppressed }} suppressed</template></span>
    </div>
    <div class="space-y-3 p-4">
      <div v-if="summary && summary.total" class="flex flex-wrap gap-2">
        <RouterLink v-for="s in SEVERITIES.filter((x) => summary!.by_severity[x])" :key="s"
          :to="{ path: '/detections', query: { ...q, severity: s } }" class="flex items-center gap-1.5 rounded bg-ink-850 px-2 py-1 hover:bg-ink-800">
          <SeverityBadge :severity="s" /><span class="tabular-nums">{{ summary.by_severity[s] }}</span>
        </RouterLink>
      </div>
      <p v-if="summary && summary.open_high" class="text-xs text-orange-300">
        {{ summary.open_high }} high/critical detection(s) still need a verdict.
        <RouterLink class="underline" :to="{ path: '/detections', query: { ...q, status: 'open,investigating', severity: 'critical,high' } }">Triage now</RouterLink>
      </p>
      <p v-else-if="summary && !summary.total" class="text-xs text-ink-500">No detections. They appear once a capture has been analysed.</p>
      <div class="grid grid-cols-2 gap-1">
        <RouterLink v-for="l in LINKS" :key="l.to" :to="{ path: l.to, query: q }"
          class="flex items-center gap-2 rounded px-2 py-1.5 text-ink-300 hover:bg-ink-800 hover:text-ink-100">
          <AppIcon :name="l.icon" :size="14" />{{ l.label }}
        </RouterLink>
      </div>
    </div>
  </section>
</template>
