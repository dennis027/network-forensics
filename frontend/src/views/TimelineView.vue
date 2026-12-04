<script setup lang="ts">
// Investigation timeline in two lanes: the wire (capture windows, detections, notices; capture
// time) and the case (evidence, analysis, triage, notes, reports; platform time). A traffic
// histogram over the capture span sits on top.
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";
import type { Histogram, TimelineEvent } from "@/api/analysis";
import { formatBytes, formatDateTime, formatNumber } from "@/utils/format";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";
import TriageBadge from "@/components/TriageBadge.vue";

const route = useRoute();
const router = useRouter();
const investigations = ref<InvestigationListItem[]>([]);
const investigation = ref(String(route.query.investigation ?? ""));
const lane = ref<"" | "network" | "case">("");
const events = ref<TimelineEvent[]>([]);
const hist = ref<Histogram | null>(null);
const error = ref<string | null>(null);
const metric = ref<"connections" | "bytes">("connections");

const KIND_LABEL: Record<string, string> = {
  capture: "Capture", detection: "Detection", notice: "Zeek notice", case: "Case", status: "Status",
  evidence: "Evidence", analysis: "Analysis", note: "Note", triage: "Triage", report: "Report",
};
const KIND_DOT: Record<string, string> = {
  capture: "bg-sky-500", detection: "bg-red-500", notice: "bg-amber-500", case: "bg-accent-500", status: "bg-accent-500",
  evidence: "bg-emerald-500", analysis: "bg-emerald-500", note: "bg-ink-400", triage: "bg-violet-500", report: "bg-violet-500",
};

async function load() {
  if (!investigation.value) return;
  error.value = null;
  try {
    const [tl, h] = await Promise.all([
      api.get<{ events: TimelineEvent[] }>(`/api/investigations/${investigation.value}/timeline/`, lane.value ? { lane: lane.value } : {}),
      api.get<Histogram>("/api/telemetry/histogram/", { investigation: investigation.value, buckets: 120 }),
    ]);
    events.value = tl.events;
    hist.value = h;
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not load the timeline.";
  }
}

const maxVal = computed(() => Math.max(1, ...(hist.value?.buckets.map((b) => b[metric.value]) ?? [1])));
// Detection markers positioned on the histogram span.
const span = computed(() => {
  if (!hist.value?.first || !hist.value?.last) return null;
  const a = Date.parse(hist.value.first);
  const b = Date.parse(hist.value.last) + (hist.value.bucket_seconds ?? 0) * 1000;
  return { a, b: Math.max(b, a + 1) };
});
const markers = computed(() => {
  const s = span.value;
  if (!s) return [];
  return events.value
    .filter((e) => e.kind === "detection")
    .map((e) => ({ e, x: ((Date.parse(e.ts) - s.a) / (s.b - s.a)) * 100 }))
    .filter((m) => m.x >= 0 && m.x <= 100);
});

function open(e: TimelineEvent) {
  if (e.ref.detection) router.push({ path: "/detections", query: { investigation: investigation.value, open: String(e.ref.detection) } });
  else if (e.ref.uid) router.push({ path: "/traffic", query: { investigation: investigation.value, tab: "notices", uid: String(e.ref.uid) } });
  else if (e.ref.report) router.push(`/reports/${e.ref.report}`);
  else if (e.ref.evidence) router.push(`/investigations/${investigation.value}`);
}

const grouped = computed(() => {
  const out: { day: string; items: TimelineEvent[] }[] = [];
  for (const e of events.value) {
    const day = e.ts.slice(0, 10);
    if (!out.length || out[out.length - 1].day !== day) out.push({ day, items: [] });
    out[out.length - 1].items.push(e);
  }
  return out;
});

onMounted(async () => {
  const inv = await api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200, ordering: "-updated_at" });
  investigations.value = inv.results;
  if (!investigation.value && inv.results.length) investigation.value = inv.results[0].id;
  else await load();
});
watch(investigation, () => {
  router.replace({ query: { investigation: investigation.value } });
  load();
});
watch(lane, load);
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Timeline</h1>
        <p class="text-ink-400">What happened on the wire, and what the team did about it. All times UTC.</p>
      </div>
      <div class="flex items-center gap-2">
        <select v-model="investigation" class="input w-72" aria-label="Investigation">
          <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
        </select>
        <select v-model="lane" class="input w-40" aria-label="Lane">
          <option value="">Both lanes</option><option value="network">Network only</option><option value="case">Case only</option>
        </select>
      </div>
    </header>
    <ErrorBanner :message="error" />
    <EmptyState v-if="!investigations.length" icon="timeline" title="No investigations" description="Open an investigation and add a capture to build a timeline." />

    <section v-if="hist && hist.buckets.length" class="panel p-4">
      <div class="mb-2 flex items-center justify-between text-xs text-ink-400">
        <span>Traffic per {{ hist.bucket_seconds && hist.bucket_seconds >= 60 ? `${hist.bucket_seconds / 60} min` : `${hist.bucket_seconds} s` }}
          · {{ formatDateTime(hist.first ?? null) }} → {{ formatDateTime(hist.last ?? null) }}</span>
        <select v-model="metric" class="input !w-36 !py-0.5 text-xs" aria-label="Metric"><option value="connections">Connections</option><option value="bytes">Bytes</option></select>
      </div>
      <div class="relative flex h-28 items-end gap-px">
        <div v-for="b in hist.buckets" :key="b.t" class="flex-1 rounded-t bg-accent-600/60 hover:bg-accent-400"
          :style="{ height: `${Math.max(1, (b[metric] / maxVal) * 100)}%` }"
          :title="`${formatDateTime(b.t)} · ${formatNumber(b.connections)} conns · ${formatBytes(b.bytes)}`" />
        <button v-for="m in markers" :key="String(m.e.ref.detection)" class="absolute -top-1 h-3 w-3 -translate-x-1/2 rounded-full border border-ink-950 bg-red-500 hover:scale-125"
          :style="{ left: `${m.x}%` }" :title="`${m.e.severity}: ${m.e.title}`" @click="open(m.e)" />
      </div>
      <p class="mt-1 text-[11px] text-ink-500">Red dots: detections at their first-seen time. Click to open.</p>
    </section>

    <section v-if="events.length" class="space-y-6">
      <div v-for="g in grouped" :key="g.day">
        <h2 class="panel-title mb-2">{{ g.day }}</h2>
        <ol class="relative space-y-2 border-l border-ink-700 pl-5">
          <li v-for="(e, i) in g.items" :key="i" class="relative">
            <span :class="['absolute -left-[25px] top-2 h-2.5 w-2.5 rounded-full ring-4 ring-ink-950', KIND_DOT[e.kind] ?? 'bg-ink-500']" />
            <button class="panel w-full p-3 text-left hover:border-ink-500" :class="e.lane === 'case' && 'bg-ink-900/40'" @click="open(e)">
              <div class="flex flex-wrap items-center gap-2 text-xs text-ink-400">
                <span class="mono">{{ formatDateTime(e.ts).slice(11) }}<template v-if="e.end && e.end !== e.ts"> → {{ formatDateTime(e.end).slice(11) }}</template></span>
                <span :class="['rounded px-1.5 text-[10px] uppercase tracking-wider', e.lane === 'network' ? 'bg-sky-900/50 text-sky-300' : 'bg-violet-900/40 text-violet-300']">{{ e.lane }}</span>
                <span>{{ KIND_LABEL[e.kind] ?? e.kind }}</span>
                <SeverityBadge v-if="e.severity" :severity="e.severity" />
                <TriageBadge v-if="e.status" :status="e.status" />
                <span v-if="e.techniques?.length" class="mono">{{ e.techniques.join(" ") }}</span>
                <span v-if="e.actor" class="ml-auto">{{ e.actor }}</span>
              </div>
              <div class="mt-1 font-medium text-ink-100">{{ e.title }}</div>
              <div v-if="e.detail" class="mt-0.5 line-clamp-2 break-all text-xs text-ink-400">{{ e.detail }}</div>
            </button>
          </li>
        </ol>
      </div>
    </section>
    <EmptyState v-else-if="investigations.length && !error" icon="timeline" title="Nothing on the timeline yet" description="Events appear as evidence is added and analysed." />
  </div>
</template>
