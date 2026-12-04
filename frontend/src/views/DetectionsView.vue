<script setup lang="ts">
// Detection queue across the caller's investigations. Filters live in the URL so dashboards,
// notifications and the graph can deep-link here.
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";
import { SEVERITIES, TRIAGE_LABELS, type Detection, type DetectionSummary } from "@/api/analysis";
import { formatDateTime, formatNumber } from "@/utils/format";
import { useAuth } from "@/stores/auth";
import DetectionDrawer from "@/components/DetectionDrawer.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";
import TriageBadge from "@/components/TriageBadge.vue";
import SegmentedTabs from "@/components/SegmentedTabs.vue";
import StatCard, { type Tone } from "@/components/StatCard.vue";

const route = useRoute();
const router = useRouter();
const auth = useAuth();

const investigations = ref<InvestigationListItem[]>([]);
const page = ref<Paginated<Detection> | null>(null);
const summary = ref<DetectionSummary | null>(null);
const selected = ref<Detection | null>(null);
const error = ref<string | null>(null);
const notice = ref<string | null>(null);
const loading = ref(false);

const q = computed(() => route.query as Record<string, string | undefined>);
const pageNo = computed(() => Number(q.value.page ?? 1));
const ipDraft = ref(q.value.ip ?? "");
const searchDraft = ref(q.value.search ?? "");
const canEdit = computed(() => auth.user?.role !== "viewer");

function setQuery(patch: Record<string, string | undefined>, resetPage = true) {
  const next: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...q.value, ...patch, ...(resetPage ? { page: undefined } : {}) })) if (v) next[k] = String(v);
  router.replace({ query: next });
}

const params = computed(() => {
  const p: Record<string, string> = { page_size: "50", page: String(pageNo.value) };
  for (const k of ["investigation", "severity", "status", "rule_id", "ip", "search", "source"]) if (q.value[k]) p[k] = q.value[k]!;
  if (q.value.suppressed) p.suppressed = q.value.suppressed;
  return p;
});

async function load() {
  loading.value = true;
  error.value = null;
  try {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params.value)) {
      if (!v) continue;
      for (const part of v.split(",")) qs.append(k, part);
    }
    const sp = new URLSearchParams(qs);
    sp.delete("page");
    sp.delete("page_size");
    [page.value, summary.value] = await Promise.all([
      api.get<Paginated<Detection>>(`/api/detections/?${qs}`),
      api.get<DetectionSummary>(`/api/detections/summary/?${sp}`),
    ]);
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not load detections.";
  } finally {
    loading.value = false;
  }
}

async function rerun() {
  if (!q.value.investigation) return;
  try {
    const res = await api.post<{ queued: number }>(`/api/investigations/${q.value.investigation}/detections/run/`, {});
    notice.value = res.queued
      ? `Detection rules queued for ${res.queued} analysed capture(s). Results appear in a minute.`
      : "No analysed captures in this investigation yet.";
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not queue detections.";
  }
}

function toggleSeverity(s: string) {
  const cur = new Set((q.value.severity ?? "").split(",").filter(Boolean));
  if (cur.has(s)) cur.delete(s);
  else cur.add(s);
  setQuery({ severity: [...cur].join(",") || undefined });
}

function onChanged(d: Detection) {
  if (page.value) page.value.results = page.value.results.map((x) => (x.id === d.id ? d : x));
  selected.value = d;
}

onMounted(async () => {
  const res = await api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200, ordering: "-updated_at" });
  investigations.value = res.results;
  await load();
  const open = Number(q.value.open);
  if (open) selected.value = page.value?.results.find((d) => d.id === open) ?? (await api.get<Detection>(`/api/detections/${open}/`).catch(() => null));
});
watch(() => route.fullPath, load);

const severitySet = computed(() => new Set((q.value.severity ?? "").split(",").filter(Boolean)));
const totalPages = computed(() => (page.value ? Math.max(1, Math.ceil(page.value.count / 50)) : 1));
const SEV_TONE: Record<string, Tone> = { critical: "rose", high: "orange", medium: "amber", low: "green", info: "sky" };
const SEV_ICON: Record<string, string> = { critical: "alert", high: "alert", medium: "shield", low: "shield", info: "guide" };
const statusTabs = computed(() => {
  const by = summary.value?.by_status ?? {};
  return [
    { value: "", label: "All", count: summary.value?.total ?? null },
    { value: "open,investigating", label: "Needs attention", count: (by.open ?? 0) + (by.investigating ?? 0) },
    ...(["true_positive", "benign", "false_positive"] as const).map((k) => ({ value: k, label: TRIAGE_LABELS[k], count: by[k] ?? 0 })),
  ];
});
const rules = computed(() => Object.keys(summary.value?.by_rule ?? {}).sort());
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Detections</h1>
        <p class="text-ink-400">Behavioural rules, Suricata signatures and indicator matches. Each is a hypothesis until an analyst gives a verdict.</p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <select class="input w-72" aria-label="Investigation" :value="q.investigation ?? ''"
          @change="setQuery({ investigation: ($event.target as HTMLSelectElement).value || undefined })">
          <option value="">All my investigations</option>
          <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
        </select>
        <button v-if="q.investigation && canEdit" class="btn-ghost" title="Re-run every enabled rule over this case's analysed captures" @click="rerun">Re-run rules</button>
        <RouterLink to="/detections/rules" class="btn-ghost">Rules</RouterLink>
        <RouterLink to="/detections/allowlist" class="btn-ghost">Allowlist</RouterLink>
      </div>
    </header>

    <p v-if="notice" class="rounded-md border border-accent-600/40 bg-accent-600/10 px-3 py-2 text-accent-200">{{ notice }}</p>
    <ErrorBanner :message="error" />

    <section v-if="summary" class="grid gap-4 sm:grid-cols-3 xl:grid-cols-6">
      <button v-for="s in SEVERITIES" :key="s" class="text-left" :aria-pressed="severitySet.has(s)" @click="toggleSeverity(s)">
        <StatCard :label="s[0].toUpperCase() + s.slice(1)" :value="formatNumber(summary.by_severity[s] ?? 0)" :icon="SEV_ICON[s]" :tone="SEV_TONE[s]"
          :active="severitySet.has(s)" class="h-full transition hover:border-ink-500" />
      </button>
      <div>
        <StatCard label="High/critical awaiting a verdict" :value="summary.open_high" icon="check" tone="violet" class="h-full" />
      </div>
    </section>

    <div class="flex flex-wrap items-center justify-between gap-3">
      <SegmentedTabs :model-value="q.status ?? ''" :options="statusTabs" @update:model-value="(v) => setQuery({ status: v || undefined })" />
      <button v-if="summary?.suppressed" class="text-xs text-ink-400 hover:text-ink-100" @click="setQuery({ suppressed: q.suppressed ? undefined : 'true' })">
        {{ q.suppressed ? "Hide" : "Show" }} {{ summary.suppressed }} suppressed
      </button>
    </div>

    <form class="flex flex-wrap items-end gap-2" @submit.prevent="setQuery({ ip: ipDraft || undefined, search: searchDraft || undefined })">
      <div>
        <label class="label" for="d-rule">Rule</label>
        <select id="d-rule" class="input w-48" :value="q.rule_id ?? ''" @change="setQuery({ rule_id: ($event.target as HTMLSelectElement).value || undefined })">
          <option value="">Any</option>
          <option v-for="r in rules" :key="r" :value="r">{{ r }} ({{ summary?.by_rule[r] }})</option>
        </select>
      </div>
      <div>
        <label class="label" for="d-ip">IP / CIDR</label>
        <input id="d-ip" v-model="ipDraft" class="input w-40" placeholder="10.20.0.0/24" />
      </div>
      <div>
        <label class="label" for="d-search">Search</label>
        <input id="d-search" v-model="searchDraft" class="input w-48" placeholder="title, explanation…" />
      </div>
      <button class="btn-primary">Apply</button>
    </form>

    <div class="panel overflow-x-auto">
      <table v-if="page && page.results.length" class="w-full">
        <thead class="border-b border-ink-800">
          <tr>
            <th class="table-th">Severity</th><th class="table-th">Detection</th><th class="table-th">Hosts</th>
            <th class="table-th">ATT&amp;CK</th><th class="table-th">First seen (UTC)</th><th class="table-th">Conf.</th><th class="table-th">Status</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="d in page.results" :key="d.id" class="cursor-pointer hover:bg-ink-850" @click="selected = d">
            <td class="table-td"><SeverityBadge :severity="d.severity" /></td>
            <td class="table-td">
              <div class="font-medium text-ink-100">{{ d.title }}</div>
              <div class="text-xs text-ink-500">{{ d.rule_id }} · {{ d.case_number }} · {{ d.evidence_name }}</div>
            </td>
            <td class="table-td mono whitespace-nowrap text-xs">{{ d.src_ip ?? "—" }}<template v-if="d.dst_ip"> → {{ d.dst_ip }}</template></td>
            <td class="table-td mono text-xs">{{ d.techniques.join(" ") || "—" }}</td>
            <td class="table-td mono whitespace-nowrap text-xs">{{ formatDateTime(d.first_seen) }}</td>
            <td class="table-td tabular-nums">{{ d.confidence }}</td>
            <td class="table-td"><TriageBadge :status="d.status" /></td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else-if="!loading" icon="alert" title="No detections"
        description="Detections appear after a capture is analysed. Upload evidence to an investigation, or widen the filters." />
      <div v-if="page && page.count > 50" class="flex items-center justify-between border-t border-ink-700 px-4 py-2 text-xs text-ink-400">
        <span>{{ formatNumber(page.count) }} detections · page {{ pageNo }} of {{ totalPages }}</span>
        <div class="flex gap-2">
          <button class="btn-ghost !py-1" :disabled="pageNo <= 1" @click="setQuery({ page: String(pageNo - 1) }, false)">Previous</button>
          <button class="btn-ghost !py-1" :disabled="pageNo >= totalPages" @click="setQuery({ page: String(pageNo + 1) }, false)">Next</button>
        </div>
      </div>
    </div>

    <DetectionDrawer v-if="selected" :key="selected.id" :detection="selected" :can-edit="canEdit" @close="selected = null" @changed="onChanged" />
  </div>
</template>
