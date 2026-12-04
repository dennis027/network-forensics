<script setup lang="ts">
// Traffic Explorer: every telemetry table, scoped to one investigation. All state lives in
// the URL, so any view can deep-link here (e.g. a detection's "show connections" button).
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { Evidence, InvestigationListItem } from "@/api/types";
import { TABS, type Row, type TabDef, type TelemetrySummary } from "@/api/telemetry";
import { formatBytes, formatDateTime, formatNumber } from "@/utils/format";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import RowDetailDrawer from "@/components/RowDetailDrawer.vue";

const route = useRoute();
const router = useRouter();

const investigations = ref<InvestigationListItem[]>([]);
const evidence = ref<Evidence[]>([]);
const summary = ref<TelemetrySummary | null>(null);
const page = ref<Paginated<Row> | null>(null);
const error = ref<string | null>(null);
const loading = ref(false);
const selected = ref<Row | null>(null);

const q = computed(() => route.query as Record<string, string | undefined>);
const investigationId = computed(() => q.value.investigation ?? "");
const tab = computed<TabDef>(() => TABS.find((t) => t.key === q.value.tab) ?? TABS[0]);
const pageNo = computed(() => Number(q.value.page ?? 1));

// Local, editable copy of the filters; applied to the URL on submit.
const draft = ref<Record<string, string>>({});
function syncDraft() {
  draft.value = Object.fromEntries(tab.value.filters.map((f) => [f.param, q.value[f.param] ?? ""]));
  // Pivots may set params that have no filter box on this tab (host, uid, …): keep them visible.
  for (const k of extraParams.value) draft.value[k] = q.value[k] ?? "";
}
const RESERVED = new Set(["investigation", "evidence", "tab", "page", "ordering"]);
const extraParams = computed(() =>
  Object.keys(q.value).filter((k) => !RESERVED.has(k) && !tab.value.filters.some((f) => f.param === k)),
);

function setQuery(patch: Record<string, string | undefined>, resetPage = true) {
  const next: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...q.value, ...patch, ...(resetPage ? { page: undefined } : {}) })) {
    if (v !== undefined && v !== "") next[k] = String(v);
  }
  router.replace({ query: next });
}

function selectTab(key: string) {
  // Filters are per-tab; keep the scope (investigation/evidence) and common filters.
  setQuery({ ...Object.fromEntries(Object.keys(q.value).filter((k) => !RESERVED.has(k)).map((k) => [k, undefined])),
    ip: q.value.ip, q: undefined, tab: key });
}

function applyFilters() {
  setQuery({ ...draft.value });
}

function clearFilters() {
  setQuery(Object.fromEntries(Object.keys(q.value).filter((k) => !RESERVED.has(k)).map((k) => [k, undefined])));
}

function pivot(param: string, value: string) {
  if (!value || value === "undefined" || value === "null") return;
  setQuery({ [param]: value });
}

async function loadScope() {
  const res = await api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200, ordering: "-updated_at" });
  investigations.value = res.results;
  if (!investigationId.value && res.results.length) setQuery({ investigation: res.results[0].id });
}

async function loadInvestigation() {
  summary.value = null;
  evidence.value = [];
  if (!investigationId.value) return;
  try {
    const [ev, sm] = await Promise.all([
      api.get<Evidence[]>(`/api/investigations/${investigationId.value}/evidence/`),
      api.get<TelemetrySummary>("/api/telemetry/summary/", { investigation: investigationId.value, evidence: q.value.evidence }),
    ]);
    evidence.value = ev;
    summary.value = sm;
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not load investigation.";
  }
}

async function loadRows() {
  if (!investigationId.value) return;
  loading.value = true;
  error.value = null;
  try {
    const params: Record<string, string> = { page_size: "50" };
    for (const [k, v] of Object.entries(q.value)) if (k !== "tab" && v) params[k] = v;
    page.value = await api.get<Paginated<Row>>(tab.value.endpoint, params);
  } catch (e) {
    page.value = null;
    error.value = e instanceof ApiError ? e.fieldMessage() : "Query failed.";
  } finally {
    loading.value = false;
  }
}

onMounted(async () => {
  await loadScope();
  syncDraft();
  await Promise.all([loadInvestigation(), loadRows()]);
});
watch(() => [q.value.investigation, q.value.evidence], loadInvestigation);
watch(() => route.fullPath, () => {
  syncDraft();
  loadRows();
});

const evidenceName = (id: string) => evidence.value.find((e) => e.id === id)?.display_name ?? id.slice(0, 8);
const totalPages = computed(() => (page.value ? Math.max(1, Math.ceil(page.value.count / 50)) : 1));
const hasFilters = computed(() => Object.keys(q.value).some((k) => !RESERVED.has(k)));
const analysedCount = computed(() => evidence.value.filter((e) => e.analysis?.status === "succeeded").length);
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Traffic Explorer</h1>
        <p class="text-ink-400">Zeek-derived connection and protocol records. Click a highlighted value to pivot on it.</p>
      </div>
      <div class="flex flex-wrap gap-2">
        <select
          class="input w-72"
          aria-label="Investigation"
          :value="investigationId"
          @change="setQuery({ investigation: ($event.target as HTMLSelectElement).value, evidence: undefined })"
        >
          <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
        </select>
        <select
          class="input w-56"
          aria-label="Evidence"
          :value="q.evidence ?? ''"
          @change="setQuery({ evidence: ($event.target as HTMLSelectElement).value || undefined })"
        >
          <option value="">All evidence ({{ evidence.length }})</option>
          <option v-for="e in evidence" :key="e.id" :value="e.id">{{ e.display_name }}</option>
        </select>
      </div>
    </header>

    <EmptyState
      v-if="!investigations.length"
      icon="traffic"
      title="No investigations"
      description="Create an investigation and add a capture; analysed traffic appears here."
    />

    <template v-else>
      <section v-if="summary" class="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <div class="panel p-3">
          <div class="text-[11px] uppercase tracking-wider text-ink-400">Connections</div>
          <div class="text-2xl font-semibold">{{ formatNumber(summary.counts.connections) }}</div>
          <div class="text-xs text-ink-500">{{ analysedCount }}/{{ evidence.length }} captures analysed</div>
        </div>
        <div class="panel p-3">
          <div class="text-[11px] uppercase tracking-wider text-ink-400">Volume</div>
          <div class="text-2xl font-semibold">{{ formatBytes(summary.total_bytes) }}</div>
          <div class="text-xs text-ink-500">{{ formatNumber(summary.unique_hosts) }} hosts</div>
        </div>
        <div class="panel p-3 xl:col-span-1">
          <div class="text-[11px] uppercase tracking-wider text-ink-400">Time span (UTC)</div>
          <div class="mono mt-1 text-ink-200">{{ formatDateTime(summary.first_seen) }}</div>
          <div class="mono text-ink-200">{{ formatDateTime(summary.last_seen) }}</div>
        </div>
        <div class="panel p-3">
          <div class="text-[11px] uppercase tracking-wider text-ink-400">Top talkers (bytes)</div>
          <ul class="mt-1 space-y-0.5">
            <li v-for="t in summary.top_talkers.slice(0, 3)" :key="t.src_ip" class="flex justify-between gap-2">
              <button class="mono text-accent-400 hover:underline" @click="pivot('ip', t.src_ip)">{{ t.src_ip }}</button>
              <span class="text-xs text-ink-400">{{ formatBytes(t.bytes) }}</span>
            </li>
          </ul>
        </div>
        <div class="panel p-3">
          <div class="text-[11px] uppercase tracking-wider text-ink-400">Services</div>
          <div class="mt-1 flex flex-wrap gap-1">
            <button
              v-for="sv in summary.services.slice(0, 8)"
              :key="sv.service"
              class="rounded bg-ink-800 px-1.5 py-0.5 text-xs text-ink-200 hover:bg-ink-700"
              @click="setQuery({ tab: 'connections', service: sv.service })"
            >
              {{ sv.service }} <span class="text-ink-500">{{ sv.connections }}</span>
            </button>
          </div>
        </div>
      </section>

      <nav class="flex flex-wrap gap-1 border-b border-ink-700" role="tablist">
        <button
          v-for="t in TABS"
          :key="t.key"
          role="tab"
          :aria-selected="tab.key === t.key"
          :class="['-mb-px border-b-2 px-3 py-2 text-sm', tab.key === t.key ? 'border-accent-500 text-ink-100' : 'border-transparent text-ink-400 hover:text-ink-200']"
          @click="selectTab(t.key)"
        >
          {{ t.label }}
          <span v-if="summary" class="ml-1 text-xs text-ink-500">{{ formatNumber(summary.counts[t.countKey]) }}</span>
        </button>
      </nav>

      <form class="flex flex-wrap items-end gap-2" @submit.prevent="applyFilters">
        <div v-for="f in tab.filters" :key="f.param">
          <label class="label" :for="`f-${f.param}`">{{ f.label }}</label>
          <select v-if="f.options" :id="`f-${f.param}`" v-model="draft[f.param]" class="input w-32">
            <option value="">Any</option>
            <option v-for="o in f.options" :key="o" :value="o">{{ o }}</option>
          </select>
          <input v-else :id="`f-${f.param}`" v-model="draft[f.param]" class="input w-44" :placeholder="f.placeholder" />
        </div>
        <div v-for="k in extraParams" :key="k">
          <label class="label" :for="`f-${k}`">{{ k }}</label>
          <input :id="`f-${k}`" v-model="draft[k]" class="input w-44" />
        </div>
        <div>
          <label class="label" for="f-ordering">Sort</label>
          <select id="f-ordering" class="input w-36" :value="q.ordering ?? ''" @change="setQuery({ ordering: ($event.target as HTMLSelectElement).value })">
            <option value="">Time ↑</option>
            <option v-for="o in tab.ordering.filter((o) => o !== 'ts')" :key="o" :value="o">{{ o.startsWith("-") ? `${o.slice(1)} ↓` : `${o} ↑` }}</option>
          </select>
        </div>
        <button class="btn-primary">Apply</button>
        <button v-if="hasFilters" type="button" class="btn-ghost" @click="clearFilters">Clear</button>
      </form>

      <ErrorBanner :message="error" />

      <div class="panel overflow-x-auto">
        <table v-if="page && page.results.length" class="w-full">
          <thead class="border-b border-ink-800">
            <tr>
              <th v-for="c in tab.columns" :key="c.key" class="table-th whitespace-nowrap">{{ c.label }}</th>
              <th v-if="!q.evidence && evidence.length > 1" class="table-th">Evidence</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-ink-800">
            <tr v-for="r in page.results" :key="r.id" class="cursor-pointer hover:bg-ink-850" @click="selected = r">
              <td
                v-for="c in tab.columns"
                :key="c.key"
                :class="['table-td !py-1.5', c.mono ? 'mono' : '', c.wrap ? 'max-w-xs break-all' : 'whitespace-nowrap']"
              >
                <button
                  v-if="c.pivot && c.value(r) !== '—'"
                  class="text-left text-accent-400 hover:underline"
                  :title="`Filter by ${c.pivot.param} = ${c.pivot.raw(r)}`"
                  @click.stop="pivot(c.pivot.param, c.pivot.raw(r))"
                >{{ c.value(r) }}</button>
                <template v-else>{{ c.value(r) }}</template>
              </td>
              <td v-if="!q.evidence && evidence.length > 1" class="table-td whitespace-nowrap !py-1.5 text-xs text-ink-400">{{ evidenceName(r.evidence) }}</td>
            </tr>
          </tbody>
        </table>
        <EmptyState
          v-else-if="!loading"
          icon="traffic"
          title="No records"
          :description="hasFilters ? 'Nothing matches these filters.' : 'No analysed traffic for this scope yet. Add a capture and wait for analysis to finish.'"
        />
        <div v-if="page && page.count > 50" class="flex items-center justify-between border-t border-ink-700 px-4 py-2 text-xs text-ink-400">
          <span>{{ formatNumber(page.count) }} records · page {{ pageNo }} of {{ formatNumber(totalPages) }}</span>
          <div class="flex gap-2">
            <button class="btn-ghost !py-1" :disabled="pageNo <= 1" @click="setQuery({ page: String(pageNo - 1) }, false)">Previous</button>
            <button class="btn-ghost !py-1" :disabled="pageNo >= totalPages" @click="setQuery({ page: String(pageNo + 1) }, false)">Next</button>
          </div>
        </div>
      </div>
    </template>

    <RowDetailDrawer v-if="selected" :row="selected" :kind="tab.key" :evidence-name="evidenceName(selected.evidence)" @close="selected = null" @pivot="(p, v) => { selected = null; pivot(p, v); }" />
  </div>
</template>
