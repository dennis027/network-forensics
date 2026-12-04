<script setup lang="ts">
// Threat hunting by stack counting: group a dataset by one field, look at the rare end,
// pivot into the explorer. Hunts can be saved and shared; a library of proven hunts is built in.
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";
import type { LibraryHunt, SavedHunt, StackResult } from "@/api/analysis";
import { formatDateTime, formatNumber } from "@/utils/format";
import AppIcon from "@/components/AppIcon.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";

const route = useRoute();
const router = useRouter();
const investigations = ref<InvestigationListItem[]>([]);
const library = ref<LibraryHunt[]>([]);
const fields = ref<Record<string, string[]>>({});
const saved = ref<SavedHunt[]>([]);
const result = ref<StackResult | null>(null);
const error = ref<string | null>(null);
const loading = ref(false);

const investigation = ref(String(route.query.investigation ?? ""));
const dataset = ref("http");
const field = ref("user_agent");
const order = ref<"common" | "rare">("rare");
const filterText = ref("");
const title = ref("Ad-hoc hunt");

const DATASETS = ["connections", "dns", "http", "tls", "files", "alerts"];
// Stack field → explorer query parameter for the pivot.
const PIVOT: Record<string, string> = {
  src_ip: "src_ip", dst_ip: "dst_ip", dst_port: "port", query: "query", host: "host", server_name: "server_name",
  sha256: "hash", signature_id: "signature_id", method: "method", user_agent: "user_agent", rcode_name: "rcode_name",
  qtype_name: "qtype_name", conn_state: "conn_state", proto: "proto", service: "service", mime_type: "mime_type",
  status_code: "status_code", version: "version", cert_fingerprint: "cert_fingerprint", uri: "uri",
};

function parseFilters(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of filterText.value.split(/[\n&]/)) {
    const [k, ...rest] = line.split("=");
    if (k?.trim() && rest.length) out[k.trim()] = rest.join("=").trim();
  }
  return out;
}

async function run() {
  if (!investigation.value) return;
  loading.value = true;
  error.value = null;
  try {
    result.value = await api.get<StackResult>("/api/telemetry/stack/", {
      ...parseFilters(), investigation: investigation.value, dataset: dataset.value, field: field.value, order: order.value, limit: 100,
    });
  } catch (e) {
    result.value = null;
    error.value = e instanceof ApiError ? e.fieldMessage() : "Hunt failed.";
  } finally {
    loading.value = false;
  }
}

function load(h: { name: string; dataset: string; stack_field: string; params: Record<string, string | number>; order?: "common" | "rare" }) {
  title.value = h.name;
  dataset.value = h.dataset;
  field.value = h.stack_field || (fields.value[h.dataset] ?? [])[0];
  order.value = h.order ?? "common";
  filterText.value = Object.entries(h.params).map(([k, v]) => `${k}=${v}`).join("\n");
  run();
}

async function save() {
  const name = prompt("Name this hunt", title.value);
  if (!name) return;
  try {
    const h = await api.post<SavedHunt>("/api/telemetry/hunts/", {
      name, dataset: dataset.value, stack_field: field.value, params: { ...parseFilters(), order: order.value }, shared: confirm("Share with the team?"),
    });
    saved.value = [...saved.value, h];
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not save.";
  }
}

async function remove(h: SavedHunt) {
  await api.del(`/api/telemetry/hunts/${h.id}/`);
  saved.value = saved.value.filter((x) => x.id !== h.id);
}

function openSaved(h: SavedHunt) {
  const { order: o, ...params } = h.params;
  load({ ...h, params, order: (o as "common" | "rare") ?? "common" });
}

function pivot(value: unknown) {
  const tab = dataset.value;
  const param = PIVOT[field.value] ?? "q";
  router.push({ path: "/traffic", query: { investigation: investigation.value, tab, ...parseFilters(), [param]: String(value) } });
}

const maxCount = computed(() => Math.max(1, ...(result.value?.rows.map((r) => r.count) ?? [1])));
watch(dataset, (d) => {
  if (!(fields.value[d] ?? []).includes(field.value)) field.value = (fields.value[d] ?? [])[0];
});

onMounted(async () => {
  const [inv, lib, hunts] = await Promise.all([
    api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200, ordering: "-updated_at" }),
    api.get<{ hunts: LibraryHunt[]; fields: Record<string, string[]> }>("/api/telemetry/hunt-library/"),
    api.get<Paginated<SavedHunt>>("/api/telemetry/hunts/", { page_size: 200 }),
  ]);
  investigations.value = inv.results;
  library.value = lib.hunts;
  fields.value = lib.fields;
  saved.value = hunts.results;
  if (!investigation.value && inv.results.length) investigation.value = inv.results[0].id;
  if (investigation.value) run();
});
</script>

<template>
  <div class="flex min-h-full">
    <aside class="w-72 shrink-0 space-y-5 border-r border-ink-800 p-4">
      <div>
        <h2 class="panel-title mb-2">Hunt library</h2>
        <ul class="space-y-1">
          <li v-for="h in library" :key="h.key">
            <button class="w-full rounded px-2 py-1.5 text-left hover:bg-ink-800" :title="h.description" @click="load(h)">
              <div class="text-ink-100">{{ h.name }}</div>
              <div class="text-[11px] text-ink-500">{{ h.dataset }} · {{ h.stack_field }} · {{ h.order }}</div>
            </button>
          </li>
        </ul>
      </div>
      <div>
        <h2 class="panel-title mb-2">Saved hunts</h2>
        <p v-if="!saved.length" class="text-xs text-ink-500">Save a hunt to re-run it on any case.</p>
        <ul class="space-y-1">
          <li v-for="h in saved" :key="h.id" class="group flex items-center gap-1">
            <button class="min-w-0 flex-1 truncate rounded px-2 py-1 text-left hover:bg-ink-800" @click="openSaved(h)">
              {{ h.name }} <span class="text-[11px] text-ink-500">{{ h.shared ? `· ${h.owner}` : "" }}</span>
            </button>
            <button v-if="h.editable" class="invisible text-ink-500 hover:text-red-300 group-hover:visible" aria-label="Delete" @click="remove(h)"><AppIcon name="x" :size="14" /></button>
          </li>
        </ul>
      </div>
    </aside>

    <div class="min-w-0 flex-1 space-y-5 px-4 py-6 sm:px-8">
      <header class="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 class="page-title">Threat Hunting</h1>
          <p class="text-ink-400">Stack counting: group records by one field and start at the rare end. Click a value to see its records.</p>
        </div>
        <select v-model="investigation" class="input w-72" aria-label="Investigation" @change="run">
          <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
        </select>
      </header>

      <form class="panel grid gap-3 p-4 md:grid-cols-[repeat(3,minmax(0,1fr))_2fr_auto]" @submit.prevent="run">
        <div>
          <label class="label" for="h-ds">Dataset</label>
          <select id="h-ds" v-model="dataset" class="input"><option v-for="d in DATASETS" :key="d">{{ d }}</option></select>
        </div>
        <div>
          <label class="label" for="h-field">Group by</label>
          <select id="h-field" v-model="field" class="input"><option v-for="f in fields[dataset] ?? []" :key="f">{{ f }}</option></select>
        </div>
        <div>
          <label class="label" for="h-order">Order</label>
          <select id="h-order" v-model="order" class="input"><option value="rare">Rarest first</option><option value="common">Most common first</option></select>
        </div>
        <div>
          <label class="label" for="h-filters">Filters (explorer parameters, one per line)</label>
          <textarea id="h-filters" v-model="filterText" rows="1" class="input mono" placeholder="user_agent=powershell" />
        </div>
        <div class="flex items-end gap-2">
          <button class="btn-primary" :disabled="!investigation"><AppIcon name="play" /> Run</button>
          <button type="button" class="btn-ghost" @click="save">Save</button>
        </div>
      </form>

      <ErrorBanner :message="error" />
      <EmptyState v-if="!investigations.length" icon="hunt" title="No investigations" description="Hunting runs over the analysed captures of one investigation." />

      <div v-else-if="result" class="panel overflow-x-auto">
        <div class="panel-header">
          <span class="panel-title">{{ title }}</span>
          <span class="text-xs text-ink-400">{{ formatNumber(result.records) }} records · {{ formatNumber(result.distinct) }} distinct {{ result.field }}</span>
        </div>
        <table v-if="result.rows.length" class="w-full">
          <thead class="border-b border-ink-800"><tr>
            <th class="table-th">{{ result.field }}</th><th class="table-th w-1/3">Count</th><th class="table-th">Hosts</th><th class="table-th">First → last (UTC)</th>
          </tr></thead>
          <tbody class="divide-y divide-ink-800">
            <tr v-for="r in result.rows" :key="String(r.value)" class="hover:bg-ink-850">
              <td class="table-td mono max-w-xl break-all">
                <button class="text-left text-accent-400 hover:underline" @click="pivot(r.value)">{{ r.value === "" || r.value === null ? "(empty)" : r.value }}</button>
              </td>
              <td class="table-td">
                <div class="flex items-center gap-2">
                  <div class="h-2 rounded bg-accent-600/60" :style="{ width: `${Math.max(2, (r.count / maxCount) * 100)}%` }" />
                  <span class="tabular-nums text-xs">{{ formatNumber(r.count) }}</span>
                </div>
              </td>
              <td class="table-td tabular-nums text-xs">{{ r.hosts ?? "—" }}</td>
              <td class="table-td mono whitespace-nowrap text-xs text-ink-400">{{ formatDateTime(r.first) }} → {{ formatDateTime(r.last).slice(11) }}</td>
            </tr>
          </tbody>
        </table>
        <EmptyState v-else icon="hunt" title="Nothing matched" description="Loosen the filters, or check that the captures have been analysed." />
      </div>
      <p v-else-if="loading" class="text-ink-400">Running…</p>
    </div>
  </div>
</template>
