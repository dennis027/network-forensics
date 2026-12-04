<script setup lang="ts">
import DownloadButton from "@/components/DownloadButton.vue";
// Indicator library: add or bulk-import IOCs (defanged is fine), see where each was sighted,
// and enrich public IPs on request. Adding an indicator retro-hunts every analysed capture.
import { computed, onMounted, ref } from "vue";
import { useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";
import type { Enrichment, Indicator, Sighting } from "@/api/analysis";
import { formatDateTime, formatNumber } from "@/utils/format";
import { useAuth } from "@/stores/auth";
import { usePoll } from "@/utils/poll";
import AppIcon from "@/components/AppIcon.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import ModalDialog from "@/components/ModalDialog.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";

const auth = useAuth();
const router = useRouter();
const poll = usePoll();
const canGlobal = computed(() => auth.isAdmin || auth.user?.role === "lead");
const canEdit = computed(() => auth.user?.role !== "viewer");

const page = ref<Paginated<Indicator> | null>(null);
const investigations = ref<InvestigationListItem[]>([]);
const filters = ref({ type: "", scope: "", seen: "", search: "" });
const error = ref<string | null>(null);
const notice = ref<string | null>(null);
const provider = ref<{ configured: boolean; provider: string } | null>(null);

const adding = ref(false);
const form = ref({ value: "", investigation: "", severity: "high", confidence: 70, source: "", description: "", tags: "" });
const importing = ref(false);
const bulk = ref({ text: "", investigation: "", severity: "high", source: "" });
const importResult = ref<{ created: number; duplicates: number; errors: string[] } | null>(null);

const selected = ref<Indicator | null>(null);
const sightings = ref<Sighting[]>([]);
const enrichment = ref<Enrichment | null>(null);

async function load() {
  const p: Record<string, string> = { page_size: "100" };
  if (filters.value.type) p.type = filters.value.type;
  if (filters.value.scope) p.scope = filters.value.scope;
  if (filters.value.seen) p.seen = "true";
  if (filters.value.search) p.search = filters.value.search;
  page.value = await api.get<Paginated<Indicator>>("/api/intel/indicators/", p);
}

async function addOne() {
  error.value = null;
  const f = form.value;
  try {
    await api.post("/api/intel/indicators/", {
      value: f.value, investigation: f.investigation || null, severity: f.severity, confidence: Number(f.confidence),
      source: f.source, description: f.description, tags: f.tags.split(",").map((t) => t.trim()).filter(Boolean),
    });
    adding.value = false;
    notice.value = "Indicator added. Every analysed capture in scope is being re-checked; matches appear as detections.";
    form.value.value = "";
    await load();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not add the indicator.";
  }
}

async function doImport() {
  error.value = null;
  try {
    importResult.value = await api.post("/api/intel/indicators/import/", {
      text: bulk.value.text, investigation: bulk.value.investigation || null, severity: bulk.value.severity, source: bulk.value.source,
    });
    await load();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Import failed.";
  }
}

async function open(i: Indicator) {
  selected.value = i;
  enrichment.value = null;
  sightings.value = await api.get<Sighting[]>(`/api/intel/indicators/${i.id}/sightings/`);
}

async function toggleActive(i: Indicator) {
  const updated = await api.patch<Indicator>(`/api/intel/indicators/${i.id}/`, { active: !i.active });
  selected.value = updated;
  await load();
}

async function enrich(refresh = false) {
  if (!selected.value) return;
  error.value = null;
  try {
    const row = await api.post<Enrichment>("/api/intel/enrich/", { type: "ip", value: selected.value.value, refresh });
    enrichment.value = row;
    if (row.status === "pending") {
      poll(async () => {
        enrichment.value = await api.get<Enrichment>(`/api/intel/enrichments/${row.id}/`);
        return enrichment.value.status !== "pending";
      }, 1500, 40);
    }
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Enrichment failed.";
  }
}

onMounted(async () => {
  const [inv, prov] = await Promise.all([
    api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200 }),
    api.get<{ configured: boolean; provider: string }>("/api/intel/enrich/"),
  ]);
  investigations.value = inv.results;
  provider.value = prov;
  if (!canGlobal.value && inv.results.length) {
    form.value.investigation = inv.results[0].id;
    bulk.value.investigation = inv.results[0].id;
  }
  await load();
});
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">IOC Intelligence</h1>
        <p class="text-ink-400">Known-bad IPs, networks, domains, URLs and file hashes. New indicators are matched retroactively against every analysed capture.</p>
      </div>
      <div class="flex gap-2">
        <DownloadButton class="btn-ghost" path="/api/intel/indicators/export/"><AppIcon name="download" /> Export CSV</DownloadButton>
        <button v-if="canEdit" class="btn-ghost" @click="importing = true; importResult = null">Bulk import</button>
        <button v-if="canEdit" class="btn-primary" @click="adding = true"><AppIcon name="plus" /> Add indicator</button>
      </div>
    </header>
    <p v-if="notice" class="rounded-md border border-accent-600/40 bg-accent-600/10 px-3 py-2 text-accent-200">{{ notice }}</p>
    <ErrorBanner :message="error" />

    <form class="flex flex-wrap items-end gap-2" @submit.prevent="load">
      <div>
        <label class="label" for="i-type">Type</label>
        <select id="i-type" v-model="filters.type" class="input w-32" @change="load">
          <option value="">Any</option>
          <option v-for="t in ['ip', 'cidr', 'domain', 'url', 'md5', 'sha1', 'sha256']" :key="t" :value="t">{{ t }}</option>
        </select>
      </div>
      <div>
        <label class="label" for="i-scope">Scope</label>
        <select id="i-scope" v-model="filters.scope" class="input w-36" @change="load">
          <option value="">Global + my cases</option>
          <option value="global">Global only</option>
        </select>
      </div>
      <label class="flex items-center gap-2 pb-2 text-xs text-ink-300"><input v-model="filters.seen" type="checkbox" true-value="1" false-value="" @change="load" /> Seen in my cases</label>
      <div>
        <label class="label" for="i-search">Search</label>
        <input id="i-search" v-model="filters.search" class="input w-56" placeholder="value, source, tag…" />
      </div>
      <button class="btn-primary">Search</button>
    </form>

    <div class="panel overflow-x-auto">
      <table v-if="page && page.results.length" class="w-full">
        <thead class="border-b border-ink-800"><tr>
          <th class="table-th">Type</th><th class="table-th">Value</th><th class="table-th">Severity</th><th class="table-th">Scope</th>
          <th class="table-th">Source</th><th class="table-th">Sightings</th><th class="table-th">Last seen</th>
        </tr></thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="i in page.results" :key="i.id" :class="['cursor-pointer hover:bg-ink-850', !i.active && 'opacity-50']" @click="open(i)">
            <td class="table-td text-xs uppercase text-ink-400">{{ i.type }}</td>
            <td class="table-td mono break-all">{{ i.value }}</td>
            <td class="table-td"><SeverityBadge :severity="i.severity" /></td>
            <td class="table-td text-xs">{{ i.case_number ?? "Global" }}</td>
            <td class="table-td text-xs text-ink-400">{{ i.source || "—" }}</td>
            <td :class="['table-td tabular-nums', i.sightings ? 'font-semibold text-orange-300' : 'text-ink-500']">{{ i.sightings }}</td>
            <td class="table-td mono text-xs">{{ formatDateTime(i.last_seen) }}</td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else icon="intel" title="No indicators" description="Add indicators from threat reports or your own findings; they are matched against every analysed capture." />
    </div>

    <ModalDialog v-if="adding" title="Add indicator" @close="adding = false">
      <form class="space-y-3" @submit.prevent="addOne">
        <div><label class="label" for="a-value">Value</label><input id="a-value" v-model="form.value" class="input mono" placeholder="203.0.113.50, evil[.]example, hxxp://…, SHA-256…" required /></div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="label" for="a-scope">Scope</label>
            <select id="a-scope" v-model="form.investigation" class="input">
              <option v-if="canGlobal" value="">Global library</option>
              <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
            </select>
          </div>
          <div>
            <label class="label" for="a-sev">Severity</label>
            <select id="a-sev" v-model="form.severity" class="input"><option v-for="s in ['critical', 'high', 'medium', 'low']" :key="s">{{ s }}</option></select>
          </div>
          <div><label class="label" for="a-conf">Confidence (0-100)</label><input id="a-conf" v-model="form.confidence" type="number" min="0" max="100" class="input" /></div>
          <div><label class="label" for="a-src">Source</label><input id="a-src" v-model="form.source" class="input" placeholder="Vendor report, feed…" /></div>
        </div>
        <div><label class="label" for="a-desc">Description</label><textarea id="a-desc" v-model="form.description" class="input" /></div>
        <div><label class="label" for="a-tags">Tags (comma-separated)</label><input id="a-tags" v-model="form.tags" class="input" placeholder="c2, apt-x" /></div>
        <div class="flex justify-end gap-2"><button type="button" class="btn-ghost" @click="adding = false">Cancel</button><button class="btn-primary">Add</button></div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="importing" title="Bulk import indicators" @close="importing = false">
      <form class="space-y-3" @submit.prevent="doImport">
        <p class="text-xs text-ink-400">One per line, optionally <span class="mono">value,description</span>. Lines starting with # are ignored. Types are detected automatically; defanged values are accepted.</p>
        <textarea v-model="bulk.text" class="input mono min-h-[200px]" placeholder="203.0.113.50,C2 server&#10;evil[.]example&#10;hxxp://198.51.100.23/dl/payload.exe" />
        <div class="grid grid-cols-3 gap-3">
          <select v-model="bulk.investigation" class="input" aria-label="Scope">
            <option v-if="canGlobal" value="">Global library</option>
            <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }}</option>
          </select>
          <select v-model="bulk.severity" class="input" aria-label="Severity"><option v-for="s in ['critical', 'high', 'medium', 'low']" :key="s">{{ s }}</option></select>
          <input v-model="bulk.source" class="input" placeholder="Source" aria-label="Source" />
        </div>
        <div v-if="importResult" class="rounded-md bg-ink-850 p-3 text-xs">
          <p>{{ importResult.created }} created, {{ importResult.duplicates }} already present, {{ importResult.errors.length }} rejected.</p>
          <ul class="mt-1 list-disc pl-4 text-amber-300"><li v-for="e in importResult.errors" :key="e">{{ e }}</li></ul>
        </div>
        <div class="flex justify-end gap-2"><button type="button" class="btn-ghost" @click="importing = false">Close</button><button class="btn-primary" :disabled="!bulk.text.trim()">Import</button></div>
      </form>
    </ModalDialog>

    <div v-if="selected" class="fixed inset-0 !m-0 z-40 flex justify-end bg-black/40" @mousedown.self="selected = null">
      <aside class="flex h-full w-full max-w-xl flex-col border-l border-ink-700 bg-ink-900 shadow-2xl" role="dialog" aria-modal="true" aria-label="Indicator">
        <header class="panel-header">
          <div class="min-w-0">
            <div class="flex items-center gap-2"><SeverityBadge :severity="selected.severity" /><span class="text-xs uppercase text-ink-400">{{ selected.type }}</span></div>
            <h2 class="mono mt-1 break-all font-semibold">{{ selected.value }}</h2>
          </div>
          <button class="text-ink-400 hover:text-ink-100" aria-label="Close" @click="selected = null"><AppIcon name="x" /></button>
        </header>
        <div class="flex-1 space-y-4 overflow-y-auto p-4">
          <dl class="grid grid-cols-[120px_1fr] gap-y-1 text-xs">
            <dt class="text-ink-400">Scope</dt><dd>{{ selected.case_number ?? "Global library" }}</dd>
            <dt class="text-ink-400">Source</dt><dd>{{ selected.source || "—" }}</dd>
            <dt class="text-ink-400">Confidence</dt><dd>{{ selected.confidence }}/100</dd>
            <dt class="text-ink-400">Tags</dt><dd>{{ selected.tags.join(", ") || "—" }}</dd>
            <dt class="text-ink-400">Added</dt><dd>{{ selected.created_by }}, {{ formatDateTime(selected.created_at) }}</dd>
            <dt class="text-ink-400">Status</dt><dd>{{ selected.active ? "Active" : "Inactive (not matched)" }}</dd>
          </dl>
          <p v-if="selected.description" class="text-ink-300">{{ selected.description }}</p>
          <button v-if="canEdit" class="btn-ghost !py-1 text-xs" @click="toggleActive(selected)">{{ selected.active ? "Deactivate" : "Reactivate" }}</button>

          <section>
            <h3 class="panel-title mb-2">Sightings in your cases</h3>
            <p v-if="!sightings.length" class="text-xs text-ink-500">Not seen in any analysed capture you can access.</p>
            <ul class="space-y-2">
              <li v-for="s in sightings" :key="s.id" class="rounded-md bg-ink-850 p-2 text-xs">
                <div class="flex justify-between"><span class="font-medium">{{ s.case_number }} · {{ s.evidence_name }}</span><span class="mono">{{ s.field }} ×{{ formatNumber(s.count) }}</span></div>
                <div class="text-ink-400">{{ formatDateTime(s.first_seen) }} → {{ formatDateTime(s.last_seen) }}</div>
                <div class="mono text-ink-300">{{ s.hosts.join(", ") }}</div>
                <button class="mt-1 text-accent-400 hover:underline" @click="router.push({ path: '/detections', query: { investigation: s.investigation, rule_id: 'ioc_match' } })">Open detections</button>
              </li>
            </ul>
          </section>

          <section v-if="selected.type === 'ip'" class="rounded-md border border-ink-700 p-3">
            <h3 class="panel-title mb-1">Reputation ({{ provider?.provider ?? "AbuseIPDB" }})</h3>
            <p v-if="!provider?.configured" class="text-xs text-ink-500">Enrichment is not configured on this server (ABUSEIPDB_API_KEY).</p>
            <template v-else>
              <p class="mb-2 text-xs text-ink-500">Sends this IP (and nothing else) to the provider. Internal and reserved addresses are never sent. Answers are cached.</p>
              <button v-if="canEdit" class="btn-ghost !py-1 text-xs" @click="enrich(false)">Look up</button>
              <div v-if="enrichment" class="mt-2 text-xs">
                <p v-if="enrichment.status === 'pending'" class="text-ink-400">Waiting for the provider…</p>
                <p v-else-if="enrichment.status === 'error'" class="text-red-300">{{ enrichment.error }}</p>
                <dl v-else class="grid grid-cols-[120px_1fr] gap-y-1">
                  <template v-for="(v, k) in enrichment.summary" :key="k"><dt class="text-ink-400">{{ k }}</dt><dd class="mono">{{ v ?? "—" }}</dd></template>
                  <dt class="text-ink-400">fetched</dt><dd>{{ formatDateTime(enrichment.fetched_at) }} <button class="ml-2 text-accent-400" @click="enrich(true)">refresh</button></dd>
                </dl>
              </div>
            </template>
          </section>
        </div>
      </aside>
    </div>
  </div>
</template>
