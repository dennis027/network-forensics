<script setup lang="ts">
// Allowlist and suppression entries. Entries are revoked, never deleted, so a report can
// always explain why a detection was hidden.
import { computed, onMounted, ref } from "vue";
import { api, ApiError, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";
import type { Rule, Suppression } from "@/api/analysis";
import { formatDateTime } from "@/utils/format";
import { useAuth } from "@/stores/auth";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";

const auth = useAuth();
const rows = ref<Suppression[]>([]);
const rules = ref<Rule[]>([]);
const investigations = ref<InvestigationListItem[]>([]);
const error = ref<string | null>(null);
const show = ref<"true" | "false" | "">("true");
const form = ref({ investigation: "", rule_id: "", ip: "", domain: "", reason: "", days: "" });
const canGlobal = computed(() => auth.isAdmin || auth.user?.role === "lead");
const canEdit = computed(() => auth.user?.role !== "viewer");

async function load() {
  const res = await api.get<Paginated<Suppression>>("/api/suppressions/", { page_size: 200, active: show.value || undefined });
  rows.value = res.results;
}

async function create() {
  error.value = null;
  const f = form.value;
  try {
    await api.post("/api/suppressions/", {
      investigation: f.investigation || null, rule_id: f.rule_id, ip: f.ip, domain: f.domain, reason: f.reason,
      expires_at: f.days ? new Date(Date.now() + Number(f.days) * 86400_000).toISOString() : null,
    });
    form.value = { investigation: f.investigation, rule_id: "", ip: "", domain: "", reason: "", days: "" };
    await load();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not create the entry.";
  }
}

async function revoke(s: Suppression) {
  if (!confirm(`Revoke this entry? ${s.hidden_detections ?? 0} hidden detection(s) will reappear.`)) return;
  try {
    await api.del(`/api/suppressions/${s.id}/`);
    await load();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not revoke.";
  }
}

onMounted(async () => {
  const [inv, r] = await Promise.all([
    api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200 }),
    api.get<Rule[]>("/api/detection-rules/"),
  ]);
  investigations.value = inv.results;
  rules.value = r;
  if (!canGlobal.value && inv.results.length) form.value.investigation = inv.results[0].id;
  await load();
});
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Allowlist &amp; suppressions</h1>
        <p class="text-ink-400">Known-good activity that should not raise detections. Without a rule, an entry is an allowlist for every rule.</p>
      </div>
      <RouterLink to="/detections" class="btn-ghost">Back to detections</RouterLink>
    </header>
    <ErrorBanner :message="error" />

    <form v-if="canEdit" class="panel grid gap-3 p-4 md:grid-cols-3 xl:grid-cols-6" @submit.prevent="create">
      <div>
        <label class="label" for="s-scope">Scope</label>
        <select id="s-scope" v-model="form.investigation" class="input">
          <option v-if="canGlobal" value="">Global (all cases)</option>
          <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }}</option>
        </select>
      </div>
      <div>
        <label class="label" for="s-rule">Rule</label>
        <select id="s-rule" v-model="form.rule_id" class="input">
          <option value="">Any rule (allowlist)</option>
          <option v-for="r in rules" :key="r.id" :value="r.id">{{ r.name }}</option>
        </select>
      </div>
      <div><label class="label" for="s-ip">IP or CIDR</label><input id="s-ip" v-model="form.ip" class="input" placeholder="10.20.0.66 or 10.9.0.0/16" /></div>
      <div><label class="label" for="s-domain">Domain</label><input id="s-domain" v-model="form.domain" class="input" placeholder="updates.vendor.example" /></div>
      <div><label class="label" for="s-days">Expires (days)</label><input id="s-days" v-model="form.days" type="number" min="1" class="input" placeholder="never" /></div>
      <div class="md:col-span-3 xl:col-span-6 flex gap-2">
        <input v-model="form.reason" class="input" placeholder="Reason (required): who approved this and why it is expected" />
        <button class="btn-primary shrink-0" :disabled="!form.reason.trim()">Add entry</button>
      </div>
    </form>

    <div class="flex gap-2 text-xs">
      <button v-for="[v, label] in ([['true', 'Active'], ['false', 'Revoked / expired'], ['', 'All']] as const)" :key="v"
        :class="['btn-ghost !py-0.5', show === v && '!bg-ink-700']" @click="show = v; load()">{{ label }}</button>
    </div>

    <div class="panel overflow-x-auto">
      <table v-if="rows.length" class="w-full">
        <thead class="border-b border-ink-800"><tr>
          <th class="table-th">Scope</th><th class="table-th">Rule</th><th class="table-th">Matches</th><th class="table-th">Reason</th>
          <th class="table-th">Hidden</th><th class="table-th">Added</th><th class="table-th"></th>
        </tr></thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="s in rows" :key="s.id" :class="!s.is_active && 'opacity-50'">
            <td class="table-td">{{ s.case_number ?? "Global" }}</td>
            <td class="table-td mono text-xs">{{ s.rule_id || "any" }}</td>
            <td class="table-td mono text-xs">{{ [s.ip, s.domain].filter(Boolean).join(" · ") || "whole rule" }}</td>
            <td class="table-td max-w-md">{{ s.reason }}</td>
            <td class="table-td tabular-nums">{{ s.hidden_detections ?? 0 }}</td>
            <td class="table-td text-xs text-ink-400">
              {{ s.created_by }}, {{ formatDateTime(s.created_at) }}
              <div v-if="s.expires_at">expires {{ formatDateTime(s.expires_at) }}</div>
              <div v-if="s.revoked_at">revoked by {{ s.revoked_by }}</div>
            </td>
            <td class="table-td text-right"><button v-if="s.is_active && canEdit" class="btn-ghost !py-0.5 text-xs" @click="revoke(s)">Revoke</button></td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else icon="shield" title="No entries" description="Suppress a detection from its detail panel, or add an entry above." />
    </div>
  </div>
</template>
