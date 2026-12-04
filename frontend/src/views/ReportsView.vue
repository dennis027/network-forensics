<script setup lang="ts">
// Reports across the caller's investigations. A draft is a living view of the case; a final
// report is a frozen, SHA-256-sealed snapshot.
import { onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";
import type { Report } from "@/api/analysis";
import { formatDateTime } from "@/utils/format";
import { useAuth } from "@/stores/auth";
import AppIcon from "@/components/AppIcon.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import ModalDialog from "@/components/ModalDialog.vue";

const route = useRoute();
const router = useRouter();
const auth = useAuth();
const reports = ref<Report[]>([]);
const investigations = ref<InvestigationListItem[]>([]);
const error = ref<string | null>(null);
const creating = ref(false);
const draft = ref({ investigation: String(route.query.investigation ?? ""), title: "" });

async function load() {
  const res = await api.get<Paginated<Report>>("/api/reports/", { page_size: 200, ordering: "-updated_at" });
  reports.value = res.results;
}

async function create() {
  error.value = null;
  try {
    const inv = investigations.value.find((i) => i.id === draft.value.investigation);
    const r = await api.post<Report>("/api/reports/", {
      investigation: draft.value.investigation,
      title: draft.value.title.trim() || `${inv?.case_number ?? ""} findings report`,
    });
    router.push(`/reports/${r.id}`);
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not create the report.";
  }
}

onMounted(async () => {
  const [, inv] = await Promise.all([
    load(),
    api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200, ordering: "-updated_at" }),
  ]);
  investigations.value = inv.results;
  if (!draft.value.investigation && inv.results.length) draft.value.investigation = inv.results[0].id;
  if (route.query.new) creating.value = true;
});
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Reports</h1>
        <p class="text-ink-400">Findings reports with methodology, evidence integrity and chain of custody. Export as PDF, JSON or CSV.</p>
      </div>
      <button v-if="auth.user?.role !== 'viewer'" class="btn-primary" :disabled="!investigations.length" @click="creating = true">
        <AppIcon name="plus" /> New report
      </button>
    </header>
    <ErrorBanner :message="error" />

    <div class="panel overflow-x-auto">
      <table v-if="reports.length" class="w-full">
        <thead class="border-b border-ink-800"><tr>
          <th class="table-th">Report</th><th class="table-th">Investigation</th><th class="table-th">Status</th>
          <th class="table-th">Updated</th><th class="table-th">Integrity</th>
        </tr></thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="r in reports" :key="r.id" class="cursor-pointer hover:bg-ink-850" @click="router.push(`/reports/${r.id}`)">
            <td class="table-td font-medium text-ink-100">{{ r.title }}<div class="text-xs font-normal text-ink-500">by {{ r.created_by }}</div></td>
            <td class="table-td">{{ r.case_number }} · {{ r.investigation_title }}</td>
            <td class="table-td">
              <span :class="['rounded px-1.5 py-0.5 text-[11px]', r.status === 'final' ? 'bg-emerald-900/50 text-emerald-300' : 'bg-ink-700 text-ink-300']">{{ r.status }}</span>
            </td>
            <td class="table-td whitespace-nowrap text-xs">{{ formatDateTime(r.finalized_at ?? r.updated_at) }}</td>
            <td class="table-td mono text-xs text-ink-400">{{ r.snapshot_sha256 ? `${r.snapshot_sha256.slice(0, 16)}…` : "—" }}</td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else icon="report" title="No reports yet" description="Create a report from an investigation once findings have been triaged." />
    </div>

    <ModalDialog v-if="creating" title="New report" @close="creating = false">
      <form class="space-y-3" @submit.prevent="create">
        <div>
          <label class="label" for="r-inv">Investigation</label>
          <select id="r-inv" v-model="draft.investigation" class="input" required>
            <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
          </select>
        </div>
        <div>
          <label class="label" for="r-title">Title</label>
          <input id="r-title" v-model="draft.title" class="input" maxlength="200" placeholder="Findings report" />
        </div>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn-ghost" @click="creating = false">Cancel</button>
          <button class="btn-primary">Create draft</button>
        </div>
      </form>
    </ModalDialog>
  </div>
</template>
