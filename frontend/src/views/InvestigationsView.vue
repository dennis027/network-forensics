<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { api, type Paginated } from "@/api/client";
import type { DashboardSummary, InvestigationListItem } from "@/api/types";
import { useAuth } from "@/stores/auth";
import { formatDateTime, relativeTime } from "@/utils/format";
import { STATUS_ORDER } from "@/utils/workflow";
import StatusBadge from "@/components/StatusBadge.vue";
import PriorityBadge from "@/components/PriorityBadge.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import CreateInvestigationModal from "@/components/CreateInvestigationModal.vue";
import AppIcon from "@/components/AppIcon.vue";
import SegmentedTabs from "@/components/SegmentedTabs.vue";
import StatCard from "@/components/StatCard.vue";
import UserAvatar from "@/components/UserAvatar.vue";

const auth = useAuth();
const router = useRouter();
const page = ref<Paginated<InvestigationListItem> | null>(null);
const pageNo = ref(1);
const search = ref("");
const status = ref("");
const priority = ref("");
const loading = ref(false);
const error = ref<string | null>(null);
const showCreate = ref(false);
let debounce: ReturnType<typeof setTimeout> | undefined;

async function load() {
  loading.value = true;
  error.value = null;
  try {
    page.value = await api.get<Paginated<InvestigationListItem>>("/api/investigations/", {
      page: pageNo.value,
      search: search.value,
      status: status.value,
      priority: priority.value,
      ordering: "-updated_at",
    });
  } catch {
    error.value = "Could not load investigations.";
  } finally {
    loading.value = false;
  }
}

watch([status, priority], () => {
  pageNo.value = 1;
  load();
});
watch(search, () => {
  clearTimeout(debounce);
  debounce = setTimeout(() => {
    pageNo.value = 1;
    load();
  }, 250);
});
watch(pageNo, load);
const summary = ref<DashboardSummary["investigations"] | null>(null);
onMounted(async () => {
  load();
  summary.value = (await api.get<DashboardSummary>("/api/dashboard/summary/").catch(() => null))?.investigations ?? null;
});

const tabs = computed(() => [
  { value: "", label: "All", count: summary.value?.total ?? null },
  ...STATUS_ORDER.map((st) => ({ value: st, label: st[0].toUpperCase() + st.slice(1), count: summary.value?.by_status[st] ?? null })),
]);
const highActive = computed(() => (summary.value?.active_by_priority.critical ?? 0) + (summary.value?.active_by_priority.high ?? 0));

const totalPages = () => (page.value ? Math.max(1, Math.ceil(page.value.count / 25)) : 1);
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Investigations</h1>
        <p class="page-subtitle">Every case you lead, belong to or opened, and where it stands.</p>
      </div>
      <button v-if="auth.user?.permissions.can_create_investigations" class="btn-primary" @click="showCreate = true">
        <AppIcon name="plus" /> New investigation
      </button>
    </header>

    <section v-if="summary" class="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatCard label="Investigations" :value="summary.total" icon="folder" tone="blue" />
      <StatCard label="Active" :value="summary.active" icon="hunt" tone="green" :sub="`${summary.by_status.closed} closed`" />
      <StatCard label="Escalated" :value="summary.by_status.escalated" icon="alert" tone="violet" sub="awaiting a decision" />
      <StatCard label="Critical / high, active" :value="highActive" icon="shield" tone="rose"
        :sub="summary.active_by_priority.critical ? `${summary.active_by_priority.critical} critical` : undefined" />
    </section>

    <ErrorBanner :message="error" />

    <div class="panel overflow-hidden">
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-ink-700 p-4">
        <SegmentedTabs v-model="status" :options="tabs" />
        <div class="flex flex-wrap items-center gap-2">
          <select v-model="priority" class="input w-40" aria-label="Filter by priority">
            <option value="">Any priority</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <div class="relative w-72">
            <input v-model="search" class="input pr-9" placeholder="Search case number, title, summary" aria-label="Search investigations" />
            <AppIcon name="search" class="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-ink-400" />
          </div>
        </div>
      </div>
      <div class="overflow-x-auto">
        <table v-if="page && page.results.length" class="w-full">
          <thead class="border-b border-ink-700">
            <tr>
              <th class="table-th">Investigation</th>
              <th class="table-th">Status</th>
              <th class="table-th">Priority</th>
              <th class="table-th">Lead</th>
              <th class="table-th">Team</th>
              <th class="table-th">Updated</th>
              <th class="table-th" />
            </tr>
          </thead>
          <tbody class="divide-y divide-ink-700">
            <tr v-for="i in page.results" :key="i.id" class="cursor-pointer hover:bg-ink-850" @click="router.push(`/investigations/${i.id}`)">
              <td class="table-td">
                <div class="flex items-center gap-3">
                  <span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-accent-50 text-accent-400"><AppIcon name="folder" /></span>
                  <div class="min-w-0">
                    <div class="max-w-md truncate font-medium text-ink-100">{{ i.title }}</div>
                    <div class="mono text-xs text-ink-400">{{ i.case_number }}</div>
                  </div>
                </div>
              </td>
              <td class="table-td"><StatusBadge :status="i.status" /></td>
              <td class="table-td"><PriorityBadge :priority="i.priority" /></td>
              <td class="table-td">
                <div v-if="i.lead" class="flex items-center gap-2"><UserAvatar :name="i.lead.display_name" size="sm" /><span>{{ i.lead.display_name }}</span></div>
                <span v-else class="text-ink-400">Unassigned</span>
              </td>
              <td class="table-td tabular-nums">{{ i.member_count }} {{ i.member_count === 1 ? "member" : "members" }}</td>
              <td class="table-td whitespace-nowrap text-ink-400" :title="formatDateTime(i.updated_at)">{{ relativeTime(i.updated_at) }}</td>
              <td class="table-td text-right">
                <RouterLink :to="`/investigations/${i.id}`" class="btn-ghost !px-3 !py-1.5" @click.stop>Open</RouterLink>
              </td>
            </tr>
          </tbody>
        </table>
        <EmptyState
          v-else-if="!loading"
          icon="folder"
          :title="search || status || priority ? 'No investigations match these filters' : 'No investigations yet'"
          :description="search || status || priority ? 'Try clearing a filter.' : 'Create an investigation to attach evidence and track findings.'"
        />
        <div v-else class="p-8 text-center text-ink-400">Loading…</div>
      </div>
      <div v-if="page && page.count > 25" class="flex items-center justify-between border-t border-ink-700 px-4 py-3 text-ink-400">
        <span>{{ page.count }} investigations</span>
        <div class="flex items-center gap-2">
          <button class="btn-ghost !py-1.5" :disabled="!page.previous" @click="pageNo--">Previous</button>
          <span>Page {{ pageNo }} / {{ totalPages() }}</span>
          <button class="btn-ghost !py-1.5" :disabled="!page.next" @click="pageNo++">Next</button>
        </div>
      </div>
    </div>

    <CreateInvestigationModal v-if="showCreate" @close="showCreate = false" @created="(i) => router.push(`/investigations/${i.id}`)" />
  </div>
</template>
