<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useRouter } from "vue-router";
import { api } from "@/api/client";
import { SEVERITIES, type DetectionSummary } from "@/api/analysis";
import SeverityBadge from "@/components/SeverityBadge.vue";
import AppIcon from "@/components/AppIcon.vue";
import StatCard from "@/components/StatCard.vue";
import type { DashboardSummary, InvestigationStatus } from "@/api/types";
import { useAuth } from "@/stores/auth";
import { describeAction, relativeTime } from "@/utils/format";
import { STATUS_ORDER } from "@/utils/workflow";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import CreateInvestigationModal from "@/components/CreateInvestigationModal.vue";

const auth = useAuth();
const router = useRouter();
const data = ref<DashboardSummary | null>(null);
const error = ref<string | null>(null);
const showCreate = ref(false);

const STATUS_COLOR: Record<InvestigationStatus, string> = {
  open: "bg-sky-400",
  investigating: "bg-blue-500",
  escalated: "bg-red-500",
  contained: "bg-amber-400",
  resolved: "bg-emerald-500",
  closed: "bg-ink-500",
};

const tiles = computed(() => {
  const inv = data.value?.investigations;
  if (!inv) return [];
  const p = inv.active_by_priority;
  return [
    { label: "Active investigations", value: inv.active, hint: `${inv.total} total`, icon: "folder", tone: "blue" as const },
    { label: "Escalated", value: inv.by_status.escalated, hint: "awaiting decision", icon: "alert", tone: "violet" as const },
    { label: "Critical / high (active)", value: (p.critical ?? 0) + (p.high ?? 0), hint: `${p.critical ?? 0} critical`, icon: "shield", tone: "rose" as const },
    { label: "Contained", value: inv.by_status.contained, hint: "pending resolution", icon: "check", tone: "green" as const },
  ];
});

const detections = ref<DetectionSummary | null>(null);

onMounted(async () => {
  try {
    data.value = await api.get<DashboardSummary>("/api/dashboard/summary/");
    detections.value = await api.get<DetectionSummary>("/api/detections/summary/").catch(() => null);
  } catch {
    error.value = "Could not load the dashboard.";
  }
});
</script>

<template>
  <div class="page">
    <header class="flex items-end justify-between">
      <div>
        <h1 class="page-title">Security operations</h1>
        <p class="text-ink-400">Investigations you can access, and what changed recently.</p>
      </div>
      <button v-if="auth.user?.permissions.can_create_investigations" class="btn-primary" @click="showCreate = true"><AppIcon name="plus" /> New investigation</button>
    </header>

    <ErrorBanner :message="error" />

    <template v-if="data">
      <section class="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatCard v-for="t in tiles" :key="t.label" :label="t.label" :value="t.value" :sub="t.hint" :icon="t.icon" :tone="t.tone" />
      </section>

      <section v-if="detections && detections.total" class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Detections across your investigations</h2>
          <RouterLink to="/detections" class="text-xs text-accent-400 hover:underline">Open queue</RouterLink>
        </div>
        <div class="flex flex-wrap items-center gap-3 p-4">
          <RouterLink v-for="s in SEVERITIES" :key="s" :to="{ path: '/detections', query: { severity: s } }"
            class="flex items-center gap-2 rounded bg-ink-850 px-3 py-2 hover:bg-ink-800">
            <SeverityBadge :severity="s" /><span class="text-lg font-semibold tabular-nums">{{ detections.by_severity[s] ?? 0 }}</span>
          </RouterLink>
          <RouterLink :to="{ path: '/detections', query: { status: 'open,investigating', severity: 'critical,high' } }"
            :class="['ml-auto text-sm', detections.open_high ? 'text-orange-300' : 'text-ink-400']">
            {{ detections.open_high }} high/critical awaiting a verdict →
          </RouterLink>
        </div>
      </section>

      <section class="grid gap-4 xl:grid-cols-3">
        <div class="panel xl:col-span-1">
          <div class="panel-header"><h2 class="panel-title">Case pipeline</h2></div>
          <div class="space-y-3 p-4">
            <div v-if="data.investigations.total" class="flex h-2.5 overflow-hidden rounded-full bg-ink-800">
              <div
                v-for="s in STATUS_ORDER"
                :key="s"
                :class="STATUS_COLOR[s]"
                :style="{ width: `${(data.investigations.by_status[s] / data.investigations.total) * 100}%` }"
              />
            </div>
            <ul class="space-y-1.5">
              <li v-for="s in STATUS_ORDER" :key="s" class="flex items-center gap-2">
                <span :class="['h-2 w-2 rounded-full', STATUS_COLOR[s]]" />
                <span class="capitalize text-ink-300">{{ s }}</span>
                <span class="ml-auto tabular-nums text-ink-100">{{ data.investigations.by_status[s] }}</span>
              </li>
            </ul>
          </div>
        </div>

        <div class="panel xl:col-span-2">
          <div class="panel-header"><h2 class="panel-title">Recent case activity</h2></div>
          <ul v-if="data.recent_activity.length" class="divide-y divide-ink-800">
            <li
              v-for="e in data.recent_activity"
              :key="e.id"
              class="flex cursor-pointer items-center gap-3 px-4 py-2.5 hover:bg-ink-850"
              @click="e.investigation && router.push(`/investigations/${e.investigation}`)"
            >
              <span class="mono text-accent-400">{{ e.case_number }}</span>
              <span class="text-ink-200"><span class="font-medium text-ink-100">{{ e.actor_username || "system" }}</span> {{ describeAction(e.action, e.details) }}</span>
              <span class="ml-auto whitespace-nowrap text-xs text-ink-500" :title="e.timestamp">{{ relativeTime(e.timestamp) }}</span>
            </li>
          </ul>
          <EmptyState v-else icon="folder" title="No case activity yet" description="Open an investigation to start tracking evidence, findings and decisions." />
        </div>
      </section>
    </template>

    <CreateInvestigationModal v-if="showCreate" @close="showCreate = false" @created="(i) => router.push(`/investigations/${i.id}`)" />
  </div>
</template>
