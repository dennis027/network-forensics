<script setup lang="ts">
import { onMounted, ref, watch } from "vue";
import { api, type Paginated } from "@/api/client";
import type { AuditEvent } from "@/api/types";
import { describeAction, formatDateTime } from "@/utils/format";
import ErrorBanner from "@/components/ErrorBanner.vue";

interface Verification { valid: boolean; events_checked: number; first_invalid_id: number | null; reason: string }

const page = ref<Paginated<AuditEvent> | null>(null);
const pageNo = ref(1);
const search = ref("");
const verification = ref<Verification | null>(null);
const verifying = ref(false);
const error = ref<string | null>(null);

async function load() {
  try {
    page.value = await api.get<Paginated<AuditEvent>>("/api/audit/events/", { page: pageNo.value, search: search.value, page_size: 50 });
  } catch {
    error.value = "Could not load the audit log.";
  }
}
async function verify() {
  verifying.value = true;
  try {
    verification.value = await api.get<Verification>("/api/audit/verify/");
  } finally {
    verifying.value = false;
  }
}
watch(search, () => { pageNo.value = 1; load(); });
watch(pageNo, load);
onMounted(load);
</script>

<template>
  <div class="page">
    <header class="flex items-end justify-between">
      <div>
        <h1 class="page-title">Audit Log</h1>
        <p class="text-ink-400">Append-only and hash-chained. Each event commits to the hash of the event before it.</p>
      </div>
      <button class="btn-ghost" :disabled="verifying" @click="verify">{{ verifying ? "Verifying…" : "Verify chain integrity" }}</button>
    </header>

    <div
      v-if="verification"
      :class="['rounded-md border px-3 py-2', verification.valid ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-red-500/40 bg-red-500/10 text-red-200']"
      role="status"
    >
      <template v-if="verification.valid">Chain intact: {{ verification.events_checked }} events verified.</template>
      <template v-else>Chain broken at event #{{ verification.first_invalid_id }} after {{ verification.events_checked }} valid events: {{ verification.reason }}</template>
    </div>
    <ErrorBanner :message="error" />

    <input v-model="search" class="input max-w-sm" placeholder="Search actor, action, target…" aria-label="Search audit log" />

    <div class="panel overflow-hidden">
      <table class="w-full">
        <thead class="border-b border-ink-700 bg-ink-850">
          <tr>
            <th class="table-th">#</th><th class="table-th">Time (UTC)</th><th class="table-th">Actor</th>
            <th class="table-th">Action</th><th class="table-th">Source IP</th><th class="table-th">Hash</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="e in page?.results ?? []" :key="e.id">
            <td class="table-td mono text-ink-400">{{ e.id }}</td>
            <td class="table-td mono whitespace-nowrap">{{ formatDateTime(e.timestamp) }}</td>
            <td class="table-td">{{ e.actor_username || "—" }}</td>
            <td class="table-td">
              <span class="mono text-accent-400">{{ e.action }}</span>
              <span class="ml-2 text-ink-400">{{ describeAction(e.action, e.details) }}</span>
            </td>
            <td class="table-td mono text-ink-400">{{ e.ip_address ?? "—" }}</td>
            <td class="table-td mono text-ink-500" :title="e.hash">{{ e.hash.slice(0, 12) }}…</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-if="page && page.count > 50" class="flex items-center justify-end gap-2 text-ink-400">
      <button class="btn-ghost" :disabled="!page.previous" @click="pageNo--">Previous</button>
      <span>Page {{ pageNo }}</span>
      <button class="btn-ghost" :disabled="!page.next" @click="pageNo++">Next</button>
    </div>
  </div>
</template>
