<script setup lang="ts">
import { onMounted, ref, watch } from "vue";
import { api, type Paginated } from "@/api/client";
import type { Evidence } from "@/api/types";
import { useAuth } from "@/stores/auth";
import { formatBytes, formatDateTime } from "@/utils/format";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import IntegrityBadge from "@/components/IntegrityBadge.vue";
import JobStatus from "@/components/JobStatus.vue";
import EvidenceDetailModal from "@/components/EvidenceDetailModal.vue";

const auth = useAuth();
const page = ref<Paginated<Evidence> | null>(null);
const pageNo = ref(1);
const search = ref("");
const integrity = ref("");
const error = ref<string | null>(null);
const selected = ref<Evidence | null>(null);
let debounce: ReturnType<typeof setTimeout> | undefined;

async function load() {
  error.value = null;
  try {
    page.value = await api.get<Paginated<Evidence>>("/api/evidence/", {
      page: pageNo.value,
      search: search.value,
      integrity_status: integrity.value,
    });
  } catch {
    error.value = "Could not load evidence.";
  }
}
onMounted(load);
watch(pageNo, load);
watch(integrity, () => ((pageNo.value = 1), load()));
watch(search, () => {
  clearTimeout(debounce);
  debounce = setTimeout(() => ((pageNo.value = 1), load()), 250);
});
</script>

<template>
  <div class="page">
    <header>
      <h1 class="page-title">Evidence</h1>
      <p class="text-ink-400">Every capture file in investigations you can access. Files are immutable; add new captures from an investigation.</p>
    </header>
    <div class="flex flex-wrap gap-2">
      <input v-model="search" class="input max-w-sm" placeholder="Filename, hash (MD5/SHA-1/SHA-256), case number…" aria-label="Search evidence" />
      <select v-model="integrity" class="input w-44" aria-label="Integrity">
        <option value="">Any integrity</option>
        <option value="verified">Verified</option>
        <option value="mismatch">Hash mismatch</option>
        <option value="missing">Missing</option>
      </select>
    </div>
    <ErrorBanner :message="error" />
    <div class="panel overflow-hidden">
      <table v-if="page && page.results.length" class="w-full">
        <thead class="border-b border-ink-700 bg-ink-850">
          <tr>
            <th class="table-th">File</th><th class="table-th">Case</th><th class="table-th">SHA-256</th>
            <th class="table-th">Size</th><th class="table-th">Integrity</th><th class="table-th">Analysis</th><th class="table-th">Uploaded</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="e in page.results" :key="e.id" class="cursor-pointer hover:bg-ink-850" @click="selected = e">
            <td class="table-td font-medium text-ink-100">{{ e.display_name }}</td>
            <td class="table-td"><RouterLink :to="`/investigations/${e.investigation}`" class="mono text-accent-400 hover:underline" @click.stop>{{ e.case_number }}</RouterLink></td>
            <td class="table-td mono text-ink-300" :title="e.sha256">{{ e.sha256.slice(0, 20) }}…</td>
            <td class="table-td whitespace-nowrap">{{ formatBytes(e.size_bytes) }}</td>
            <td class="table-td"><IntegrityBadge :status="e.integrity_status" /></td>
            <td class="table-td"><JobStatus :job="e.analysis" /></td>
            <td class="table-td whitespace-nowrap text-ink-400">{{ formatDateTime(e.uploaded_at) }}</td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else-if="page" icon="evidence" title="No evidence found" description="Open an investigation and use “Add capture” to upload a PCAP." />
    </div>
    <div v-if="page && page.count > 25" class="flex items-center justify-end gap-2 text-ink-400">
      <button class="btn-ghost" :disabled="!page.previous" @click="pageNo--">Previous</button>
      <span>Page {{ pageNo }}</span>
      <button class="btn-ghost" :disabled="!page.next" @click="pageNo++">Next</button>
    </div>
    <EvidenceDetailModal v-if="selected" :evidence="selected" :can-edit="!auth.user?.permissions.read_only" @close="selected = null" @changed="load" />
  </div>
</template>
