<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { api } from "@/api/client";
import type { Evidence } from "@/api/types";
import { formatBytes, formatDateTime } from "@/utils/format";
import AppIcon from "./AppIcon.vue";
import EmptyState from "./EmptyState.vue";
import IntegrityBadge from "./IntegrityBadge.vue";
import JobStatus from "./JobStatus.vue";
import UploadEvidenceModal from "./UploadEvidenceModal.vue";
import EvidenceDetailModal from "./EvidenceDetailModal.vue";

const props = defineProps<{ investigationId: string; canEdit: boolean; closed: boolean }>();
const emit = defineEmits<{ changed: [] }>();

const items = ref<Evidence[]>([]);
const uploading = ref(false);
const selected = ref<Evidence | null>(null);
let timer: number | undefined;

async function load() {
  items.value = await api.get<Evidence[]>(`/api/investigations/${props.investigationId}/evidence/`);
  // Poll while any analysis is in flight.
  clearTimeout(timer);
  if (items.value.some((e) => e.analysis && ["queued", "running"].includes(e.analysis.status))) {
    timer = window.setTimeout(async () => {
      await load();
      emit("changed");
    }, 2500);
  }
}
onMounted(load);
onUnmounted(() => clearTimeout(timer));
defineExpose({ load });

function onUploaded(ev: Evidence) {
  uploading.value = false;
  load();
  emit("changed");
  selected.value = ev;
}
</script>

<template>
  <section class="panel">
    <div class="panel-header">
      <h2 class="panel-title">Evidence</h2>
      <button v-if="canEdit && !closed" class="btn-ghost !py-1 text-xs" @click="uploading = true">
        <AppIcon name="plus" :size="14" /> Add capture
      </button>
    </div>
    <table v-if="items.length" class="w-full">
      <thead class="border-b border-ink-800">
        <tr><th class="table-th">File</th><th class="table-th">SHA-256</th><th class="table-th">Size</th><th class="table-th">Integrity</th><th class="table-th">Analysis</th></tr>
      </thead>
      <tbody class="divide-y divide-ink-800">
        <tr v-for="e in items" :key="e.id" class="cursor-pointer hover:bg-ink-850" @click="selected = e">
          <td class="table-td">
            <div class="font-medium text-ink-100">{{ e.display_name }}</div>
            <div class="text-[11px] text-ink-500">{{ formatDateTime(e.uploaded_at) }} · {{ e.uploaded_by.display_name }}</div>
          </td>
          <td class="table-td mono text-ink-300" :title="e.sha256">{{ e.sha256.slice(0, 16) }}…</td>
          <td class="table-td whitespace-nowrap">{{ formatBytes(e.size_bytes) }}</td>
          <td class="table-td"><IntegrityBadge :status="e.integrity_status" /></td>
          <td class="table-td"><JobStatus :job="e.analysis" /></td>
        </tr>
      </tbody>
    </table>
    <EmptyState
      v-else
      icon="evidence"
      title="No evidence yet"
      :description="canEdit && !closed ? 'Upload a PCAP or PCAPNG capture. It is hashed on arrival, stored read-only, and analysed automatically.' : 'No capture files have been added to this investigation.'"
    />
    <UploadEvidenceModal v-if="uploading" :investigation-id="investigationId" @close="uploading = false" @uploaded="onUploaded" />
    <EvidenceDetailModal v-if="selected" :evidence="selected" :can-edit="canEdit" @close="selected = null" @changed="load(); emit('changed')" />
  </section>
</template>
