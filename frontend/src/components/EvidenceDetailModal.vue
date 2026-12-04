<script setup lang="ts">
import DownloadButton from "@/components/DownloadButton.vue";
import { onMounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import type { CustodyEvent, Evidence } from "@/api/types";
import { CUSTODY_LABELS, formatBytes, formatDateTime } from "@/utils/format";
import ModalDialog from "./ModalDialog.vue";
import ErrorBanner from "./ErrorBanner.vue";
import IntegrityBadge from "./IntegrityBadge.vue";
import JobStatus from "./JobStatus.vue";
import AnalysisRunsPanel from "./AnalysisRunsPanel.vue";

const props = defineProps<{ evidence: Evidence; canEdit: boolean }>();
const emit = defineEmits<{ close: []; changed: [] }>();

const ev = ref<Evidence>(props.evidence);
const custody = ref<CustodyEvent[]>([]);
const error = ref<string | null>(null);
const busy = ref(false);

async function load() {
  const [e, c] = await Promise.all([
    api.get<Evidence>(`/api/evidence/${props.evidence.id}/`),
    api.get<CustodyEvent[]>(`/api/evidence/${props.evidence.id}/custody/`),
  ]);
  ev.value = e;
  custody.value = c;
}
onMounted(load);

async function run(fn: () => Promise<unknown>) {
  busy.value = true;
  error.value = null;
  try {
    await fn();
    await load();
    emit("changed");
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  } finally {
    busy.value = false;
  }
}

const verify = () => run(() => api.post(`/api/evidence/${ev.value.id}/verify/`));
const reanalyse = () => run(() => api.post(`/api/evidence/${ev.value.id}/analyse/`));

function custodyTone(action: string) {
  if (action.includes("fail")) return "bg-red-400";
  if (action === "exported") return "bg-amber-400";
  if (action.startsWith("analysis")) return "bg-sky-400";
  return "bg-emerald-400";
}

function custodyDetail(c: CustodyEvent): string {
  const d = c.details as Record<string, unknown>;
  if (c.action === "acquired") return `${formatBytes(d.size_bytes as number)} · ${d.format}`;
  if (c.action === "verification_failed") return "Stored file no longer matches the acquisition hashes.";
  if (c.action === "metadata_updated") return Object.keys((d.changes as object) ?? {}).join(", ");
  if (c.action.startsWith("analysis")) return [d.pipeline_version, d.error].filter(Boolean).join(" · ");
  return "";
}
</script>

<template>
  <ModalDialog :title="ev.display_name" width="max-w-3xl" @close="emit('close')">
    <div class="space-y-4">
      <ErrorBanner :message="error" />
      <div class="flex flex-wrap items-center gap-3 text-xs text-ink-400">
        <IntegrityBadge :status="ev.integrity_status" />
        <span class="uppercase">{{ ev.file_format }}</span>
        <span>{{ formatBytes(ev.size_bytes) }}</span>
        <span>Uploaded {{ formatDateTime(ev.uploaded_at) }} by {{ ev.uploaded_by.display_name }}</span>
        <JobStatus :job="ev.analysis" />
      </div>

      <dl class="grid grid-cols-[70px_1fr] gap-x-3 gap-y-1 rounded-md border border-ink-700 bg-ink-850 p-3">
        <dt class="text-xs text-ink-400">SHA-256</dt><dd class="mono break-all text-ink-100">{{ ev.sha256 }}</dd>
        <dt class="text-xs text-ink-400">SHA-1</dt><dd class="mono break-all text-ink-200">{{ ev.sha1 }}</dd>
        <dt class="text-xs text-ink-400">MD5</dt><dd class="mono break-all text-ink-200">{{ ev.md5 }}</dd>
      </dl>

      <dl class="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1.5">
        <dt class="text-xs text-ink-400">Source</dt><dd class="text-ink-200">{{ ev.source || "—" }}</dd>
        <dt class="text-xs text-ink-400">Captured at</dt><dd class="text-ink-200">{{ formatDateTime(ev.acquired_at) }}</dd>
        <dt class="text-xs text-ink-400">Last verified</dt><dd class="text-ink-200">{{ formatDateTime(ev.last_verified_at) }}</dd>
        <dt class="text-xs text-ink-400">Description</dt><dd class="whitespace-pre-wrap text-ink-200">{{ ev.description || "—" }}</dd>
      </dl>

      <AnalysisRunsPanel :key="custody.length" :evidence-id="ev.id" :investigation-id="ev.investigation" />

      <section>
        <h3 class="panel-title mb-2">Chain of custody</h3>
        <ol class="space-y-2">
          <li v-for="c in custody" :key="c.id" class="flex gap-3">
            <span :class="['mt-1.5 h-2 w-2 shrink-0 rounded-full', custodyTone(c.action)]" />
            <div class="min-w-0 flex-1">
              <div class="text-ink-100">{{ CUSTODY_LABELS[c.action] ?? c.action }}</div>
              <div class="text-xs text-ink-400">
                {{ formatDateTime(c.timestamp) }} · {{ c.actor_username || "system" }}<template v-if="c.ip_address"> · {{ c.ip_address }}</template>
                <template v-if="custodyDetail(c)"> · {{ custodyDetail(c) }}</template>
              </div>
            </div>
          </li>
        </ol>
      </section>
    </div>
    <template #footer>
      <DownloadButton class="btn-ghost" :path="`/api/evidence/${ev.id}/download/`">Download original</DownloadButton>
      <button v-if="canEdit" class="btn-ghost" :disabled="busy" @click="verify">Verify integrity</button>
      <button v-if="canEdit" class="btn-ghost" :disabled="busy || ev.analysis?.status === 'running' || ev.analysis?.status === 'queued'" @click="reanalyse">
        {{ ev.analysis ? "Re-run analysis" : "Run analysis" }}
      </button>
      <button class="btn-primary" @click="emit('close')">Done</button>
    </template>
  </ModalDialog>
</template>
