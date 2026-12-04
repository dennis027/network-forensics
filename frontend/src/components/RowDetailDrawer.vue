<script setup lang="ts">
import DownloadButton from "@/components/DownloadButton.vue";
import { computed, onMounted, onUnmounted, ref } from "vue";
import type { Row } from "@/api/telemetry";
import AppIcon from "./AppIcon.vue";
import PacketViewer from "./PacketViewer.vue";

const props = defineProps<{ row: Row; kind: string; evidenceName: string }>();
const emit = defineEmits<{ close: []; pivot: [param: string, value: string] }>();

const packets = ref<"packets" | "stream" | null>(null);
const FLOW_KINDS = new Set(["connections", "dns", "http", "tls", "alerts"]);
const canReadPackets = computed(() => FLOW_KINDS.has(props.kind) && !!props.row.uid);

function onKey(e: KeyboardEvent) {
  if (e.key === "Escape" && !packets.value) emit("close");
}
onMounted(() => window.addEventListener("keydown", onKey));
onUnmounted(() => window.removeEventListener("keydown", onKey));

const HIDDEN = new Set(["id", "evidence", "investigation"]);
const fields = computed(() =>
  Object.entries(props.row)
    .filter(([k]) => !HIDDEN.has(k))
    .map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : v === null || v === "" ? "—" : String(v)] as const),
);
const PIVOTABLE: Record<string, string> = { src_ip: "ip", dst_ip: "ip", uid: "uid", query: "q", host: "host", server_name: "server_name", sha256: "hash", md5: "hash", signature_id: "signature_id" };
</script>

<template>
  <div class="fixed inset-0 !m-0 z-40 flex justify-end bg-black/40" @mousedown.self="emit('close')">
    <aside class="flex h-full w-full max-w-xl flex-col border-l border-ink-700 bg-ink-900 shadow-2xl" role="dialog" aria-modal="true" :aria-label="`${kind} record`">
      <header class="panel-header">
        <div>
          <h2 class="font-semibold capitalize text-ink-100">{{ kind }} record</h2>
          <p class="text-xs text-ink-400">From {{ evidenceName }}. Derived by Zeek from the original capture.</p>
        </div>
        <button class="text-ink-400 hover:text-ink-100" aria-label="Close" @click="emit('close')"><AppIcon name="x" /></button>
      </header>
      <div class="flex-1 space-y-4 overflow-y-auto p-4">
        <slot :row="row" />
        <div v-if="canReadPackets" class="flex flex-wrap gap-2">
          <button class="btn-ghost !py-1 text-xs" @click="packets = 'packets'"><AppIcon name="packet" /> Show packets</button>
          <button v-if="row.proto !== 'icmp'" class="btn-ghost !py-1 text-xs" @click="packets = 'stream'"><AppIcon name="traffic" /> Follow stream</button>
        </div>
        <dl class="grid grid-cols-[140px_1fr] gap-x-3 gap-y-1.5">
          <template v-for="[k, v] in fields" :key="k">
            <dt class="text-xs text-ink-400">{{ k }}</dt>
            <dd class="mono break-all text-ink-200">
              <button v-if="PIVOTABLE[k] && v !== '—'" class="text-left text-accent-400 hover:underline" @click="emit('pivot', PIVOTABLE[k], String(row[k]))">{{ v }}</button>
              <template v-else>{{ v }}</template>
            </dd>
          </template>
        </dl>
        <div v-if="kind === 'files' && row.extracted" class="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
          <p class="mb-2">
            This content was carved from attacker-controlled traffic. Download it only to an isolated analysis
            machine. The download is logged in the audit trail.
          </p>
          <DownloadButton class="btn-ghost !py-1 text-xs" :path="`/api/telemetry/files/${row.id}/download/`">Download extracted file</DownloadButton>
        </div>
      </div>
    </aside>
    <PacketViewer v-if="packets" :evidence="row.evidence" :uid="String(row.uid)" :initial="packets" @close="packets = null" />
  </div>
</template>
