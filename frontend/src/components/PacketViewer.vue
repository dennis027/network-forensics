<script setup lang="ts">
// Packets, follow-stream and frame dissection, read by TShark in the analysis sandbox from the
// original (hash-verified) capture. Requests are queued; this component polls until done.
import { computed, onMounted, onUnmounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import type { PacketView } from "@/api/analysis";
import { formatBytes } from "@/utils/format";
import { usePoll } from "@/utils/poll";
import AppIcon from "./AppIcon.vue";
import ErrorBanner from "./ErrorBanner.vue";

const props = defineProps<{ evidence: string; uid: string; initial?: "packets" | "stream" }>();
const emit = defineEmits<{ close: [] }>();

type Kind = "packets" | "stream" | "frame";
const tab = ref<Kind>(props.initial ?? "packets");
const views = ref<Partial<Record<Kind, PacketView>>>({});
const error = ref<string | null>(null);
const frame = ref<number | null>(null);
const streamMode = ref<"text" | "hex">("text");
const poll = usePoll();

async function request(kind: Kind, frameNo?: number) {
  error.value = null;
  try {
    const pv = await api.post<PacketView>("/api/telemetry/packet-views/", { evidence: props.evidence, uid: props.uid, kind, frame: frameNo });
    views.value[kind] = pv;
    if (pv.status !== "succeeded" && pv.status !== "failed") {
      poll(async () => {
        const next = await api.get<PacketView>(`/api/telemetry/packet-views/${pv.id}/`);
        views.value[kind] = next;
        return next.status === "succeeded" || next.status === "failed";
      }, 800);
    }
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Request failed.";
  }
}

function open(kind: Kind) {
  tab.value = kind;
  if (kind !== "frame" && !views.value[kind]) request(kind);
}

function inspect(n: number) {
  frame.value = n;
  tab.value = "frame";
  views.value.frame = undefined;
  request("frame", n);
}

const current = computed(() => views.value[tab.value]);
const busy = computed(() => current.value && (current.value.status === "queued" || current.value.status === "running"));

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
/** Printable ASCII, with other bytes shown as "·" (never interpreted as HTML: Vue escapes text). */
function asText(hex: string): string {
  let s = "";
  for (const b of hexToBytes(hex)) s += b === 10 || b === 13 || b === 9 || (b >= 32 && b < 127) ? String.fromCharCode(b) : "·";
  return s;
}
function asHexDump(hex: string): string {
  const bytes = hexToBytes(hex);
  const lines: string[] = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = Array.from(bytes.slice(off, off + 16));
    const h = chunk.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    const a = chunk.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${off.toString(16).padStart(8, "0")}  ${h.padEnd(47)}  ${a}`);
  }
  return lines.join("\n");
}

function onKey(e: KeyboardEvent) {
  if (e.key === "Escape") emit("close");
}
onMounted(() => {
  window.addEventListener("keydown", onKey);
  open(tab.value);
});
onUnmounted(() => window.removeEventListener("keydown", onKey));
</script>

<template>
  <div class="fixed inset-0 !m-0 z-50 flex items-center justify-center bg-black/60 p-4" @mousedown.self="emit('close')">
    <div class="flex h-[85vh] w-full max-w-6xl flex-col rounded-lg border border-ink-700 bg-ink-900 shadow-2xl" role="dialog" aria-modal="true" aria-label="Packet viewer">
      <header class="panel-header">
        <div>
          <h2 class="font-semibold text-ink-100">Packets · <span class="mono">{{ uid }}</span></h2>
          <p class="text-xs text-ink-400">
            Read on demand by TShark in the analysis sandbox from the original capture. Every view is recorded in the audit log.
          </p>
        </div>
        <button class="text-ink-400 hover:text-ink-100" aria-label="Close" @click="emit('close')"><AppIcon name="x" /></button>
      </header>
      <nav class="flex gap-1 border-b border-ink-700 px-4" role="tablist">
        <button v-for="k in (['packets', 'stream', 'frame'] as Kind[])" :key="k" role="tab" :aria-selected="tab === k"
          :class="['-mb-px border-b-2 px-3 py-2 text-sm capitalize', tab === k ? 'border-accent-500 text-ink-100' : 'border-transparent text-ink-400 hover:text-ink-200']"
          :disabled="k === 'frame' && !frame" @click="open(k)">
          {{ k === "stream" ? "Follow stream" : k === "frame" ? `Frame ${frame ?? ""}` : "Packet list" }}
        </button>
      </nav>
      <div class="min-h-0 flex-1 overflow-auto p-4">
        <ErrorBanner :message="error" />
        <div v-if="busy || (!current && !error)" class="flex items-center gap-2 text-ink-400">
          <span class="h-3 w-3 animate-spin rounded-full border-2 border-accent-500 border-t-transparent" />
          Reading the capture… large captures can take a while.
        </div>
        <ErrorBanner v-else-if="current?.status === 'failed'" :message="current.error" />

        <template v-else-if="current?.status === 'succeeded'">
          <div v-if="tab === 'packets'">
            <p class="mb-2 text-xs text-ink-400">
              {{ current.result.total }} packet(s){{ current.result.truncated ? `, first ${current.result.packets?.length} shown` : "" }}.
              Display filter: <span class="mono text-ink-300">{{ current.result.filter }}</span>
            </p>
            <table class="w-full">
              <thead class="border-b border-ink-800"><tr>
                <th class="table-th">#</th><th class="table-th">Time (UTC)</th><th class="table-th">Source</th><th class="table-th">Destination</th>
                <th class="table-th">Proto</th><th class="table-th">Len</th><th class="table-th">Flags</th><th class="table-th">Info</th>
              </tr></thead>
              <tbody class="divide-y divide-ink-800">
                <tr v-for="p in current.result.packets" :key="p.frame" class="cursor-pointer hover:bg-ink-850" title="Dissect this frame" @click="inspect(p.frame)">
                  <td class="table-td mono !py-1 text-accent-400">{{ p.frame }}</td>
                  <td class="table-td mono !py-1 whitespace-nowrap">{{ new Date(p.ts * 1000).toISOString().slice(11, 23) }}</td>
                  <td class="table-td mono !py-1">{{ p.src }}</td>
                  <td class="table-td mono !py-1">{{ p.dst }}</td>
                  <td class="table-td !py-1">{{ p.protocol }}</td>
                  <td class="table-td !py-1 tabular-nums">{{ p.length }}</td>
                  <td class="table-td mono !py-1">{{ p.flags }}</td>
                  <td class="table-td mono !py-1 break-all">{{ p.info }}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div v-else-if="tab === 'stream'">
            <div class="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs text-ink-400">
              <span>
                <span class="text-sky-300">client → server {{ formatBytes(current.result.bytes?.client) }}</span> ·
                <span class="text-rose-300">server → client {{ formatBytes(current.result.bytes?.server) }}</span>
                <span v-if="current.result.truncated" class="ml-2 text-amber-300">(truncated)</span>
              </span>
              <div class="flex gap-1">
                <button :class="['btn-ghost !py-0.5 text-xs', streamMode === 'text' && '!bg-ink-700']" @click="streamMode = 'text'">Text</button>
                <button :class="['btn-ghost !py-0.5 text-xs', streamMode === 'hex' && '!bg-ink-700']" @click="streamMode = 'hex'">Hex</button>
              </div>
            </div>
            <p v-if="!current.result.segments?.length" class="text-ink-400">No payload in this conversation.</p>
            <pre v-for="(seg, i) in current.result.segments" :key="i"
              :class="['mono mb-1 whitespace-pre-wrap break-all rounded px-2 py-1', seg.node === 0 ? 'bg-sky-500/10 text-sky-200' : 'bg-rose-500/10 text-rose-200']">{{ streamMode === "text" ? asText(seg.hex) : asHexDump(seg.hex) }}</pre>
          </div>

          <div v-else class="grid gap-4 lg:grid-cols-2">
            <pre class="mono whitespace-pre-wrap rounded bg-ink-950 p-3 text-ink-200">{{ current.result.detail }}</pre>
            <pre class="mono whitespace-pre rounded bg-ink-950 p-3 text-ink-300">{{ current.result.hex }}</pre>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>
