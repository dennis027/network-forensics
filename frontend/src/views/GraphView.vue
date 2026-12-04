<script setup lang="ts">
// Host communication graph: internal hosts (blue), external hosts (amber); a red ring marks
// hosts involved in open detections. Edge width ~ log(connections). Drag to pan, wheel to zoom.
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { Evidence, InvestigationListItem } from "@/api/types";
import type { GraphData, GraphEdge, GraphNode } from "@/api/analysis";
import { formatBytes, formatDateTime, formatNumber } from "@/utils/format";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";

interface P extends GraphNode { x: number; y: number; vx: number; vy: number }

const route = useRoute();
const router = useRouter();
const investigations = ref<InvestigationListItem[]>([]);
const evidence = ref<Evidence[]>([]);
const investigation = ref(String(route.query.investigation ?? ""));
const evidenceId = ref("");
const limit = ref(150);
const onlyFlagged = ref(false);
const data = ref<GraphData | null>(null);
const nodes = ref<P[]>([]);
const error = ref<string | null>(null);
const selected = ref<P | null>(null);
const hoverEdge = ref<GraphEdge | null>(null);

const W = 1200;
const H = 800;
const view = ref({ x: 0, y: 0, w: W, h: H });

function layout(g: GraphData) {
  const n = g.nodes.length;
  const pts: P[] = g.nodes.map((node, i) => {
    const a = (2 * Math.PI * i) / Math.max(n, 1);
    const r = node.internal ? 150 : 330;
    return { ...node, x: W / 2 + r * Math.cos(a), y: H / 2 + r * Math.sin(a), vx: 0, vy: 0 };
  });
  const idx = new Map(pts.map((p, i) => [p.id, i]));
  const links = g.edges.map((e) => [idx.get(e.src)!, idx.get(e.dst)!, e.connections] as const).filter(([a, b]) => a !== undefined && b !== undefined);
  const k = Math.sqrt((W * H) / Math.max(n, 1)) * 0.6;
  for (let step = 0; step < 300; step++) {
    const cool = 1 - step / 300;
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const dx = pts[i].x - pts[j].x;
        const dy = pts[i].y - pts[j].y;
        const d2 = Math.max(dx * dx + dy * dy, 25);
        const f = (k * k) / d2;
        pts[i].vx += dx * f * 0.02; pts[i].vy += dy * f * 0.02;
        pts[j].vx -= dx * f * 0.02; pts[j].vy -= dy * f * 0.02;
      }
    }
    for (const [a, b] of links) {
      const dx = pts[b].x - pts[a].x;
      const dy = pts[b].y - pts[a].y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = ((d - k) / d) * 0.05;
      pts[a].vx += dx * f; pts[a].vy += dy * f;
      pts[b].vx -= dx * f; pts[b].vy -= dy * f;
    }
    for (const p of pts) {
      p.vx += (W / 2 - p.x) * 0.005;
      p.vy += (H / 2 - p.y) * 0.005;
      const speed = Math.sqrt(p.vx * p.vx + p.vy * p.vy);
      const max = 30 * cool + 1;
      if (speed > max) { p.vx = (p.vx / speed) * max; p.vy = (p.vy / speed) * max; }
      p.x += p.vx; p.y += p.vy;
      p.vx *= 0.6; p.vy *= 0.6;
    }
  }
  nodes.value = pts;
  view.value = { x: 0, y: 0, w: W, h: H };
}

async function load() {
  if (!investigation.value) return;
  error.value = null;
  selected.value = null;
  try {
    const params = evidenceId.value ? { evidence: evidenceId.value, limit: limit.value } : { investigation: investigation.value, limit: limit.value };
    data.value = await api.get<GraphData>("/api/telemetry/graph/", params);
    layout(filtered.value!);
  } catch (e) {
    data.value = null;
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not load the graph.";
  }
}

const filtered = computed<GraphData | null>(() => {
  if (!data.value) return null;
  if (!onlyFlagged.value) return data.value;
  const flagged = new Set(data.value.nodes.filter((n) => n.detections).map((n) => n.id));
  const edges = data.value.edges.filter((e) => flagged.has(e.src) || flagged.has(e.dst));
  const keep = new Set(edges.flatMap((e) => [e.src, e.dst]));
  return { ...data.value, edges, nodes: data.value.nodes.filter((n) => keep.has(n.id)) };
});
watch(onlyFlagged, () => filtered.value && layout(filtered.value));

const pos = computed(() => new Map(nodes.value.map((p) => [p.id, p])));
const maxBytes = computed(() => Math.max(1, ...nodes.value.map((n) => n.bytes)));
const radius = (n: GraphNode) => 4 + 10 * (Math.log10(n.bytes + 1) / Math.log10(maxBytes.value + 1));
const width = (e: GraphEdge) => 0.5 + Math.log10(e.connections + 1) * 1.4;
const peers = computed(() => (selected.value && filtered.value
  ? filtered.value.edges.filter((e) => e.src === selected.value!.id || e.dst === selected.value!.id).sort((a, b) => b.connections - a.connections)
  : []));

// Pan and zoom.
let drag: { x: number; y: number } | null = null;
function down(e: MouseEvent) { drag = { x: e.clientX, y: e.clientY }; }
function move(e: MouseEvent, svg: SVGSVGElement) {
  if (!drag) return;
  const scale = view.value.w / svg.clientWidth;
  view.value.x -= (e.clientX - drag.x) * scale;
  view.value.y -= (e.clientY - drag.y) * scale;
  drag = { x: e.clientX, y: e.clientY };
}
function wheel(e: WheelEvent) {
  const f = e.deltaY > 0 ? 1.15 : 1 / 1.15;
  const v = view.value;
  const cx = v.x + v.w / 2;
  const cy = v.y + v.h / 2;
  view.value = { w: v.w * f, h: v.h * f, x: cx - (v.w * f) / 2, y: cy - (v.h * f) / 2 };
}

async function loadEvidence() {
  evidence.value = investigation.value ? await api.get<Evidence[]>(`/api/investigations/${investigation.value}/evidence/`) : [];
}

onMounted(async () => {
  const inv = await api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200, ordering: "-updated_at" });
  investigations.value = inv.results;
  if (!investigation.value && inv.results.length) investigation.value = inv.results[0].id;
  await loadEvidence();
  await load();
});
watch(investigation, async () => {
  evidenceId.value = "";
  router.replace({ query: { investigation: investigation.value } });
  await loadEvidence();
  await load();
});
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Network Graph</h1>
        <p class="text-ink-400">Who talked to whom. Node size ~ bytes, edge width ~ connections. Click a host for details and pivots.</p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <select v-model="investigation" class="input w-72" aria-label="Investigation">
          <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
        </select>
        <select v-model="evidenceId" class="input w-52" aria-label="Evidence" @change="load">
          <option value="">All evidence</option>
          <option v-for="e in evidence" :key="e.id" :value="e.id">{{ e.display_name }}</option>
        </select>
        <select v-model.number="limit" class="input w-32" aria-label="Edges" @change="load">
          <option :value="75">75 edges</option><option :value="150">150 edges</option><option :value="300">300 edges</option><option :value="500">500 edges</option>
        </select>
        <label class="flex items-center gap-1.5 text-xs text-ink-300"><input v-model="onlyFlagged" type="checkbox" /> Only around flagged hosts</label>
      </div>
    </header>
    <ErrorBanner :message="error" />

    <EmptyState v-if="data && !data.edges.length" icon="graph" title="No traffic yet" description="The graph appears once a capture in this investigation has been analysed." />
    <div v-else-if="data" class="grid gap-4 xl:grid-cols-[1fr_320px]">
      <div class="panel relative overflow-hidden">
        <svg ref="svg" class="h-[70vh] w-full cursor-grab select-none active:cursor-grabbing" :viewBox="`${view.x} ${view.y} ${view.w} ${view.h}`"
          role="img" aria-label="Host communication graph" @mousedown="down" @mousemove="move($event, $event.currentTarget as SVGSVGElement)"
          @mouseup="drag = null" @mouseleave="drag = null" @wheel.prevent="wheel">
          <g>
            <line v-for="e in filtered?.edges" :key="`${e.src}-${e.dst}`" :x1="pos.get(e.src)?.x" :y1="pos.get(e.src)?.y" :x2="pos.get(e.dst)?.x" :y2="pos.get(e.dst)?.y"
              :stroke-width="width(e)" :class="selected && (e.src === selected.id || e.dst === selected.id) ? 'stroke-accent-400' : 'stroke-ink-600'"
              stroke-opacity="0.7" @mouseenter="hoverEdge = e" @mouseleave="hoverEdge = null" />
          </g>
          <g>
            <g v-for="n in nodes" :key="n.id" class="cursor-pointer" @click.stop="selected = n">
              <circle v-if="n.detections" :cx="n.x" :cy="n.y" :r="radius(n) + 4" fill="none" stroke="#ef4444" stroke-width="2" />
              <circle :cx="n.x" :cy="n.y" :r="radius(n)" :class="n.internal ? 'fill-sky-500' : 'fill-amber-500'"
                :stroke="selected?.id === n.id ? '#fff' : 'none'" stroke-width="2" />
              <text :x="n.x + radius(n) + 3" :y="n.y + 3" class="fill-ink-300 font-mono" font-size="10">{{ n.id }}</text>
            </g>
          </g>
        </svg>
        <div class="absolute bottom-2 left-3 flex gap-3 text-[11px] text-ink-400">
          <span><span class="mr-1 inline-block h-2 w-2 rounded-full bg-sky-500" />internal</span>
          <span><span class="mr-1 inline-block h-2 w-2 rounded-full bg-amber-500" />external</span>
          <span><span class="mr-1 inline-block h-2 w-2 rounded-full ring-2 ring-red-500" />open detections</span>
          <span v-if="data.truncated">top {{ data.edges.length }} of {{ formatNumber(data.total_edges) }} host pairs</span>
        </div>
        <div v-if="hoverEdge" class="absolute right-3 top-3 rounded bg-ink-950/90 px-2 py-1 text-xs">
          <span class="mono">{{ hoverEdge.src }} → {{ hoverEdge.dst }}</span> · {{ formatNumber(hoverEdge.connections) }} conns · {{ formatBytes(hoverEdge.bytes) }}
        </div>
      </div>

      <aside class="panel p-4">
        <p v-if="!selected" class="text-ink-400">Select a host.</p>
        <div v-else class="space-y-3">
          <div>
            <div class="mono text-lg text-ink-100">{{ selected.id }}</div>
            <div class="text-xs text-ink-400">{{ selected.internal ? "Internal (home network)" : "External" }}</div>
          </div>
          <dl class="grid grid-cols-2 gap-1 text-xs">
            <dt class="text-ink-400">Connections</dt><dd>{{ formatNumber(selected.connections) }}</dd>
            <dt class="text-ink-400">Bytes</dt><dd>{{ formatBytes(selected.bytes) }}</dd>
            <dt class="text-ink-400">Peers</dt><dd>{{ selected.degree }}</dd>
            <dt class="text-ink-400">Detections</dt><dd class="flex items-center gap-1">{{ selected.detections }} <SeverityBadge :severity="selected.max_severity" /></dd>
          </dl>
          <div class="flex flex-wrap gap-2">
            <RouterLink class="btn-ghost !py-1 text-xs" :to="{ path: '/traffic', query: { investigation, evidence: evidenceId || undefined, ip: selected.id } }">Connections</RouterLink>
            <RouterLink v-if="selected.detections" class="btn-ghost !py-1 text-xs" :to="{ path: '/detections', query: { investigation, ip: selected.id } }">Detections</RouterLink>
          </div>
          <div>
            <h3 class="panel-title mb-1">Peers</h3>
            <ul class="max-h-80 space-y-1 overflow-y-auto text-xs">
              <li v-for="e in peers" :key="`${e.src}-${e.dst}`" class="flex justify-between gap-2 rounded bg-ink-850 px-2 py-1">
                <button class="mono text-accent-400 hover:underline" @click="selected = pos.get(e.src === selected.id ? e.dst : e.src) ?? null">
                  {{ e.src === selected.id ? "→" : "←" }} {{ e.src === selected.id ? e.dst : e.src }}
                </button>
                <span class="text-ink-400">{{ formatNumber(e.connections) }} · {{ formatBytes(e.bytes) }}</span>
              </li>
            </ul>
            <p v-if="peers[0]" class="mt-2 text-[11px] text-ink-500">Busiest pair first seen {{ formatDateTime(peers[0].first) }}</p>
          </div>
        </div>
      </aside>
    </div>
  </div>
</template>
