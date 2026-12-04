<script setup lang="ts">
// Network Graph: the home network on the left, the outside world on the right, one line per
// conversation. Coloured lines and labels are conversations a detection fired on; grey lines
// are ordinary traffic. Hosts that only talked to one busy hub fold into a single "N hosts" card.
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError, type Paginated } from "@/api/client";
import type { Evidence, InvestigationListItem } from "@/api/types";
import type { GraphData, GraphEdge } from "@/api/analysis";
import { formatBytes, formatDateTime, formatNumber } from "@/utils/format";
import {
  CARD_H, CARD_W, COLUMNS, SEVERITY_COLOR, SEVERITY_RANK, layout as computeLayout, linksOf,
  type Card, type GraphMode, type Link,
} from "@/utils/graphLayout";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";

const route = useRoute();
const router = useRouter();
const investigations = ref<InvestigationListItem[]>([]);
const evidence = ref<Evidence[]>([]);
const investigation = ref(String(route.query.investigation ?? ""));
const evidenceId = ref("");
const limit = ref(150);
const mode = ref<GraphMode>("flagged");
const data = ref<GraphData | null>(null);
const error = ref<string | null>(null);
const loading = ref(false);
const selectedId = ref<string | null>(null);
const hoverId = ref<string | null>(null);
const hoverLink = ref<Link | null>(null);

const view = computed(() => (data.value ? computeLayout(data.value, mode.value) : null));
const cardById = computed(() => new Map((view.value?.cards ?? []).map((c) => [c.id, c])));
const selected = computed(() => (selectedId.value ? cardById.value.get(selectedId.value) ?? null : null));
const focusId = computed(() => hoverId.value ?? selectedId.value);
const near = computed(() => {
  if (!view.value || !focusId.value) return null;
  const ids = new Set([focusId.value]);
  for (const l of linksOf(view.value, focusId.value)) { ids.add(l.a); ids.add(l.b); }
  return ids;
});
const touches = (l: Link) => !focusId.value || l.a === focusId.value || l.b === focusId.value;

const maxBytes = computed(() => Math.max(1, ...(view.value?.links ?? []).map((l) => l.bytes)));
const strokeWidth = (l: Link) => 1.2 + 5 * (Math.log10(l.bytes + 1) / Math.log10(maxBytes.value + 1));
const ruleName = (id: string) => data.value?.rule_names?.[id] ?? id;
const linkLabel = (l: Link) => {
  const first = ruleName(l.rules[0]);
  const text = l.rules.length > 1 ? `${first} +${l.rules.length - 1}` : first;
  return text.length > 28 ? `${text.slice(0, 27)}…` : text;
};
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

// Rule labels: nudge apart so stacked conversations stay readable.
const pills = computed(() => {
  // Only links crossing the middle get a label: arcs beside a column have no room for one.
  const flagged = (view.value?.links ?? []).filter((l) => l.rules.length && l.mid.anchor === "middle")
    .map((l) => ({ l, y: l.mid.y })).sort((a, b) => a.y - b.y);
  let last = Number.NEGATIVE_INFINITY;
  for (const p of flagged) { p.y = Math.max(p.y, last + 22); last = p.y; }
  return flagged;
});
const pillWidth = (l: Link) => linkLabel(l).length * 6.1 + 18;
const pillX = (l: Link) => l.mid.x - pillWidth(l) / 2;

const insideCount = computed(() => view.value?.cards.filter((c) => c.internal).reduce((s, c) => s + (c.kind === "group" ? c.members.length : 1), 0) ?? 0);
const outsideCount = computed(() => view.value?.cards.filter((c) => !c.internal).reduce((s, c) => s + (c.kind === "group" ? c.members.length : 1), 0) ?? 0);

// "What stands out": flagged hosts, worst first.
const standouts = computed(() => (view.value?.cards ?? [])
  .filter((c) => c.kind === "host" && c.severity)
  .sort((a, b) => SEVERITY_RANK[b.severity!] - SEVERITY_RANK[a.severity!] || b.bytes - a.bytes));

// Peers of the selected card, from the raw edges (direction kept).
interface Peer { ip: string; name: string | null; out: boolean; edge: GraphEdge }
const peers = computed<Peer[]>(() => {
  const c = selected.value;
  if (!c || !view.value) return [];
  const mine = new Set(c.kind === "group" ? c.members.map((m) => m.id) : [c.id]);
  const names = new Map(data.value!.nodes.map((n) => [n.id, n.name]));
  return linksOf(view.value, c.id).flatMap((l) => l.edges)
    .filter((e) => mine.has(e.src) || mine.has(e.dst))
    .map((e) => { const out = mine.has(e.src); const ip = out ? e.dst : e.src; return { ip, name: names.get(ip) ?? null, out, edge: e }; })
    .sort((a, b) => (b.edge.detections ? 1 : 0) - (a.edge.detections ? 1 : 0) || b.edge.bytes - a.edge.bytes);
});
const sortedMembers = computed(() => [...(selected.value?.members ?? [])].sort((a, b) => b.bytes - a.bytes));

function select(id: string | null) {
  selectedId.value = selectedId.value === id ? null : id;
}
function selectIp(ip: string) {
  const c = view.value?.cards.find((x) => x.id === ip || x.members.some((m) => m.id === ip));
  if (c) selectedId.value = c.id;
}
function cardOpacity(c: Card) {
  return near.value && !near.value.has(c.id) ? 0.3 : 1;
}
function linkOpacity(l: Link) {
  if (focusId.value) return touches(l) ? 1 : 0.07;
  return l.severity ? 0.95 : 0.45;
}
const linkColor = (l: Link) => (l.severity ? SEVERITY_COLOR[l.severity] : undefined);

async function load() {
  if (!investigation.value) return;
  error.value = null;
  selectedId.value = null;
  loading.value = true;
  try {
    const params = evidenceId.value ? { evidence: evidenceId.value, limit: limit.value } : { investigation: investigation.value, limit: limit.value };
    data.value = await api.get<GraphData>("/api/telemetry/graph/", params);
  } catch (e) {
    data.value = null;
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not load the graph.";
  } finally {
    loading.value = false;
  }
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
watch(mode, () => { selectedId.value = null; });
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Network Graph</h1>
        <p class="text-ink-400">Who talked to whom. Your network on the left, the internet on the right. Coloured lines are conversations a detection fired on.</p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <select v-model="investigation" class="input w-72" aria-label="Investigation">
          <option v-for="i in investigations" :key="i.id" :value="i.id">{{ i.case_number }} · {{ i.title }}</option>
        </select>
        <select v-model="evidenceId" class="input w-52" aria-label="Evidence" @change="load">
          <option value="">All evidence</option>
          <option v-for="e in evidence" :key="e.id" :value="e.id">{{ e.display_name }}</option>
        </select>
      </div>
    </header>
    <ErrorBanner :message="error" />

    <EmptyState v-if="data && !data.edges.length" icon="graph" title="No traffic yet" description="The graph appears once a capture in this investigation has been analysed." />
    <div v-else-if="data && view" class="grid gap-4 xl:grid-cols-[1fr_340px]">
      <div class="panel overflow-hidden">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-ink-800 px-4 py-2.5">
          <div class="inline-flex rounded-lg bg-ink-850 p-0.5 text-xs" role="group" aria-label="What to show">
            <button v-for="m in (['flagged', 'all'] as const)" :key="m" type="button"
              :class="['rounded-md px-3 py-1.5 font-medium', mode === m ? 'bg-ink-700 text-ink-100 shadow-sm' : 'text-ink-400 hover:text-ink-200']"
              :aria-pressed="mode === m" @click="mode = m">
              {{ m === "flagged" ? "Suspicious activity" : "All traffic" }}
            </button>
          </div>
          <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-ink-400">
            <span v-for="s in (['critical', 'high', 'medium', 'low'] as const)" :key="s" class="inline-flex items-center gap-1.5 capitalize">
              <span class="inline-block h-1 w-4 rounded" :style="{ background: SEVERITY_COLOR[s] }" />{{ s }}
            </span>
            <span class="inline-flex items-center gap-1.5"><span class="inline-block h-1 w-4 rounded bg-ink-600" />no detection</span>
            <span>thicker = more bytes</span>
          </div>
        </div>
        <p v-if="view.fallback" class="border-b border-ink-800 bg-ink-850 px-4 py-2 text-xs text-ink-300">
          No open detections involve these hosts, so all traffic is shown.
        </p>
        <p v-else-if="mode === 'flagged' && view.hidden" class="border-b border-ink-800 px-4 py-2 text-xs text-ink-400">
          Showing conversations of flagged hosts only. {{ formatNumber(view.hidden) }} other host pairs are hidden:
          <button type="button" class="text-accent-400 hover:underline" @click="mode = 'all'">show all traffic</button>.
        </p>

        <div class="relative max-h-[72vh] overflow-y-auto" @click.self="select(null)">
          <svg :viewBox="`0 0 ${view.width} ${view.height}`" class="mx-auto block w-full select-none" :style="{ minWidth: '720px', maxWidth: `${view.width * 1.25}px` }"
            role="img" aria-label="Hosts inside the network on the left, outside hosts on the right, lines for conversations"
            @click="select(null)">
            <text :x="COLUMNS.inside" y="22" class="fill-ink-400" font-size="11" font-weight="600" letter-spacing="0.06em">INSIDE · {{ insideCount }} HOSTS</text>
            <text :x="COLUMNS.outside" y="22" class="fill-ink-400" font-size="11" font-weight="600" letter-spacing="0.06em">OUTSIDE · {{ outsideCount }} HOSTS</text>

            <g fill="none">
              <path v-for="l in view.links" :key="l.id" :d="l.path" :stroke="linkColor(l)" :class="l.severity ? '' : 'stroke-ink-500'"
                :stroke-width="strokeWidth(l)" :stroke-opacity="linkOpacity(l)" stroke-linecap="round" class="transition-[stroke-opacity]" />
              <!-- wide invisible hit area for hovering a line -->
              <path v-for="l in view.links" :key="`hit-${l.id}`" :d="l.path" stroke="transparent" stroke-width="12" class="cursor-help"
                @mouseenter="hoverLink = l" @mouseleave="hoverLink = null" />
            </g>

            <g v-for="p in pills" :key="`pill-${p.l.id}`" :opacity="focusId && !touches(p.l) ? 0.1 : 1" class="pointer-events-none">
              <rect :x="pillX(p.l)" :y="p.y - 10" :width="pillWidth(p.l)" height="20" rx="10" class="fill-ink-950" :stroke="linkColor(p.l)" stroke-width="1.2" />
              <text :x="pillX(p.l) + pillWidth(p.l) / 2" :y="p.y + 4" text-anchor="middle" font-size="11" font-weight="500" :fill="linkColor(p.l)">{{ linkLabel(p.l) }}</text>
            </g>

            <g v-for="c in view.cards" :key="c.id" :transform="`translate(${c.x},${c.y})`" :opacity="cardOpacity(c)"
              class="cursor-pointer transition-opacity" role="button" :aria-label="`${c.label}${c.sub ? ` ${c.sub}` : ''}`"
              @mouseenter="hoverId = c.id" @mouseleave="hoverId = null" @click.stop="select(c.id)">
              <rect :width="CARD_W" :height="CARD_H" rx="8" :stroke-dasharray="c.kind === 'group' ? '4 3' : undefined"
                :class="['fill-ink-900', selectedId === c.id ? 'stroke-accent-400' : 'stroke-ink-700']" :stroke-width="selectedId === c.id ? 2 : 1" />
              <rect v-if="c.severity" x="0" y="0" width="5" :height="CARD_H" rx="2" :fill="SEVERITY_COLOR[c.severity]" />
              <text x="14" y="19" font-size="12.5" font-weight="600" class="fill-ink-100">{{ clip(c.label, 24) }}</text>
              <text x="14" y="35" font-size="10.5" class="fill-ink-400 font-mono">{{ clip(c.sub ?? (c.internal ? "inside" : "outside"), 34) }}</text>
              <text :x="CARD_W - 10" y="19" font-size="10.5" text-anchor="end" class="fill-ink-400">{{ formatBytes(c.bytes) }}</text>
              <text v-if="c.rules.length" :x="CARD_W - 10" y="35" font-size="10.5" text-anchor="end" font-weight="600" :fill="SEVERITY_COLOR[c.severity!]">
                {{ c.rules.length }} rule{{ c.rules.length > 1 ? "s" : "" }}
              </text>
              <title>{{ c.label }}{{ c.sub ? ` (${c.sub})` : "" }} · {{ formatNumber(c.connections) }} connections · {{ formatBytes(c.bytes) }}</title>
            </g>
          </svg>
          <div v-if="hoverLink" class="pointer-events-none absolute left-1/2 top-2 -translate-x-1/2 rounded-md bg-ink-950/95 px-3 py-1.5 text-xs shadow ring-1 ring-ink-700">
            <div v-for="e in hoverLink.edges.slice(0, 3)" :key="`${e.src}-${e.dst}`" class="mono">{{ e.src }} → {{ e.dst }}
              <span class="font-sans text-ink-400">· {{ formatNumber(e.connections) }} conns · {{ formatBytes(e.bytes) }}</span></div>
            <div v-if="hoverLink.edges.length > 3" class="text-ink-400">and {{ hoverLink.edges.length - 3 }} more</div>
            <div v-if="hoverLink.rules.length" class="mt-0.5" :style="{ color: linkColor(hoverLink) }">{{ hoverLink.rules.map(ruleName).join(", ") }}</div>
          </div>
        </div>
        <div class="flex justify-between gap-3 border-t border-ink-800 px-4 py-2 text-[11px] text-ink-400">
          <span>Hover a host to trace its conversations; click it for details. Dashed cards group hosts that only talked to one busy host.</span>
          <span class="flex shrink-0 items-center gap-2">
            <span v-if="data.truncated">{{ data.edges.length }} of {{ formatNumber(data.total_edges) }} host pairs</span>
            <select v-model.number="limit" class="input !w-auto !py-0.5 text-[11px]" aria-label="Host pairs to load" @change="load">
              <option :value="75">75 pairs</option><option :value="150">150 pairs</option><option :value="300">300 pairs</option><option :value="500">500 pairs</option>
            </select>
          </span>
        </div>
      </div>

      <aside class="panel space-y-4 p-4">
        <template v-if="!selected">
          <div>
            <h2 class="panel-title">What stands out</h2>
            <p class="mt-1 text-xs text-ink-400">Hosts named in open detections, worst first. Click one to trace it on the graph.</p>
          </div>
          <p v-if="!standouts.length" class="text-sm text-ink-400">No host here has an open detection.</p>
          <ul class="space-y-2">
            <li v-for="c in standouts" :key="c.id">
              <button type="button" class="w-full rounded-lg bg-ink-850 px-3 py-2 text-left hover:bg-ink-800"
                @click="select(c.id)" @mouseenter="hoverId = c.id" @mouseleave="hoverId = null">
                <div class="flex items-center justify-between gap-2">
                  <span class="truncate font-medium text-ink-100">{{ c.label }}</span>
                  <SeverityBadge :severity="c.severity" />
                </div>
                <div v-if="c.sub" class="mono text-[11px] text-ink-400">{{ c.sub }}</div>
                <div class="mt-1 text-xs text-ink-300">{{ c.rules.map(ruleName).join(" · ") }}</div>
              </button>
            </li>
          </ul>
        </template>

        <template v-else>
          <div class="flex items-start justify-between gap-2">
            <div class="min-w-0">
              <div class="break-all text-lg font-semibold text-ink-100">{{ selected.label }}</div>
              <div v-if="selected.sub" class="mono break-all text-xs text-ink-400">{{ selected.sub }}</div>
              <div class="mt-0.5 text-xs text-ink-400">{{ selected.internal ? "Inside the home network" : "Outside (internet)" }}</div>
            </div>
            <button type="button" class="btn-ghost !px-2 !py-1 text-xs" aria-label="Close details" @click="select(null)">✕</button>
          </div>

          <dl class="grid grid-cols-2 gap-1 text-xs">
            <dt class="text-ink-400">Connections</dt><dd>{{ formatNumber(selected.connections) }}</dd>
            <dt class="text-ink-400">Bytes</dt><dd>{{ formatBytes(selected.bytes) }}</dd>
            <template v-if="selected.node">
              <dt class="text-ink-400">Peers</dt><dd>{{ selected.node.degree }}</dd>
              <dt class="text-ink-400">Detections</dt><dd class="flex items-center gap-1">{{ selected.node.detections }} <SeverityBadge :severity="selected.severity" /></dd>
            </template>
          </dl>

          <div v-if="selected.rules.length">
            <h3 class="panel-title mb-1">Why it is flagged</h3>
            <ul class="space-y-0.5 text-sm text-ink-200">
              <li v-for="r in selected.rules" :key="r">{{ ruleName(r) }}</li>
            </ul>
          </div>

          <div v-if="selected.node" class="flex flex-wrap gap-2">
            <RouterLink class="btn-ghost !py-1 text-xs" :to="{ path: '/traffic', query: { investigation, evidence: evidenceId || undefined, ip: selected.id } }">Connections</RouterLink>
            <RouterLink v-if="selected.node.detections" class="btn-ghost !py-1 text-xs" :to="{ path: '/detections', query: { investigation, ip: selected.id } }">Detections</RouterLink>
          </div>

          <div v-if="selected.kind === 'group'">
            <h3 class="panel-title mb-1">{{ selected.members.length }} hosts</h3>
            <p class="mb-2 text-xs text-ink-400">Each talked only to
              <button type="button" class="mono text-accent-400 hover:underline" @click="selectIp(selected.hub!)">{{ cardById.get(selected.hub!)?.label ?? selected.hub }}</button>
              in this view.</p>
            <ul class="max-h-72 space-y-1 overflow-y-auto text-xs">
              <li v-for="m in sortedMembers" :key="m.id" class="flex justify-between gap-2 rounded bg-ink-850 px-2 py-1">
                <RouterLink class="mono truncate text-accent-400 hover:underline" :to="{ path: '/traffic', query: { investigation, evidence: evidenceId || undefined, ip: m.id } }">{{ m.name || m.id }}</RouterLink>
                <span class="shrink-0 text-ink-400">{{ formatNumber(m.connections) }} · {{ formatBytes(m.bytes) }}</span>
              </li>
            </ul>
          </div>

          <div v-else>
            <h3 class="panel-title mb-1">Talked to</h3>
            <ul class="max-h-80 space-y-1 overflow-y-auto text-xs">
              <li v-for="p in peers" :key="`${p.edge.src}-${p.edge.dst}`" class="rounded bg-ink-850 px-2 py-1">
                <div class="flex justify-between gap-2">
                  <button type="button" class="truncate text-left text-accent-400 hover:underline" @click="selectIp(p.ip)">
                    <span class="text-ink-400">{{ p.out ? "→" : "←" }}</span> {{ p.name || p.ip }}
                  </button>
                  <span class="shrink-0 text-ink-400">{{ formatNumber(p.edge.connections) }} · {{ formatBytes(p.edge.bytes) }}</span>
                </div>
                <div v-if="p.name" class="mono text-[10.5px] text-ink-500">{{ p.ip }}</div>
                <div v-if="p.edge.detections" class="mt-0.5" :style="{ color: SEVERITY_COLOR[p.edge.detections.max_severity] }">
                  {{ p.edge.detections.rules.map(ruleName).join(", ") }}
                </div>
              </li>
            </ul>
            <p v-if="peers[0]?.edge.first" class="mt-2 text-[11px] text-ink-500">First conversation shown started {{ formatDateTime(peers[0].edge.first) }}</p>
          </div>
        </template>
      </aside>
    </div>
    <p v-else-if="loading" class="text-ink-400">Loading graph…</p>
  </div>
</template>
