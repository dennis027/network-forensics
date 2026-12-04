<script setup lang="ts">
// Ctrl/⌘+K search: pages, investigations, and pivots for an IP, domain or hash typed in.
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { useRouter, type RouteLocationRaw } from "vue-router";
import { api, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";
import { useCaseContext } from "@/stores/caseContext";
import AppIcon from "./AppIcon.vue";

interface Hit { kind: string; label: string; hint?: string; icon: string; to: RouteLocationRaw }

const props = defineProps<{ pages: { to: string; label: string; icon: string }[] }>();
const router = useRouter();
const ctx = useCaseContext();
const q = ref("");
const open = ref(false);
const active = ref(0);
const cases = ref<InvestigationListItem[]>([]);
const input = ref<HTMLInputElement | null>(null);
let timer = 0;

const IP = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$|^[0-9a-f:]+:[0-9a-f:]*$/i;
const HASH = /^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i;
const DOMAIN = /^(?=.{3,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/i;

watch(q, (v) => {
  active.value = 0;
  clearTimeout(timer);
  if (v.trim().length < 2) { cases.value = []; return; }
  timer = window.setTimeout(async () => {
    const res = await api.get<Paginated<InvestigationListItem>>("/api/investigations/", { search: v.trim(), page_size: 5 }).catch(() => null);
    cases.value = res?.results ?? [];
  }, 200);
});

const hits = computed<Hit[]>(() => {
  const v = q.value.trim();
  const out: Hit[] = [];
  const scope = ctx.currentId ? { investigation: ctx.currentId } : {};
  if (IP.test(v)) {
    out.push({ kind: "Pivot", label: `Connections with ${v}`, icon: "traffic", to: { path: "/traffic", query: { ...scope, ip: v } } });
    out.push({ kind: "Pivot", label: `Detections involving ${v}`, icon: "alert", to: { path: "/detections", query: { ...scope, ip: v } } });
  } else if (HASH.test(v)) {
    out.push({ kind: "Pivot", label: `Files with hash ${v.slice(0, 16)}…`, icon: "evidence", to: { path: "/traffic", query: { ...scope, tab: "files", hash: v } } });
  } else if (DOMAIN.test(v)) {
    out.push({ kind: "Pivot", label: `DNS queries for ${v}`, icon: "traffic", to: { path: "/traffic", query: { ...scope, tab: "dns", query: v } } });
    out.push({ kind: "Pivot", label: `HTTP requests to ${v}`, icon: "traffic", to: { path: "/traffic", query: { ...scope, tab: "http", host: v } } });
  }
  if (v.length >= 2) {
    out.push({ kind: "Search", label: `Detections matching “${v}”`, icon: "alert", to: { path: "/detections", query: { ...scope, search: v } } });
  }
  for (const c of cases.value) out.push({ kind: "Investigation", label: c.title, hint: c.case_number, icon: "folder", to: `/investigations/${c.id}` });
  const f = v.toLowerCase();
  for (const p of props.pages) if (!f || p.label.toLowerCase().includes(f)) out.push({ kind: "Page", label: p.label, icon: p.icon, to: p.to });
  return out.slice(0, 12);
});

function go(h: Hit | undefined) {
  if (!h) return;
  router.push(h.to);
  q.value = "";
  open.value = false;
  input.value?.blur();
}

function onKey(e: KeyboardEvent) {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    input.value?.focus();
  }
}
function nav(e: KeyboardEvent) {
  if (e.key === "ArrowDown") { active.value = Math.min(active.value + 1, hits.value.length - 1); e.preventDefault(); }
  else if (e.key === "ArrowUp") { active.value = Math.max(active.value - 1, 0); e.preventDefault(); }
  else if (e.key === "Enter") go(hits.value[active.value]);
  else if (e.key === "Escape") { open.value = false; input.value?.blur(); }
}
onMounted(() => window.addEventListener("keydown", onKey));
onUnmounted(() => window.removeEventListener("keydown", onKey));
</script>

<template>
  <div class="relative w-full max-w-md">
    <div class="flex h-10 items-center gap-2 rounded-lg border border-ink-700 bg-ink-850 px-3 text-ink-400 focus-within:border-accent-500 focus-within:ring-2 focus-within:ring-accent-500/20">
      <AppIcon name="search" />
      <input ref="input" v-model="q" class="min-w-0 flex-1 bg-transparent text-sm text-ink-100 placeholder:text-ink-500 focus:outline-none"
        placeholder="Search cases, IPs, domains, hashes…" aria-label="Search" @focus="open = true" @blur="open = false" @keydown="nav" />
      <kbd class="rounded border border-ink-600 px-1.5 py-0.5 text-[10px] text-ink-400">Ctrl K</kbd>
    </div>
    <ul v-if="open && hits.length" class="panel absolute left-0 right-0 top-12 z-50 max-h-96 overflow-y-auto py-1 shadow-2xl">
      <li v-for="(h, i) in hits" :key="`${h.kind}-${h.label}`">
        <button :class="['flex w-full items-center gap-3 px-3 py-2 text-left', i === active ? 'bg-accent-50 text-accent-400' : 'text-ink-200 hover:bg-ink-800']"
          @mousedown.prevent="go(h)" @mouseenter="active = i">
          <AppIcon :name="h.icon" class="shrink-0 text-ink-400" />
          <span class="min-w-0 flex-1 truncate">{{ h.label }}</span>
          <span v-if="h.hint" class="mono text-xs text-ink-400">{{ h.hint }}</span>
          <span class="text-[10px] uppercase tracking-wider text-ink-500">{{ h.kind }}</span>
        </button>
      </li>
    </ul>
  </div>
</template>
