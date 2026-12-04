<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { useRouter } from "vue-router";
import { api, type Paginated } from "@/api/client";
import { relativeTime } from "@/utils/format";

interface Notification {
  id: number;
  kind: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  title: string;
  body: string;
  case_number: string | null;
  link: string;
  created_at: string;
  read_at: string | null;
}

const DOT: Record<Notification["severity"], string> = {
  info: "bg-sev-info", low: "bg-sev-low", medium: "bg-sev-medium", high: "bg-sev-high", critical: "bg-sev-critical",
};

const router = useRouter();
const unread = ref(0);
const open = ref(false);
const items = ref<Notification[]>([]);
let timer: number | undefined;

async function poll() {
  try {
    unread.value = (await api.get<{ unread: number }>("/api/notifications/unread-count/")).unread;
  } catch {
    /* signed out or offline: the next poll retries */
  }
}

async function toggle() {
  open.value = !open.value;
  if (open.value) items.value = (await api.get<Paginated<Notification>>("/api/notifications/", { page_size: 20 })).results;
}

async function go(n: Notification) {
  if (!n.read_at) {
    await api.post(`/api/notifications/${n.id}/read/`);
    n.read_at = new Date().toISOString();
    unread.value = Math.max(0, unread.value - 1);
  }
  open.value = false;
  if (n.link) router.push(n.link);
}

async function readAll() {
  await api.post("/api/notifications/read-all/");
  items.value.forEach((n) => (n.read_at ??= new Date().toISOString()));
  unread.value = 0;
}

onMounted(() => {
  poll();
  timer = window.setInterval(poll, 30000);
});
onUnmounted(() => clearInterval(timer));
</script>

<template>
  <div class="relative">
    <button class="relative flex h-10 w-10 items-center justify-center rounded-lg border border-ink-700 bg-ink-900 text-ink-300 hover:bg-ink-800 hover:text-ink-100" :aria-label="`Notifications (${unread} unread)`" title="Notifications" @click="toggle">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0" />
      </svg>
      <span v-if="unread" class="absolute -right-1.5 -top-1.5 min-w-[18px] rounded-full bg-red-500 px-1 text-center text-[10px] font-bold leading-[18px] text-white ring-2 ring-ink-900">
        {{ unread > 99 ? "99+" : unread }}
      </span>
    </button>
    <div v-if="open" class="fixed inset-0 z-40" @click="open = false" />
    <div v-if="open" class="panel absolute right-0 top-12 z-50 w-96 shadow-2xl">
      <div class="panel-header !py-2">
        <span class="panel-title">Notifications</span>
        <button v-if="unread" class="text-xs text-accent-400 hover:underline" @click="readAll">Mark all read</button>
      </div>
      <ul v-if="items.length" class="max-h-96 divide-y divide-ink-800 overflow-y-auto">
        <li v-for="n in items" :key="n.id">
          <button class="flex w-full gap-2.5 px-3 py-2.5 text-left hover:bg-ink-850" @click="go(n)">
            <span :class="['mt-1.5 h-2 w-2 shrink-0 rounded-full', DOT[n.severity], { 'opacity-30': n.read_at }]" />
            <span class="min-w-0 flex-1">
              <span :class="['block truncate', n.read_at ? 'text-ink-400' : 'font-medium text-ink-100']">{{ n.title }}</span>
              <span v-if="n.body" class="block truncate text-xs text-ink-400">{{ n.body }}</span>
              <span class="text-[11px] text-ink-500">{{ relativeTime(n.created_at) }}</span>
            </span>
          </button>
        </li>
      </ul>
      <p v-else class="p-4 text-center text-ink-500">Nothing yet.</p>
    </div>
  </div>
</template>
