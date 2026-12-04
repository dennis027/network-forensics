<script setup lang="ts">
// Top-bar investigation switcher. On a case-scoped page it re-scopes the page in place.
import { computed, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useCaseContext } from "@/stores/caseContext";
import AppIcon from "./AppIcon.vue";
import StatusBadge from "./StatusBadge.vue";

const ctx = useCaseContext();
const route = useRoute();
const router = useRouter();
const open = ref(false);
const filter = ref("");

const shown = computed(() => {
  const f = filter.value.toLowerCase();
  return ctx.list.filter((i) => !f || `${i.case_number} ${i.title}`.toLowerCase().includes(f)).slice(0, 50);
});

function pick(id: string) {
  ctx.set(id);
  open.value = false;
  filter.value = "";
  if (route.meta.caseScoped) router.replace({ query: { investigation: id } });
  else if (route.name === "investigation") router.push(`/investigations/${id}`);
}
</script>

<template>
  <div class="relative">
    <button class="flex h-10 max-w-[18rem] items-center gap-2 rounded-lg border border-accent-500/20 bg-accent-50 px-3 text-sm font-medium text-accent-400 hover:border-accent-500/40"
      :title="ctx.current ? `${ctx.current.case_number} · ${ctx.current.title}` : 'Choose an investigation'" @click="open = !open">
      <AppIcon name="case" />
      <span class="truncate">{{ ctx.current ? `${ctx.current.case_number} – ${ctx.current.title}` : "No investigation" }}</span>
      <AppIcon name="chevron-down" :size="14" />
    </button>
    <div v-if="open" class="fixed inset-0 z-40" @click="open = false" />
    <div v-if="open" class="panel absolute right-0 top-12 z-50 w-96 overflow-hidden shadow-2xl">
      <div class="border-b border-ink-700 p-2">
        <input v-model="filter" class="input !py-1.5" placeholder="Find an investigation…" aria-label="Find an investigation" autofocus />
      </div>
      <ul class="max-h-80 overflow-y-auto py-1">
        <li v-for="i in shown" :key="i.id">
          <button :class="['flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-ink-800', i.id === ctx.currentId && 'bg-accent-50']" @click="pick(i.id)">
            <span class="mono shrink-0 text-xs text-accent-400">{{ i.case_number }}</span>
            <span class="min-w-0 flex-1 truncate text-ink-100">{{ i.title }}</span>
            <StatusBadge :status="i.status" />
          </button>
        </li>
        <li v-if="!shown.length" class="px-3 py-4 text-center text-xs text-ink-400">No investigations.</li>
      </ul>
      <RouterLink to="/investigations" class="block border-t border-ink-700 px-3 py-2 text-xs text-accent-400 hover:bg-ink-800" @click="open = false">All investigations →</RouterLink>
    </div>
  </div>
</template>
