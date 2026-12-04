<script setup lang="ts">
// Detection rule catalogue. Everyone can read how each rule works and what it cannot see;
// admins can enable/disable rules and tune their parameters (every change is audited).
import { onMounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import type { Rule } from "@/api/analysis";
import { formatDateTime } from "@/utils/format";
import { useAuth } from "@/stores/auth";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";

const auth = useAuth();
const rules = ref<Rule[]>([]);
const error = ref<string | null>(null);
const editing = ref<string | null>(null);
const draft = ref<Record<string, unknown>>({});
const saved = ref<string | null>(null);

async function load() {
  rules.value = await api.get<Rule[]>("/api/detection-rules/");
}

function edit(r: Rule) {
  editing.value = r.id;
  draft.value = Object.fromEntries(r.params.map((p) => [p.name, p.value]));
  error.value = null;
}

async function save(r: Rule, enabled?: boolean) {
  error.value = null;
  const body: Record<string, unknown> = {};
  if (enabled !== undefined) body.enabled = enabled;
  else {
    body.params = Object.fromEntries(
      r.params.map((p) => [p.name, p.type === "int" || p.type === "float" ? Number(draft.value[p.name]) : draft.value[p.name]]),
    );
  }
  try {
    const updated = await api.patch<Rule>(`/api/detection-rules/${r.id}/`, body);
    rules.value = rules.value.map((x) => (x.id === r.id ? { ...updated, detections: x.detections } : x));
    editing.value = null;
    saved.value = `${r.name} saved. New settings apply to the next detection run (use "Re-run rules" on an investigation).`;
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not save.";
  }
}

onMounted(load);
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Detection rules</h1>
        <p class="text-ink-400">How each rule decides, what it maps to in MITRE ATT&amp;CK, and what it cannot see.</p>
      </div>
      <RouterLink to="/detections" class="btn-ghost">Back to detections</RouterLink>
    </header>
    <p v-if="saved" class="rounded-md border border-accent-600/40 bg-accent-600/10 px-3 py-2 text-accent-200">{{ saved }}</p>
    <ErrorBanner :message="error" />

    <article v-for="r in rules" :key="r.id" :class="['panel p-4', !r.enabled && 'opacity-60']">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <h2 class="font-semibold text-ink-100">{{ r.name }}</h2>
            <span class="mono text-xs text-ink-500">{{ r.id }}</span>
            <SeverityBadge :severity="r.severity" />
            <span v-if="!r.enabled" class="rounded bg-ink-700 px-1.5 text-[11px] text-ink-300">disabled</span>
          </div>
          <p class="mt-1 text-ink-300">{{ r.description }}</p>
        </div>
        <div class="flex items-center gap-2">
          <RouterLink :to="{ path: '/detections', query: { rule_id: r.id } }" class="text-xs text-accent-400 hover:underline">{{ r.detections }} detections</RouterLink>
          <template v-if="auth.isAdmin">
            <button class="btn-ghost !py-1 text-xs" @click="save(r, !r.enabled)">{{ r.enabled ? "Disable" : "Enable" }}</button>
            <button v-if="r.params.length && editing !== r.id" class="btn-ghost !py-1 text-xs" @click="edit(r)">Tune</button>
          </template>
        </div>
      </div>
      <div class="mt-2 flex flex-wrap gap-1">
        <a v-for="t in r.techniques" :key="t.id" :href="t.url" target="_blank" rel="noopener noreferrer" class="rounded bg-ink-800 px-1.5 py-0.5 text-xs text-ink-200 hover:bg-ink-700">
          <span class="mono">{{ t.id }}</span> {{ t.name }} <span class="text-ink-500">· {{ t.tactic }}</span>
        </a>
      </div>
      <div v-if="r.params.length" class="mt-3 overflow-x-auto">
        <table class="w-full text-xs">
          <thead><tr><th class="table-th !px-2">Parameter</th><th class="table-th !px-2">Value</th><th class="table-th !px-2">Default</th><th class="table-th !px-2">Meaning</th></tr></thead>
          <tbody class="divide-y divide-ink-800">
            <tr v-for="p in r.params" :key="p.name">
              <td class="table-td mono !px-2 !py-1">{{ p.name }}</td>
              <td class="table-td !px-2 !py-1">
                <template v-if="editing === r.id">
                  <input v-if="p.type === 'bool'" v-model="draft[p.name]" type="checkbox" />
                  <input v-else v-model="draft[p.name]" class="input !py-1" :type="p.type === 'str' ? 'text' : 'number'" :min="p.min ?? undefined" :max="p.max ?? undefined" step="any" />
                </template>
                <span v-else :class="['mono', p.value !== p.default && 'text-amber-300']">{{ p.value }}</span>
              </td>
              <td class="table-td mono !px-2 !py-1 text-ink-500">{{ p.default }}</td>
              <td class="table-td !px-2 !py-1 text-ink-400">{{ p.help }}</td>
            </tr>
          </tbody>
        </table>
        <div v-if="editing === r.id" class="mt-2 flex justify-end gap-2">
          <button class="btn-ghost !py-1" @click="editing = null">Cancel</button>
          <button class="btn-primary !py-1" @click="save(r)">Save parameters</button>
        </div>
      </div>
      <details class="mt-3 text-xs">
        <summary class="cursor-pointer text-ink-400 hover:text-ink-200">Limitations and response guidance</summary>
        <p class="mt-2 text-ink-300"><span class="font-semibold text-ink-200">Cannot see:</span> {{ r.limitations }}</p>
        <ul class="mt-1 list-disc pl-5 text-ink-300"><li v-for="x in r.recommendations" :key="x">{{ x }}</li></ul>
        <p v-if="r.updated_by" class="mt-1 text-ink-500">Last tuned by {{ r.updated_by }}, {{ formatDateTime(r.updated_at) }}</p>
      </details>
    </article>
  </div>
</template>
