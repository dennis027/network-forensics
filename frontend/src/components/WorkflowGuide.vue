<script setup lang="ts">
// "Step n of 6" banner: where this page sits in an investigation, and what comes next.
import { computed, ref } from "vue";
import { useRoute } from "vue-router";
import { useCaseContext } from "@/stores/caseContext";
import AppIcon from "./AppIcon.vue";

const STEPS = [
  { path: "/investigations", label: "Investigations", text: "Open one case per incident. Evidence, findings and reports all belong to a case." },
  { path: "/evidence", label: "Evidence", text: "Upload packet captures. Each one is hashed on arrival, stored read-only and analysed automatically." },
  { path: "/detections", label: "Detections", text: "Rule hits are hypotheses. Review them, starting with critical and high, and give each a verdict." },
  { path: "/traffic", label: "Traffic", text: "Check the events behind a detection, down to the packets and the reassembled stream." },
  { path: "/hunting", label: "Hunting", text: "Look for what the rules missed: group by a field and start at the rarest values." },
  { path: "/reports", label: "Reports", text: "Write up the confirmed findings and finalise a sealed report for the record." },
];
const KEY = "tracehound.guide.dismissed";

const route = useRoute();
const ctx = useCaseContext();
const dismissed = ref<string[]>(JSON.parse(localStorage.getItem(KEY) ?? "[]"));
const index = computed(() => STEPS.findIndex((s) => s.path === route.path));
const step = computed(() => STEPS[index.value]);
const next = computed(() => STEPS[index.value + 1]);
const nextTo = computed(() => (next.value && ctx.currentId && next.value.path !== "/evidence"
  ? { path: next.value.path, query: { investigation: ctx.currentId } } : next.value?.path ?? "/"));

function dismiss() {
  dismissed.value = [...dismissed.value, step.value.path];
  localStorage.setItem(KEY, JSON.stringify(dismissed.value));
}
</script>

<template>
  <div v-if="step && !dismissed.includes(step.path)" class="mx-auto w-full max-w-[1500px] px-4 pt-5 sm:px-8">
    <div class="flex items-center gap-3 rounded-xl border border-accent-500/25 bg-accent-50 px-4 py-3">
      <AppIcon name="bulb" class="shrink-0 text-accent-400" />
      <span class="shrink-0 rounded-md bg-accent-500/10 px-2 py-0.5 text-xs font-semibold text-accent-400">Step {{ index + 1 }} of {{ STEPS.length }}</span>
      <span class="min-w-0 flex-1 text-ink-200">{{ step.text }}</span>
      <RouterLink v-if="next" :to="nextTo" class="flex shrink-0 items-center gap-1 text-sm font-medium text-accent-400 hover:underline">
        Next: {{ next.label }} <AppIcon name="arrow-right" :size="14" />
      </RouterLink>
      <button class="shrink-0 text-ink-400 hover:text-ink-100" aria-label="Hide this tip" title="Hide this tip" @click="dismiss"><AppIcon name="x" :size="14" /></button>
    </div>
  </div>
</template>
