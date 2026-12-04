<script setup lang="ts">
// Guided walkthrough for the seeded demo case. Each step links to the view where it happens;
// progress is remembered per browser.
import { computed, ref, watch } from "vue";
import AppIcon from "./AppIcon.vue";

const props = defineProps<{ investigationId: string }>();
const key = `tracehound.demo.${props.investigationId}`;
const done = ref<Record<string, boolean>>(JSON.parse(localStorage.getItem(key) ?? "{}"));
const collapsed = ref(false);
watch(done, (v) => localStorage.setItem(key, JSON.stringify(v)), { deep: true });

const q = { investigation: props.investigationId };
const STEPS = [
  { id: "briefing", title: "Read the briefing", text: "The pinned note below explains the scenario: a SPAN capture from the core switch after an EDR alert.", to: null },
  { id: "evidence", title: "Check evidence integrity", text: "Open the capture in the Evidence panel: hashes, chain of custody and the analysis run (Zeek + Suricata).", to: null },
  { id: "detections", title: "Review the detections", text: "Start with critical and high. Each one explains what the rule measured.", to: { path: "/detections", query: { ...q, severity: "critical,high" } } },
  { id: "pivot", title: "Pivot to the evidence", text: "In a detection, use “Show supporting events”, then “Follow stream” to read the actual bytes.", to: { path: "/detections", query: q } },
  { id: "graph", title: "See who talked to whom", text: "The graph rings hosts with open detections. Find the workstation talking to several external hosts.", to: { path: "/graph", query: q } },
  { id: "hunt", title: "Hunt for what rules missed", text: "Run “Rare user agents” and “Rare DNS queries” from the hunt library.", to: { path: "/hunting", query: q } },
  { id: "intel", title: "Match indicators", text: "Two case IOCs are already loaded. Add one of your own and watch the retro-hunt find sightings.", to: { path: "/intel", query: q } },
  { id: "triage", title: "Give verdicts", text: "Mark each detection true positive, benign or false positive, with your reasoning. Suppress the benign ones.", to: { path: "/detections", query: { ...q, status: "open,investigating" } } },
  { id: "timeline", title: "Build the story", text: "The timeline places the attack chain against what the team did.", to: { path: "/timeline", query: q } },
  { id: "report", title: "Write and finalise the report", text: "Summary, conclusions, then finalise (lead) and export the sealed PDF.", to: { path: "/reports", query: { ...q, new: "1" } } },
];
const progress = computed(() => STEPS.filter((s) => done.value[s.id]).length);
</script>

<template>
  <section class="panel border-accent-600/50">
    <div class="panel-header">
      <h2 class="panel-title flex items-center gap-2"><AppIcon name="guide" :size="14" /> Guided demo</h2>
      <div class="flex items-center gap-3">
        <span class="text-xs text-ink-400">{{ progress }} / {{ STEPS.length }}</span>
        <button class="text-xs text-ink-400 hover:text-ink-200" @click="collapsed = !collapsed">{{ collapsed ? "Show" : "Hide" }}</button>
      </div>
    </div>
    <div class="h-1 bg-ink-800"><div class="h-1 bg-accent-500 transition-all" :style="{ width: `${(progress / STEPS.length) * 100}%` }" /></div>
    <ol v-if="!collapsed" class="divide-y divide-ink-800">
      <li v-for="(s, i) in STEPS" :key="s.id" class="flex items-start gap-3 px-4 py-2.5">
        <input :id="`demo-${s.id}`" v-model="done[s.id]" type="checkbox" class="mt-1" />
        <div class="min-w-0 flex-1">
          <label :for="`demo-${s.id}`" :class="['font-medium', done[s.id] ? 'text-ink-500 line-through' : 'text-ink-100']">{{ i + 1 }}. {{ s.title }}</label>
          <p class="text-xs text-ink-400">{{ s.text }}</p>
        </div>
        <RouterLink v-if="s.to" :to="s.to" class="btn-ghost !py-0.5 text-xs" @click="done[s.id] = true">Go</RouterLink>
      </li>
    </ol>
  </section>
</template>
