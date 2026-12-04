<script setup lang="ts">
import AppIcon from "./AppIcon.vue";

export type Tone = "blue" | "green" | "violet" | "rose" | "orange" | "amber" | "sky" | "slate";
defineProps<{ label: string; value: string | number; icon: string; tone?: Tone; sub?: string; active?: boolean }>();

const TONES: Record<Tone, string> = {
  blue: "bg-accent-500", green: "bg-emerald-500", violet: "bg-violet-500", rose: "bg-rose-500",
  orange: "bg-orange-500", amber: "bg-amber-500", sky: "bg-sky-500", slate: "bg-slate-500",
};
</script>

<template>
  <div :class="['panel flex items-center gap-4 p-5', active && '!border-accent-500 ring-2 ring-accent-500/20']">
    <div :class="['flex h-12 w-12 shrink-0 items-center justify-center rounded-xl text-white shadow-sm', TONES[tone ?? 'blue']]">
      <AppIcon :name="icon" :size="22" />
    </div>
    <div class="min-w-0">
      <div class="truncate text-xs text-ink-400">{{ label }}</div>
      <div class="flex items-baseline gap-2">
        <span class="text-2xl font-semibold tabular-nums text-ink-100">{{ value }}</span>
        <span v-if="sub" class="truncate text-xs text-ink-300">{{ sub }}</span>
      </div>
    </div>
  </div>
</template>
