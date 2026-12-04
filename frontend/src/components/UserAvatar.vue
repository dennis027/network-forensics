<script setup lang="ts">
import { computed } from "vue";

const props = defineProps<{ name: string; size?: "sm" | "md" }>();
const initials = computed(() => {
  const parts = props.name.trim().split(/[\s._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "?") + (parts.length > 1 ? parts[parts.length - 1][0] : parts[0]?.[1] ?? "")).toUpperCase();
});
</script>

<template>
  <span :class="['inline-flex shrink-0 items-center justify-center rounded-full bg-accent-50 font-semibold text-accent-400',
                 size === 'sm' ? 'h-7 w-7 text-[11px]' : 'h-9 w-9 text-xs']" :title="name">{{ initials }}</span>
</template>
