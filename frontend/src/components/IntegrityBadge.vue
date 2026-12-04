<script setup lang="ts">
import type { IntegrityStatus } from "@/api/types";

const STYLE: Record<IntegrityStatus, [string, string]> = {
  verified: ["bg-emerald-500/10 text-emerald-300 ring-emerald-500/30", "Hash verified"],
  mismatch: ["bg-red-500/15 text-red-300 ring-red-500/40", "Hash mismatch"],
  missing: ["bg-red-500/15 text-red-300 ring-red-500/40", "File missing"],
};
defineProps<{ status: IntegrityStatus }>();
</script>

<template>
  <span :class="['inline-flex items-center rounded-md px-2 py-0.5 text-[10.5px] font-semibold ring-1 ring-inset', STYLE[status][0]]">
    {{ STYLE[status][1] }}
  </span>
</template>
