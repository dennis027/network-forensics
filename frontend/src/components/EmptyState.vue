<script setup lang="ts">
import AppIcon from "./AppIcon.vue";
defineProps<{ icon?: string; title: string; description?: string }>();
</script>

<template>
  <div class="flex flex-col items-center justify-center px-6 py-14 text-center">
    <div class="mb-3 rounded-full border border-ink-700 bg-ink-850 p-3 text-ink-400">
      <AppIcon :name="icon ?? 'folder'" :size="22" />
    </div>
    <p class="font-medium text-ink-100">{{ title }}</p>
    <p v-if="description" class="mt-1 max-w-md text-ink-400">{{ description }}</p>
    <div class="mt-4"><slot /></div>
  </div>
</template>
