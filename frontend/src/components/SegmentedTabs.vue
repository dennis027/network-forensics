<script setup lang="ts">
// Pill tabs with counts ("All 16 · Owing 9 · No unit 3").
defineProps<{ options: { value: string; label: string; count?: number | null }[] }>();
const model = defineModel<string>({ required: true });
</script>

<template>
  <div class="inline-flex flex-wrap gap-1 rounded-xl bg-ink-800 p-1" role="tablist">
    <button v-for="o in options" :key="o.value" type="button" role="tab" :aria-selected="model === o.value"
      :class="['flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-sm font-medium transition',
               model === o.value ? 'bg-ink-900 text-ink-100 shadow-card' : 'text-ink-400 hover:text-ink-100']"
      @click="model = o.value">
      {{ o.label }}
      <span v-if="o.count !== undefined && o.count !== null"
        :class="['rounded-md px-1.5 text-xs tabular-nums', model === o.value ? 'bg-accent-50 text-accent-400' : 'bg-ink-700 text-ink-300']">{{ o.count }}</span>
    </button>
  </div>
</template>
