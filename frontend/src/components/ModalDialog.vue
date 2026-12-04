<script setup lang="ts">
import { onMounted, onUnmounted } from "vue";
import AppIcon from "./AppIcon.vue";

defineProps<{ title: string; width?: string }>();
const emit = defineEmits<{ close: [] }>();

function onKey(e: KeyboardEvent) {
  if (e.key === "Escape") emit("close");
}
onMounted(() => window.addEventListener("keydown", onKey));
onUnmounted(() => window.removeEventListener("keydown", onKey));
</script>

<template>
  <div class="fixed inset-0 !m-0 z-50 flex items-start justify-center bg-black/60 p-4 pt-[12vh]" @mousedown.self="emit('close')">
    <div :class="['panel w-full shadow-2xl', width ?? 'max-w-lg']" role="dialog" aria-modal="true" :aria-label="title">
      <div class="panel-header">
        <h2 class="font-semibold text-ink-100">{{ title }}</h2>
        <button class="text-ink-400 hover:text-ink-100" aria-label="Close" @click="emit('close')"><AppIcon name="x" /></button>
      </div>
      <div class="p-4"><slot /></div>
      <div v-if="$slots.footer" class="flex justify-end gap-2 border-t border-ink-700 px-4 py-3"><slot name="footer" /></div>
    </div>
  </div>
</template>
