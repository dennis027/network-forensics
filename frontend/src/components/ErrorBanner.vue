<script setup lang="ts">
defineProps<{ message: string | null }>();
</script>

<template>
  <div v-if="message" class="rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-red-200" role="alert">
    {{ message }}
  </div>
</template>
