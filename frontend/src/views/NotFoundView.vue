<script setup lang="ts">
import EmptyState from "@/components/EmptyState.vue";
</script>

<template>
  <EmptyState icon="hunt" title="Page not found" description="The page you requested does not exist or you do not have access to it.">
    <RouterLink to="/" class="btn-ghost">Back to dashboard</RouterLink>
  </EmptyState>
</template>
