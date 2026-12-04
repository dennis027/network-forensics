<script setup lang="ts">
// A download that works in both builds: same-origin (cookie) and GitHub Pages (bearer token).
import { ref } from "vue";
import { ApiError, download } from "@/api/client";

defineOptions({ inheritAttrs: false });
const props = defineProps<{ path: string }>();
const busy = ref(false);
const error = ref<string | null>(null);

async function run() {
  busy.value = true;
  error.value = null;
  try {
    await download(props.path);
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Download failed.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <span class="inline-flex flex-col items-start gap-1">
    <button type="button" v-bind="$attrs" :disabled="busy" @click="run"><slot />{{ busy ? "…" : "" }}</button>
    <span v-if="error" class="text-xs text-red-400" role="alert">{{ error }}</span>
  </span>
</template>
