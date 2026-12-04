<script setup lang="ts">
import { ref } from "vue";
import { ApiError, ensureCsrf, uploadFile } from "@/api/client";
import type { Evidence } from "@/api/types";
import { formatBytes } from "@/utils/format";
import ModalDialog from "./ModalDialog.vue";
import ErrorBanner from "./ErrorBanner.vue";

const props = defineProps<{ investigationId: string }>();
const emit = defineEmits<{ close: []; uploaded: [Evidence] }>();

const file = ref<File | null>(null);
const description = ref("");
const source = ref("");
const acquiredAt = ref("");
const progress = ref<number | null>(null);
const error = ref<string | null>(null);
let abort: (() => void) | null = null;

function pick(e: Event) {
  file.value = (e.target as HTMLInputElement).files?.[0] ?? null;
  error.value = null;
}

function drop(e: DragEvent) {
  const f = e.dataTransfer?.files?.[0];
  if (f) file.value = f;
}

async function submit() {
  if (!file.value) return;
  error.value = null;
  progress.value = 0;
  await ensureCsrf();
  const job = uploadFile<Evidence>(
    `/api/investigations/${props.investigationId}/evidence/`,
    file.value,
    {
      filename: file.value.name,
      description: description.value,
      source: source.value,
      acquired_at: acquiredAt.value ? new Date(acquiredAt.value).toISOString() : undefined,
    },
    (f) => (progress.value = f),
  );
  abort = job.abort;
  try {
    emit("uploaded", await job.promise);
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Upload failed.";
    progress.value = null;
  } finally {
    abort = null;
  }
}

function close() {
  abort?.();
  emit("close");
}
</script>

<template>
  <ModalDialog title="Add evidence" @close="close">
    <form id="upload-form" class="space-y-3" @submit.prevent="submit">
      <ErrorBanner :message="error" />
      <label
        class="flex cursor-pointer flex-col items-center justify-center rounded-md border border-dashed border-ink-600 bg-ink-850 px-4 py-6 text-center hover:border-accent-500"
        @dragover.prevent
        @drop.prevent="drop"
      >
        <input type="file" class="sr-only" accept=".pcap,.pcapng,.cap,.dmp" @change="pick" />
        <template v-if="file">
          <span class="font-medium text-ink-100">{{ file.name }}</span>
          <span class="mt-0.5 text-xs text-ink-400">{{ formatBytes(file.size) }}</span>
        </template>
        <template v-else>
          <span class="text-ink-200">Drop a PCAP / PCAPNG file here, or click to choose</span>
          <span class="mt-0.5 text-xs text-ink-400">Up to 2 GiB. Hashed with MD5, SHA-1 and SHA-256 as it uploads.</span>
        </template>
      </label>
      <div>
        <label class="label" for="ev-source">Capture source</label>
        <input id="ev-source" v-model="source" class="input" maxlength="255" placeholder="e.g. SPAN port on core-sw-01, VLAN 20" />
      </div>
      <div>
        <label class="label" for="ev-acq">Captured at (optional)</label>
        <input id="ev-acq" v-model="acquiredAt" type="datetime-local" class="input" />
      </div>
      <div>
        <label class="label" for="ev-desc">Description</label>
        <textarea id="ev-desc" v-model="description" class="input min-h-[70px]" placeholder="What this capture covers and why it was taken." />
      </div>
      <div v-if="progress !== null" class="space-y-1">
        <div class="h-1.5 overflow-hidden rounded bg-ink-800">
          <div class="h-full bg-accent-500 transition-all" :style="{ width: `${Math.round(progress * 100)}%` }" />
        </div>
        <p class="text-xs text-ink-400">
          {{ progress < 1 ? `Uploading… ${Math.round(progress * 100)}%` : "Verifying and storing…" }}
        </p>
      </div>
    </form>
    <template #footer>
      <button class="btn-ghost" type="button" @click="close">Cancel</button>
      <button class="btn-primary" form="upload-form" :disabled="!file || progress !== null">Upload</button>
    </template>
  </ModalDialog>
</template>
