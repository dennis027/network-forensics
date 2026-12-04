<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import type { Note } from "@/api/types";
import { formatDateTime, relativeTime } from "@/utils/format";
import ErrorBanner from "./ErrorBanner.vue";

const props = defineProps<{ investigationId: string; canEdit: boolean }>();
const emit = defineEmits<{ changed: [] }>();

const notes = ref<Note[]>([]);
const draft = ref("");
const editingId = ref<number | null>(null);
const editBody = ref("");
const error = ref<string | null>(null);
const base = () => `/api/investigations/${props.investigationId}/notes/`;

async function load() {
  notes.value = await api.get<Note[]>(base());
}
onMounted(load);

async function guarded(fn: () => Promise<unknown>) {
  error.value = null;
  try {
    await fn();
    await load();
    emit("changed");
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  }
}

const add = () =>
  guarded(async () => {
    await api.post(base(), { body: draft.value });
    draft.value = "";
  });
const save = (n: Note) =>
  guarded(async () => {
    await api.patch(`${base()}${n.id}/`, { body: editBody.value });
    editingId.value = null;
  });
const togglePin = (n: Note) => guarded(() => api.patch(`${base()}${n.id}/`, { pinned: !n.pinned }));
</script>

<template>
  <section class="panel">
    <div class="panel-header"><h2 class="panel-title">Analyst notes</h2><span class="text-xs text-ink-500">{{ notes.length }}</span></div>
    <div v-if="canEdit" class="space-y-2 border-b border-ink-800 p-3">
      <ErrorBanner :message="error" />
      <textarea v-model="draft" class="input min-h-[64px]" placeholder="Record an observation, hypothesis or decision…" @keydown.ctrl.enter="draft.trim() && add()" />
      <div class="flex justify-end"><button class="btn-primary !py-1 text-xs" :disabled="!draft.trim()" @click="add">Add note</button></div>
    </div>
    <ul v-if="notes.length" class="divide-y divide-ink-800">
      <li v-for="n in notes" :key="n.id" class="px-4 py-3">
        <div class="mb-1 flex items-center gap-2 text-xs text-ink-400">
          <span class="font-medium text-ink-200">{{ n.author.display_name }}</span>
          <span :title="formatDateTime(n.created_at)">{{ relativeTime(n.created_at) }}</span>
          <span v-if="n.edited" class="text-ink-500">(edited)</span>
          <span v-if="n.evidence_name" class="rounded bg-ink-800 px-1.5 text-[10px]">{{ n.evidence_name }}</span>
          <span v-if="n.pinned" class="rounded bg-amber-500/15 px-1.5 text-[10px] text-amber-300">pinned</span>
          <span class="ml-auto flex gap-2">
            <button v-if="canEdit" class="hover:text-ink-100" @click="togglePin(n)">{{ n.pinned ? "Unpin" : "Pin" }}</button>
            <button v-if="n.can_edit && editingId !== n.id" class="hover:text-ink-100" @click="editingId = n.id; editBody = n.body">Edit</button>
          </span>
        </div>
        <div v-if="editingId === n.id" class="space-y-2">
          <textarea v-model="editBody" class="input min-h-[64px]" />
          <div class="flex justify-end gap-2">
            <button class="btn-ghost !py-1 text-xs" @click="editingId = null">Cancel</button>
            <button class="btn-primary !py-1 text-xs" :disabled="!editBody.trim()" @click="save(n)">Save</button>
          </div>
        </div>
        <p v-else class="whitespace-pre-wrap leading-relaxed text-ink-200">{{ n.body }}</p>
      </li>
    </ul>
    <p v-else class="p-4 text-ink-500">No notes yet.</p>
  </section>
</template>
