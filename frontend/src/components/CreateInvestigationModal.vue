<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import type { InvestigationDetail, Priority, UserSummary } from "@/api/types";
import { useAuth } from "@/stores/auth";
import ModalDialog from "./ModalDialog.vue";
import ErrorBanner from "./ErrorBanner.vue";

const emit = defineEmits<{ close: []; created: [InvestigationDetail] }>();
const auth = useAuth();
const title = ref("");
const summary = ref("");
const priority = ref<Priority>("medium");
const lead = ref<number | null>(auth.user?.id ?? null);
const users = ref<UserSummary[]>([]);
const error = ref<string | null>(null);
const busy = ref(false);

onMounted(async () => {
  users.value = (await api.get<UserSummary[]>("/api/users-directory/")).filter((u) => u.role !== "viewer");
});

async function submit() {
  busy.value = true;
  error.value = null;
  try {
    const created = await api.post<InvestigationDetail>("/api/investigations/", {
      title: title.value,
      summary: summary.value,
      priority: priority.value,
      lead: lead.value,
    });
    emit("created", created);
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <ModalDialog title="New investigation" @close="emit('close')">
    <form id="create-investigation" class="space-y-4" @submit.prevent="submit">
      <ErrorBanner :message="error" />
      <div>
        <label class="label" for="inv-title">Title</label>
        <input id="inv-title" v-model="title" class="input" maxlength="200" required placeholder="e.g. Suspicious outbound transfer from finance subnet" />
      </div>
      <div>
        <label class="label" for="inv-summary">Summary</label>
        <textarea id="inv-summary" v-model="summary" class="input min-h-[96px]" placeholder="What triggered this investigation? What is in scope?" />
      </div>
      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="label" for="inv-priority">Priority</label>
          <select id="inv-priority" v-model="priority" class="input">
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>
        <div>
          <label class="label" for="inv-lead">Case lead</label>
          <select id="inv-lead" v-model="lead" class="input">
            <option v-for="u in users" :key="u.id" :value="u.id">{{ u.display_name }} ({{ u.role }})</option>
          </select>
        </div>
      </div>
    </form>
    <template #footer>
      <button class="btn-ghost" type="button" @click="emit('close')">Cancel</button>
      <button class="btn-primary" form="create-investigation" :disabled="busy">{{ busy ? "Creating…" : "Create investigation" }}</button>
    </template>
  </ModalDialog>
</template>
