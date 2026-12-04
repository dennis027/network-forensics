<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { api, ApiError, type Paginated } from "@/api/client";
import type {
  AuditEvent, InvestigationDetail, InvestigationStatus, Member, Priority, StatusTransition, UserSummary, Workflow,
} from "@/api/types";
import { useAuth } from "@/stores/auth";
import { describeAction, formatDateTime, relativeTime } from "@/utils/format";
import { isPrivileged, needsReason } from "@/utils/workflow";
import StatusBadge from "@/components/StatusBadge.vue";
import PriorityBadge from "@/components/PriorityBadge.vue";
import ModalDialog from "@/components/ModalDialog.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import EvidencePanel from "@/components/EvidencePanel.vue";
import NotesPanel from "@/components/NotesPanel.vue";
import CaseAnalysisPanel from "@/components/CaseAnalysisPanel.vue";
import DemoGuide from "@/components/DemoGuide.vue";
import AppIcon from "@/components/AppIcon.vue";

const props = defineProps<{ id: string }>();
const auth = useAuth();

const inv = ref<InvestigationDetail | null>(null);
const members = ref<Member[]>([]);
const transitions = ref<StatusTransition[]>([]);
const activity = ref<AuditEvent[]>([]);
const workflow = ref<Workflow | null>(null);
const directory = ref<UserSummary[]>([]);
const loadError = ref<string | null>(null);

const base = computed(() => `/api/investigations/${props.id}`);

async function load() {
  loadError.value = null;
  try {
    const [i, m, t, a] = await Promise.all([
      api.get<InvestigationDetail>(`${base.value}/`),
      api.get<Member[]>(`${base.value}/members/`),
      api.get<StatusTransition[]>(`${base.value}/transitions/`),
      api.get<Paginated<AuditEvent>>(`${base.value}/activity/`),
    ]);
    inv.value = i;
    members.value = m;
    transitions.value = t;
    activity.value = a.results;
  } catch (e) {
    loadError.value = e instanceof ApiError && e.status === 404 ? "Investigation not found, or you do not have access." : "Could not load investigation.";
  }
}

onMounted(async () => {
  workflow.value = await api.get<Workflow>("/api/investigations/workflow/");
  await load();
});
watch(() => props.id, load);

// --- status transition ---
const pendingStatus = ref<InvestigationStatus | null>(null);
const reason = ref("");
const actionError = ref<string | null>(null);
const busy = ref(false);
const canReopen = computed(() => auth.user?.permissions.is_admin || auth.user?.role === "lead");

function visibleTargets(): InvestigationStatus[] {
  if (!inv.value) return [];
  return inv.value.allowed_transitions.filter((t) => !isPrivileged(workflow.value, inv.value!.status, t) || canReopen.value);
}

async function submitTransition() {
  if (!pendingStatus.value) return;
  busy.value = true;
  actionError.value = null;
  try {
    inv.value = await api.post<InvestigationDetail>(`${base.value}/transition/`, { to_status: pendingStatus.value, reason: reason.value });
    pendingStatus.value = null;
    reason.value = "";
    await load();
  } catch (e) {
    actionError.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  } finally {
    busy.value = false;
  }
}

// --- edit ---
const editing = ref(false);
const form = ref({ title: "", summary: "", priority: "medium" as Priority, lead: null as number | null });

async function openEdit() {
  if (!inv.value) return;
  form.value = { title: inv.value.title, summary: inv.value.summary, priority: inv.value.priority, lead: inv.value.lead?.id ?? null };
  actionError.value = null;
  if (!directory.value.length) directory.value = await api.get<UserSummary[]>("/api/users-directory/");
  editing.value = true;
}

async function submitEdit() {
  busy.value = true;
  actionError.value = null;
  try {
    const payload: Record<string, unknown> = { title: form.value.title, summary: form.value.summary, priority: form.value.priority };
    if (inv.value?.permissions.can_manage_members) payload.lead = form.value.lead;
    inv.value = await api.patch<InvestigationDetail>(`${base.value}/`, payload);
    editing.value = false;
    await load();
  } catch (e) {
    actionError.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  } finally {
    busy.value = false;
  }
}

// --- members ---
const addingMember = ref<number | "">("");
const memberError = ref<string | null>(null);
const candidates = computed(() => directory.value.filter((u) => !members.value.some((m) => m.user.id === u.id)));

async function ensureDirectory() {
  if (!directory.value.length) directory.value = await api.get<UserSummary[]>("/api/users-directory/");
}

async function addMember() {
  if (addingMember.value === "") return;
  memberError.value = null;
  try {
    await api.post(`${base.value}/members/`, { user: addingMember.value });
    addingMember.value = "";
    await load();
  } catch (e) {
    memberError.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  }
}

async function removeMember(userId: number) {
  memberError.value = null;
  try {
    await api.del(`${base.value}/members/${userId}/`);
    await load();
  } catch (e) {
    memberError.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  }
}
</script>

<template>
  <div class="page">
    <ErrorBanner :message="loadError" />
    <template v-if="inv">
      <nav class="mb-2 text-xs text-ink-400">
        <RouterLink to="/investigations" class="hover:text-ink-200">Investigations</RouterLink>
        <span class="mx-1">/</span><span class="mono">{{ inv.case_number }}</span>
      </nav>

      <header class="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div class="min-w-0">
          <div class="flex items-center gap-3">
            <span class="mono text-accent-400">{{ inv.case_number }}</span>
            <StatusBadge :status="inv.status" />
            <PriorityBadge :priority="inv.priority" />
          </div>
          <h1 class="mt-1 page-title">{{ inv.title }}</h1>
          <p class="mt-1 text-xs text-ink-400">
            Opened {{ formatDateTime(inv.created_at) }} by {{ inv.created_by.display_name }} · Lead
            <span class="text-ink-200">{{ inv.lead?.display_name ?? "unassigned" }}</span>
            <template v-if="inv.closed_at"> · Closed {{ formatDateTime(inv.closed_at) }}</template>
          </p>
        </div>
        <div v-if="inv.permissions.can_edit" class="flex flex-wrap gap-2">
          <button class="btn-ghost" @click="openEdit">Edit</button>
          <button
            v-for="t in visibleTargets()"
            :key="t"
            :class="t === 'escalated' ? 'btn-danger' : 'btn-ghost'"
            @click="pendingStatus = t; reason = ''; actionError = null"
          >
            <span class="capitalize">{{ t === "investigating" && inv.status === "closed" ? "Reopen" : `Mark ${t}` }}</span>
          </button>
        </div>
        <div v-else class="flex items-center gap-1.5 text-xs text-ink-400"><AppIcon name="lock" /> Read-only access</div>
      </header>

      <div class="grid gap-4 xl:grid-cols-3">
        <div class="space-y-4 xl:col-span-2">
          <DemoGuide v-if="inv.is_demo" :investigation-id="inv.id" />
          <section class="panel">
            <div class="panel-header"><h2 class="panel-title">Summary</h2></div>
            <p v-if="inv.summary" class="whitespace-pre-wrap p-4 leading-relaxed text-ink-200">{{ inv.summary }}</p>
            <p v-else class="p-4 text-ink-500">No summary recorded.</p>
          </section>

          <EvidencePanel :investigation-id="inv.id" :can-edit="inv.permissions.can_edit" :closed="inv.status === 'closed'" @changed="load" />

          <NotesPanel :investigation-id="inv.id" :can-edit="inv.permissions.can_edit" @changed="load" />

          <section class="panel">
            <div class="panel-header"><h2 class="panel-title">Case activity</h2><span class="text-xs text-ink-500">from the audit log</span></div>
            <ul v-if="activity.length" class="divide-y divide-ink-800">
              <li v-for="e in activity" :key="e.id" class="flex items-start gap-3 px-4 py-2.5">
                <span class="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-400" />
                <div class="min-w-0 flex-1">
                  <span class="font-medium text-ink-100">{{ e.actor_username || "system" }}</span>{{ " " }}<span class="text-ink-300">{{ describeAction(e.action, e.details) }}</span>
                  <p v-if="e.details.reason" class="mt-0.5 text-ink-400">“{{ e.details.reason }}”</p>
                </div>
                <span class="whitespace-nowrap text-xs text-ink-500" :title="formatDateTime(e.timestamp)">{{ relativeTime(e.timestamp) }}</span>
              </li>
            </ul>
          </section>
        </div>

        <div class="space-y-4">
          <CaseAnalysisPanel :investigation-id="inv.id" />
          <section class="panel">
            <div class="panel-header"><h2 class="panel-title">Team</h2><span class="text-xs text-ink-500">{{ members.length }}</span></div>
            <ul class="divide-y divide-ink-800">
              <li v-for="m in members" :key="m.user.id" class="flex items-center gap-2 px-4 py-2">
                <div class="flex h-7 w-7 items-center justify-center rounded-full bg-ink-700 text-[11px] font-semibold uppercase">{{ m.user.username.slice(0, 2) }}</div>
                <div class="min-w-0 flex-1">
                  <div class="truncate text-ink-100">{{ m.user.display_name }}</div>
                  <div class="text-[11px] capitalize text-ink-400">{{ m.user.role }}<template v-if="inv.lead?.id === m.user.id"> · case lead</template></div>
                </div>
                <button
                  v-if="inv.permissions.can_manage_members && inv.lead?.id !== m.user.id"
                  class="text-ink-500 hover:text-red-300"
                  :aria-label="`Remove ${m.user.username}`"
                  @click="removeMember(m.user.id)"
                >
                  <AppIcon name="x" :size="14" />
                </button>
              </li>
            </ul>
            <div v-if="inv.permissions.can_manage_members" class="space-y-2 border-t border-ink-700 p-3">
              <ErrorBanner :message="memberError" />
              <div class="flex gap-2">
                <select v-model="addingMember" class="input" aria-label="Add member" @focus="ensureDirectory">
                  <option value="">Add a member…</option>
                  <option v-for="u in candidates" :key="u.id" :value="u.id">{{ u.display_name }} ({{ u.role }})</option>
                </select>
                <button class="btn-ghost" :disabled="addingMember === ''" @click="addMember">Add</button>
              </div>
            </div>
          </section>

          <section class="panel">
            <div class="panel-header"><h2 class="panel-title">Status history</h2></div>
            <ol v-if="transitions.length" class="space-y-3 p-4">
              <li v-for="t in transitions" :key="t.id" class="border-l-2 border-ink-700 pl-3">
                <div class="flex items-center gap-1.5 text-xs">
                  <StatusBadge :status="t.from_status" /><span class="text-ink-500">→</span><StatusBadge :status="t.to_status" />
                </div>
                <div class="mt-1 text-xs text-ink-400">{{ t.actor.display_name }} · {{ formatDateTime(t.created_at) }}</div>
                <p v-if="t.reason" class="mt-1 text-ink-300">{{ t.reason }}</p>
              </li>
            </ol>
            <p v-else class="p-4 text-ink-500">No status changes yet. The case was opened as <em>open</em>.</p>
          </section>
        </div>
      </div>

      <ModalDialog v-if="pendingStatus" :title="`Change status to “${pendingStatus}”`" @close="pendingStatus = null">
        <form id="transition-form" class="space-y-3" @submit.prevent="submitTransition">
          <ErrorBanner :message="actionError" />
          <p class="text-ink-300">
            <StatusBadge :status="inv.status" /> <span class="mx-1 text-ink-500">→</span> <StatusBadge :status="pendingStatus" />
          </p>
          <div>
            <label class="label" for="reason">
              Reason <span v-if="needsReason(workflow, inv.status, pendingStatus)" class="text-red-300">(required)</span>
            </label>
            <textarea
              id="reason"
              v-model="reason"
              class="input min-h-[90px]"
              :required="needsReason(workflow, inv.status, pendingStatus)"
              placeholder="Recorded in the status history, the audit log and the final report."
            />
          </div>
        </form>
        <template #footer>
          <button class="btn-ghost" type="button" @click="pendingStatus = null">Cancel</button>
          <button class="btn-primary" form="transition-form" :disabled="busy">Confirm</button>
        </template>
      </ModalDialog>

      <ModalDialog v-if="editing" title="Edit investigation" @close="editing = false">
        <form id="edit-form" class="space-y-3" @submit.prevent="submitEdit">
          <ErrorBanner :message="actionError" />
          <div><label class="label" for="e-title">Title</label><input id="e-title" v-model="form.title" class="input" required maxlength="200" /></div>
          <div><label class="label" for="e-summary">Summary</label><textarea id="e-summary" v-model="form.summary" class="input min-h-[110px]" /></div>
          <div class="grid grid-cols-2 gap-3">
            <div>
              <label class="label" for="e-priority">Priority</label>
              <select id="e-priority" v-model="form.priority" class="input">
                <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
              </select>
            </div>
            <div>
              <label class="label" for="e-lead">Case lead</label>
              <select id="e-lead" v-model="form.lead" class="input" :disabled="!inv.permissions.can_manage_members">
                <option v-for="u in directory.filter((d) => d.role !== 'viewer')" :key="u.id" :value="u.id">{{ u.display_name }}</option>
              </select>
            </div>
          </div>
        </form>
        <template #footer>
          <button class="btn-ghost" type="button" @click="editing = false">Cancel</button>
          <button class="btn-primary" form="edit-form" :disabled="busy">Save</button>
        </template>
      </ModalDialog>
    </template>
  </div>
</template>
