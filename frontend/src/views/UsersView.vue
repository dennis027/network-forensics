<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, ApiError, type Paginated } from "@/api/client";
import type { AdminUser, Role } from "@/api/types";
import { useAuth } from "@/stores/auth";
import { formatDateTime } from "@/utils/format";
import ModalDialog from "@/components/ModalDialog.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";

const auth = useAuth();
const users = ref<AdminUser[]>([]);
const error = ref<string | null>(null);
const editing = ref<Partial<AdminUser> & { password?: string } | null>(null);
const formError = ref<string | null>(null);
const busy = ref(false);
const ROLES: Role[] = ["admin", "lead", "analyst", "viewer"];

async function load() {
  try {
    users.value = (await api.get<Paginated<AdminUser>>("/api/users/", { page_size: 200 })).results;
  } catch {
    error.value = "Could not load users.";
  }
}
onMounted(load);

function openNew() {
  formError.value = null;
  editing.value = { username: "", email: "", first_name: "", last_name: "", role: "analyst", is_active: true, password: "" };
}
function openEdit(u: AdminUser) {
  formError.value = null;
  editing.value = { ...u, password: "" };
}

async function save() {
  if (!editing.value) return;
  busy.value = true;
  formError.value = null;
  const { id, password, ...rest } = editing.value;
  const payload: Record<string, unknown> = { ...rest };
  if (password) payload.password = password;
  try {
    if (id) await api.patch(`/api/users/${id}/`, payload);
    else await api.post("/api/users/", payload);
    editing.value = null;
    await load();
  } catch (e) {
    formError.value = e instanceof ApiError ? e.fieldMessage() : "Unexpected error.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="page">
    <header class="flex items-end justify-between">
      <div>
        <h1 class="page-title">Users &amp; Access</h1>
        <p class="text-ink-400">Accounts are deactivated, never deleted, so audit records keep their author.</p>
      </div>
      <button class="btn-primary" @click="openNew">New user</button>
    </header>
    <ErrorBanner :message="error" />
    <div class="panel overflow-hidden">
      <table class="w-full">
        <thead class="border-b border-ink-700 bg-ink-850">
          <tr>
            <th class="table-th">User</th><th class="table-th">Email</th><th class="table-th">Role</th>
            <th class="table-th">Status</th><th class="table-th">Last sign-in</th><th class="table-th" />
          </tr>
        </thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="u in users" :key="u.id">
            <td class="table-td"><div class="font-medium text-ink-100">{{ u.display_name }}</div><div class="mono text-ink-400">{{ u.username }}</div></td>
            <td class="table-td">{{ u.email }}</td>
            <td class="table-td capitalize">{{ u.role }}</td>
            <td class="table-td">
              <span :class="u.is_active ? 'text-emerald-300' : 'text-ink-500'">{{ u.is_active ? "Active" : "Deactivated" }}</span>
            </td>
            <td class="table-td text-ink-400">{{ formatDateTime(u.last_login) }}</td>
            <td class="table-td text-right"><button class="btn-ghost" @click="openEdit(u)">Edit</button></td>
          </tr>
        </tbody>
      </table>
    </div>

    <ModalDialog v-if="editing" :title="editing.id ? `Edit ${editing.username}` : 'New user'" @close="editing = null">
      <form id="user-form" class="space-y-3" @submit.prevent="save">
        <ErrorBanner :message="formError" />
        <div class="grid grid-cols-2 gap-3">
          <div><label class="label" for="u-username">Username</label><input id="u-username" v-model="editing.username" class="input" required :disabled="!!editing.id" /></div>
          <div><label class="label" for="u-email">Email</label><input id="u-email" v-model="editing.email" type="email" class="input" required /></div>
          <div><label class="label" for="u-first">First name</label><input id="u-first" v-model="editing.first_name" class="input" /></div>
          <div><label class="label" for="u-last">Last name</label><input id="u-last" v-model="editing.last_name" class="input" /></div>
          <div>
            <label class="label" for="u-role">Role</label>
            <select id="u-role" v-model="editing.role" class="input"><option v-for="r in ROLES" :key="r" :value="r" class="capitalize">{{ r }}</option></select>
          </div>
          <div class="flex items-end">
            <label class="flex items-center gap-2 text-ink-200">
              <input v-model="editing.is_active" type="checkbox" :disabled="editing.id === auth.user?.id" /> Active
            </label>
          </div>
        </div>
        <div>
          <label class="label" for="u-password">{{ editing.id ? "New password (leave blank to keep)" : "Password" }}</label>
          <input id="u-password" v-model="editing.password" type="password" class="input" autocomplete="new-password" :required="!editing.id" minlength="12" />
        </div>
      </form>
      <template #footer>
        <button class="btn-ghost" type="button" @click="editing = null">Cancel</button>
        <button class="btn-primary" form="user-form" :disabled="busy">Save</button>
      </template>
    </ModalDialog>
  </div>
</template>
