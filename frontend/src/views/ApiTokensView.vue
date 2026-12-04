<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import { formatDateTime } from "@/utils/format";
import ErrorBanner from "@/components/ErrorBanner.vue";
import EmptyState from "@/components/EmptyState.vue";

interface ApiToken {
  id: number;
  name: string;
  prefix: string;
  read_only: boolean;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
  revoked_at: string | null;
  is_active: boolean;
}

const tokens = ref<ApiToken[]>([]);
const name = ref("");
const readOnly = ref(true);
const days = ref(30);
const fresh = ref<string | null>(null);
const copied = ref(false);
const error = ref<string | null>(null);

async function load() {
  tokens.value = await api.get<ApiToken[]>("/api/tokens/");
}
onMounted(load);

async function create() {
  error.value = null;
  try {
    const res = await api.post<ApiToken & { token: string }>("/api/tokens/", {
      name: name.value,
      read_only: readOnly.value,
      expires_in_days: days.value,
    });
    fresh.value = res.token;
    copied.value = false;
    name.value = "";
    await load();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not create token.";
  }
}

async function revoke(t: ApiToken) {
  if (!confirm(`Revoke “${t.name}”? Anything using it stops working immediately.`)) return;
  await api.del(`/api/tokens/${t.id}/`);
  await load();
}

async function copy() {
  if (!fresh.value) return;
  await navigator.clipboard.writeText(fresh.value);
  copied.value = true;
}
</script>

<template>
  <div class="max-w-4xl space-y-4 p-6">
    <header>
      <h1 class="page-title">API tokens</h1>
      <p class="text-ink-400">
        Personal tokens for scripts and integrations. Send as <span class="mono text-ink-200">Authorization: Bearer &lt;token&gt;</span>.
        A token acts with your role; read-only tokens refuse any change.
      </p>
    </header>

    <div v-if="fresh" class="panel border-emerald-500/40 p-4">
      <p class="mb-2 font-medium text-emerald-300">Copy this token now. It will not be shown again.</p>
      <div class="flex gap-2">
        <input :value="fresh" readonly class="input mono" aria-label="New token" @focus="($event.target as HTMLInputElement).select()" />
        <button class="btn-ghost" @click="copy">{{ copied ? "Copied" : "Copy" }}</button>
        <button class="btn-ghost" @click="fresh = null">Done</button>
      </div>
    </div>

    <form class="panel flex flex-wrap items-end gap-3 p-4" @submit.prevent="create">
      <div class="min-w-[200px] flex-1">
        <label class="label" for="t-name">Name</label>
        <input id="t-name" v-model="name" class="input" required maxlength="100" placeholder="e.g. SIEM export job" />
      </div>
      <div>
        <label class="label" for="t-days">Expires in (days)</label>
        <input id="t-days" v-model.number="days" type="number" min="1" max="365" class="input w-28" />
      </div>
      <label class="flex items-center gap-2 pb-2 text-ink-200"><input v-model="readOnly" type="checkbox" /> Read-only</label>
      <button class="btn-primary" :disabled="!name.trim()">Create token</button>
      <div class="w-full"><ErrorBanner :message="error" /></div>
    </form>

    <div class="panel overflow-hidden">
      <table v-if="tokens.length" class="w-full">
        <thead class="border-b border-ink-700 bg-ink-850">
          <tr><th class="table-th">Name</th><th class="table-th">Token</th><th class="table-th">Access</th><th class="table-th">Expires</th><th class="table-th">Last used</th><th class="table-th" /></tr>
        </thead>
        <tbody class="divide-y divide-ink-800">
          <tr v-for="t in tokens" :key="t.id" :class="{ 'opacity-50': !t.is_active }">
            <td class="table-td font-medium text-ink-100">{{ t.name }}</td>
            <td class="table-td mono">{{ t.prefix }}_…</td>
            <td class="table-td">{{ t.read_only ? "Read-only" : "Read & write" }}</td>
            <td class="table-td whitespace-nowrap">{{ t.revoked_at ? "Revoked" : formatDateTime(t.expires_at) }}</td>
            <td class="table-td whitespace-nowrap text-ink-400">{{ t.last_used_at ? `${formatDateTime(t.last_used_at)} · ${t.last_used_ip ?? ""}` : "Never" }}</td>
            <td class="table-td text-right"><button v-if="!t.revoked_at" class="text-red-300 hover:text-red-200" @click="revoke(t)">Revoke</button></td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else icon="lock" title="No API tokens" description="Create one above to call the API from scripts." />
    </div>
  </div>
</template>
