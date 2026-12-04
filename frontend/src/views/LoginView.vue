<script setup lang="ts">
import { asset, DEMO_ACCOUNT } from "@/api/config";
import { ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { ApiError } from "@/api/client";
import { useAuth } from "@/stores/auth";
import ErrorBanner from "@/components/ErrorBanner.vue";

const auth = useAuth();
const router = useRouter();
const route = useRoute();
const username = ref("");
const password = ref("");
const error = ref<string | null>(null);
const busy = ref(false);

function useDemoAccount() {
  if (!DEMO_ACCOUNT) return;
  username.value = DEMO_ACCOUNT.username;
  password.value = DEMO_ACCOUNT.password;
}

async function submit() {
  busy.value = true;
  error.value = null;
  try {
    await auth.login(username.value, password.value);
    const next = typeof route.query.next === "string" && route.query.next.startsWith("/") && !route.query.next.startsWith("//")
      ? route.query.next
      : "/";
    router.replace(next);
  } catch (e) {
    if (e instanceof ApiError) {
      error.value = e.status === 429 ? "Too many attempts. Wait a minute and try again."
        : e.status >= 502 ? "The server is starting up. Try again in a minute."
        : e.message;
    } else {
      // fetch() itself failed: on the hosted demo this is usually the API waking from sleep.
      error.value = DEMO_ACCOUNT ? "The server is waking up (this takes up to a minute). Try again shortly." : "Unexpected error.";
    }
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,_#132036_0%,_#07090d_60%)] p-4">
    <div class="w-full max-w-sm">
      <div class="mb-6 flex items-center gap-3">
        <img :src="asset('favicon.svg')" alt="" class="h-10 w-10" />
        <div>
          <h1 class="text-lg font-semibold text-white">Tracehound</h1>
          <p class="text-slate-400">Network forensics &amp; threat hunting</p>
        </div>
      </div>
      <form class="panel space-y-4 p-6" @submit.prevent="submit">
        <ErrorBanner :message="error" />
        <div>
          <label class="label" for="username">Username</label>
          <input id="username" v-model="username" class="input" autocomplete="username" required autofocus />
        </div>
        <div>
          <label class="label" for="password">Password</label>
          <input id="password" v-model="password" type="password" class="input" autocomplete="current-password" required />
        </div>
        <button class="btn-primary w-full justify-center" :disabled="busy">{{ busy ? "Signing in…" : "Sign in" }}</button>
      </form>
      <div v-if="DEMO_ACCOUNT" class="panel mt-4 space-y-2 p-4 text-sm">
        <p class="font-medium text-ink-100">Public demo</p>
        <p class="text-ink-400">
          Sign in as <span class="mono text-ink-200">{{ DEMO_ACCOUNT.username }}</span> /
          <span class="mono text-ink-200">{{ DEMO_ACCOUNT.password }}</span> to work the guided case: a synthetic
          capture with planted C2 beaconing, DNS tunnelling and data theft.
        </p>
        <p class="text-xs text-ink-500">
          The server sleeps when idle, so the first sign-in can take up to a minute. Anything you upload is
          temporary and visible to other visitors: use lab captures only.
        </p>
        <button type="button" class="btn-ghost w-full justify-center" @click="useDemoAccount">Use the demo account</button>
      </div>
      <p class="mt-4 text-center text-xs text-ink-500">Authorised use only. All activity is recorded in a tamper-evident audit log.</p>
    </div>
  </div>
</template>
