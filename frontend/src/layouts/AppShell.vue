<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import AppIcon from "@/components/AppIcon.vue";
import CaseSwitcher from "@/components/CaseSwitcher.vue";
import GlobalSearch from "@/components/GlobalSearch.vue";
import NotificationBell from "@/components/NotificationBell.vue";
import UserAvatar from "@/components/UserAvatar.vue";
import WorkflowGuide from "@/components/WorkflowGuide.vue";
import { useAuth } from "@/stores/auth";
import { useCaseContext } from "@/stores/caseContext";
import { theme, toggleTheme } from "@/utils/theme";

interface NavItem { to: string; label: string; icon: string; scoped?: boolean }

const auth = useAuth();
const ctx = useCaseContext();
const route = useRoute();
const router = useRouter();

const collapsed = ref(localStorage.getItem("tracehound.sidebar") === "collapsed");
const mobileOpen = ref(false);
const userMenu = ref(false);
watch(collapsed, (c) => localStorage.setItem("tracehound.sidebar", c ? "collapsed" : "open"));
watch(() => route.fullPath, () => { mobileOpen.value = false; userMenu.value = false; });

const sections = computed<{ title: string; items: NavItem[] }[]>(() => [
  { title: "Overview", items: [
    { to: "/", label: "Dashboard", icon: "dashboard" },
  ] },
  { title: "Case work", items: [
    { to: "/investigations", label: "Investigations", icon: "folder" },
    { to: "/evidence", label: "Evidence", icon: "evidence" },
    { to: "/timeline", label: "Timeline", icon: "timeline", scoped: true },
  ] },
  { title: "Analysis", items: [
    { to: "/detections", label: "Detections", icon: "alert", scoped: true },
    { to: "/traffic", label: "Traffic Explorer", icon: "traffic", scoped: true },
    { to: "/hunting", label: "Threat Hunting", icon: "hunt", scoped: true },
    { to: "/graph", label: "Network Graph", icon: "graph", scoped: true },
    { to: "/intel", label: "IOC Intelligence", icon: "intel" },
  ] },
  { title: "Output", items: [
    { to: "/reports", label: "Reports", icon: "report" },
  ] },
  ...(auth.isAdmin ? [{ title: "Administration", items: [
    { to: "/admin/users", label: "Users & Access", icon: "users" },
    { to: "/admin/audit", label: "Audit Log", icon: "audit" },
  ] }] : []),
]);
const pages = computed(() => sections.value.flatMap((s) => s.items));

function linkFor(item: NavItem) {
  return item.scoped && ctx.currentId ? { path: item.to, query: { investigation: ctx.currentId } } : item.to;
}
function isActive(item: NavItem) {
  return item.to === "/" ? route.path === "/" : route.path === item.to || route.path.startsWith(`${item.to}/`);
}

// Keep the switcher in step with the page: a case page or ?investigation= selects that case.
watch(() => [route.query.investigation, route.params.id, route.name], () => {
  const id = (route.name === "investigation" ? route.params.id : route.query.investigation) as string | undefined;
  if (id && typeof id === "string" && id !== ctx.currentId) ctx.set(id);
}, { immediate: true });

const title = computed(() => (route.meta.title as string | undefined) ?? "Tracehound");

async function logout() {
  await auth.logout();
  router.push({ name: "login" });
}
onMounted(() => ctx.load().catch(() => undefined));
</script>

<template>
  <div class="flex min-h-screen">
    <div v-if="mobileOpen" class="fixed inset-0 !m-0 z-30 bg-black/40 lg:hidden" @click="mobileOpen = false" />
    <aside :class="['fixed inset-y-0 left-0 z-40 flex shrink-0 flex-col border-r border-ink-700 bg-ink-900 transition-all lg:sticky lg:top-0 lg:h-screen lg:translate-x-0',
                    collapsed ? 'w-[76px]' : 'w-64', mobileOpen ? 'translate-x-0' : '-translate-x-full']">
      <RouterLink to="/" class="flex h-16 shrink-0 items-center gap-3 px-5">
        <span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-accent-500 text-white shadow-sm">
          <AppIcon name="logo" :size="22" />
        </span>
        <span v-if="!collapsed" class="leading-tight">
          <span class="block text-lg font-semibold tracking-tight text-ink-100">Tracehound</span>
          <span class="block text-[10px] uppercase tracking-widest text-ink-400">Network forensics</span>
        </span>
      </RouterLink>
      <nav class="flex-1 space-y-5 overflow-y-auto px-3 pb-6 pt-3">
        <div v-for="section in sections" :key="section.title">
          <div v-if="!collapsed" class="px-3 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-ink-400">{{ section.title }}</div>
          <div v-else class="mx-3 mb-2 border-t border-ink-700" />
          <RouterLink v-for="item in section.items" :key="item.to" :to="linkFor(item)" :title="collapsed ? item.label : undefined"
            :class="['flex items-center gap-3 rounded-lg px-3 py-2.5 font-medium transition',
                     collapsed && 'justify-center',
                     isActive(item) ? 'bg-accent-50 text-accent-400' : 'text-ink-300 hover:bg-ink-800 hover:text-ink-100']">
            <AppIcon :name="item.icon" :size="18" class="shrink-0" />
            <span v-if="!collapsed" class="truncate">{{ item.label }}</span>
          </RouterLink>
        </div>
      </nav>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header class="sticky top-0 z-20 flex h-16 shrink-0 items-center gap-3 border-b border-ink-700 bg-ink-900/90 px-4 backdrop-blur sm:px-6">
        <button class="flex h-10 w-10 items-center justify-center rounded-lg border border-ink-700 text-ink-300 hover:bg-ink-800 lg:hidden" aria-label="Open menu" @click="mobileOpen = true">
          <AppIcon name="menu" :size="18" />
        </button>
        <button class="hidden h-10 w-10 items-center justify-center rounded-lg border border-ink-700 text-ink-300 hover:bg-ink-800 lg:flex"
          :aria-label="collapsed ? 'Expand sidebar' : 'Collapse sidebar'" @click="collapsed = !collapsed">
          <AppIcon :name="collapsed ? 'chevrons-right' : 'chevrons-left'" :size="18" />
        </button>
        <h1 class="hidden truncate text-lg font-semibold text-ink-100 md:block md:w-48">{{ title }}</h1>
        <div class="flex flex-1 justify-center"><GlobalSearch :pages="pages" /></div>
        <div class="hidden xl:block"><CaseSwitcher /></div>
        <button class="flex h-10 w-10 items-center justify-center rounded-lg border border-ink-700 bg-ink-900 text-ink-300 hover:bg-ink-800 hover:text-ink-100"
          :aria-label="theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'" :title="theme === 'dark' ? 'Light theme' : 'Dark theme'" @click="toggleTheme">
          <AppIcon :name="theme === 'dark' ? 'sun' : 'moon'" :size="18" />
        </button>
        <NotificationBell />
        <div class="relative">
          <button class="flex h-10 items-center gap-2 rounded-full border border-ink-700 bg-ink-900 py-1 pl-1 pr-3 hover:bg-ink-800" aria-label="Account menu" @click="userMenu = !userMenu">
            <span class="flex h-8 w-8 items-center justify-center rounded-full bg-accent-500 text-xs font-semibold uppercase text-white">{{ auth.user?.username.slice(0, 1) }}</span>
            <span class="hidden font-medium text-ink-100 sm:inline">{{ auth.user?.username }}</span>
            <AppIcon name="chevron-down" :size="14" class="text-ink-400" />
          </button>
          <div v-if="userMenu" class="fixed inset-0 z-40" @click="userMenu = false" />
          <div v-if="userMenu" class="panel absolute right-0 top-12 z-50 w-64 overflow-hidden py-1 shadow-2xl">
            <div class="flex items-center gap-3 border-b border-ink-700 px-4 py-3">
              <UserAvatar :name="auth.user?.display_name ?? ''" />
              <div class="min-w-0">
                <div class="truncate font-medium text-ink-100">{{ auth.user?.display_name }}</div>
                <div class="text-xs capitalize text-ink-400">{{ auth.user?.role }}</div>
              </div>
            </div>
            <RouterLink to="/settings/tokens" class="flex items-center gap-2 px-4 py-2 text-ink-200 hover:bg-ink-800"><AppIcon name="key" /> API tokens</RouterLink>
            <button class="flex w-full items-center gap-2 px-4 py-2 text-ink-200 hover:bg-ink-800" @click="toggleTheme">
              <AppIcon :name="theme === 'dark' ? 'sun' : 'moon'" /> {{ theme === "dark" ? "Light" : "Dark" }} theme
            </button>
            <button class="flex w-full items-center gap-2 border-t border-ink-700 px-4 py-2 text-red-300 hover:bg-ink-800" @click="logout"><AppIcon name="logout" /> Sign out</button>
          </div>
        </div>
      </header>
      <WorkflowGuide />
      <main class="min-w-0 flex-1 overflow-x-auto">
        <RouterView />
      </main>
    </div>
  </div>
</template>
