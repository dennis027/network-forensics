import { createRouter, createWebHistory } from "vue-router";
import { useAuth } from "@/stores/auth";

declare module "vue-router" {
  interface RouteMeta { title?: string; caseScoped?: boolean; public?: boolean; admin?: boolean }
}

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    { path: "/login", name: "login", component: () => import("@/views/LoginView.vue"), meta: { public: true } },
    {
      path: "/",
      component: () => import("@/layouts/AppShell.vue"),
      children: [
        { path: "", name: "dashboard", component: () => import("@/views/DashboardView.vue"), meta: { title: "Dashboard" } },
        { path: "investigations", name: "investigations", component: () => import("@/views/InvestigationsView.vue"), meta: { title: "Investigations" } },
        {
          path: "investigations/:id",
          name: "investigation",
          meta: { title: "Investigation" },
          component: () => import("@/views/InvestigationDetailView.vue"),
          props: true,
        },
        { path: "evidence", name: "evidence", component: () => import("@/views/EvidenceView.vue"), meta: { title: "Evidence" } },
        { path: "traffic", name: "traffic", component: () => import("@/views/TrafficView.vue"), meta: { title: "Traffic Explorer", caseScoped: true } },
        { path: "detections", name: "detections", component: () => import("@/views/DetectionsView.vue"), meta: { title: "Detections", caseScoped: true } },
        { path: "detections/rules", name: "detection-rules", component: () => import("@/views/RulesView.vue"), meta: { title: "Detection rules" } },
        { path: "detections/allowlist", name: "allowlist", component: () => import("@/views/AllowlistView.vue"), meta: { title: "Allowlist" } },
        { path: "intel", name: "intel", component: () => import("@/views/IntelView.vue"), meta: { title: "IOC Intelligence" } },
        { path: "hunting", name: "hunting", component: () => import("@/views/HuntingView.vue"), meta: { title: "Threat Hunting", caseScoped: true } },
        { path: "graph", name: "graph", component: () => import("@/views/GraphView.vue"), meta: { title: "Network Graph", caseScoped: true } },
        { path: "timeline", name: "timeline", component: () => import("@/views/TimelineView.vue"), meta: { title: "Timeline", caseScoped: true } },
        { path: "reports", name: "reports", component: () => import("@/views/ReportsView.vue"), meta: { title: "Reports", caseScoped: true } },
        { path: "reports/:id", name: "report", component: () => import("@/views/ReportEditorView.vue"), props: true, meta: { title: "Report" } },
        { path: "settings/tokens", name: "tokens", component: () => import("@/views/ApiTokensView.vue"), meta: { title: "API tokens" } },
        { path: "admin/users", name: "users", component: () => import("@/views/UsersView.vue"), meta: { title: "Users & Access", admin: true } },
        { path: "admin/audit", name: "audit", component: () => import("@/views/AuditView.vue"), meta: { title: "Audit Log", admin: true } },
        { path: ":pathMatch(.*)*", name: "not-found", component: () => import("@/views/NotFoundView.vue"), meta: { title: "Not found" } },
      ],
    },
  ],
});

router.beforeEach(async (to) => {
  const auth = useAuth();
  if (!auth.loaded) await auth.load();
  if (!to.meta.public && !auth.isAuthenticated) return { name: "login", query: { next: to.fullPath } };
  if (to.name === "login" && auth.isAuthenticated) return { name: "dashboard" };
  if (to.meta.admin && !auth.isAdmin) return { name: "dashboard" };
});

export default router;
