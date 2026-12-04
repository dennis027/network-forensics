import { defineStore } from "pinia";
import { api, ApiError, ensureCsrf, signinToken } from "@/api/client";
import { TOKEN_AUTH } from "@/api/config";
import type { CurrentUser } from "@/api/types";

export const useAuth = defineStore("auth", {
  state: () => ({ user: null as CurrentUser | null, loaded: false }),
  getters: {
    isAuthenticated: (s) => s.user !== null,
    isAdmin: (s) => !!s.user?.permissions.is_admin,
  },
  actions: {
    async load() {
      if (TOKEN_AUTH && !signinToken.get()) {
        this.user = null; // nothing to ask the API about: not signed in on this tab
        this.loaded = true;
        return;
      }
      try {
        this.user = await api.get<CurrentUser>("/api/auth/me/");
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        this.user = null;
      } finally {
        this.loaded = true;
      }
    },
    async login(username: string, password: string) {
      await ensureCsrf();
      const { token, token_expires_in: _expires, ...user } = await api.post<CurrentUser & { token?: string; token_expires_in?: number }>(
        "/api/auth/login/", { username, password });
      if (TOKEN_AUTH) signinToken.set(token ?? null);
      this.user = user;
    },
    async logout() {
      try {
        await api.post("/api/auth/logout/");
      } finally {
        signinToken.set(null);
        this.user = null;
      }
    },
  },
});
