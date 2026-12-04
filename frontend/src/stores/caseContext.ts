import { defineStore } from "pinia";
import { api, type Paginated } from "@/api/client";
import type { InvestigationListItem } from "@/api/types";

const KEY = "tracehound.case";

/** The investigation the analyst is working on: the shell's switcher, and the default scope of case pages. */
export const useCaseContext = defineStore("caseContext", {
  state: () => ({
    list: [] as InvestigationListItem[],
    currentId: localStorage.getItem(KEY) ?? "",
    loaded: false,
  }),
  getters: {
    current: (s) => s.list.find((i) => i.id === s.currentId) ?? null,
  },
  actions: {
    async load() {
      const res = await api.get<Paginated<InvestigationListItem>>("/api/investigations/", { page_size: 200, ordering: "-updated_at" });
      this.list = res.results;
      if (!this.list.some((i) => i.id === this.currentId)) this.set(this.list[0]?.id ?? "");
      this.loaded = true;
    },
    set(id: string) {
      this.currentId = id;
      if (id) localStorage.setItem(KEY, id);
      else localStorage.removeItem(KEY);
    },
  },
});
