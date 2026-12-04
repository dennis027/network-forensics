import { ref, watch } from "vue";

export type Theme = "light" | "dark";
const KEY = "tracehound.theme";

function initial(): Theme {
  const saved = localStorage.getItem(KEY);
  if (saved === "light" || saved === "dark") return saved;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export const theme = ref<Theme>(initial());

function apply(t: Theme) {
  document.documentElement.classList.toggle("dark", t === "dark");
}
apply(theme.value);
watch(theme, (t) => {
  localStorage.setItem(KEY, t);
  apply(t);
});

export function toggleTheme() {
  theme.value = theme.value === "dark" ? "light" : "dark";
}
