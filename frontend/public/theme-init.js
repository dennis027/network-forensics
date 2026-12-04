// Set the theme class before first paint (no flash). External file: the CSP forbids inline scripts.
try {
  var t = localStorage.getItem("tracehound.theme");
  if (t === "dark" || (!t && window.matchMedia("(prefers-color-scheme: dark)").matches)) {
    document.documentElement.classList.add("dark");
  }
} catch (e) { /* storage disabled: default light */ }
