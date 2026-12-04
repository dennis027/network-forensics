/** @type {import('tailwindcss').Config} */
// Surface and accent colours are CSS variables (see src/style.css) so one set of classes
// renders both the light and the dark theme. `ink-950` is the page, `ink-900` a card,
// `ink-100` the strongest text, whichever theme is active.
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;
const scale = (prefix, steps) => Object.fromEntries(steps.map((s) => [s, v(`${prefix}-${s}`)]));

export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{vue,ts}"],
  theme: {
    extend: {
      colors: {
        ink: scale("ink", [950, 900, 850, 800, 700, 600, 500, 400, 300, 200, 100]),
        accent: scale("accent", [50, 100, 200, 300, 400, 500, 600, 700]),
        sev: {
          critical: "#ef4444",
          high: "#f97316",
          medium: "#eab308",
          low: "#22c55e",
          info: "#38bdf8",
        },
      },
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      boxShadow: {
        card: "0 1px 2px rgb(15 23 42 / 0.04), 0 1px 3px rgb(15 23 42 / 0.06)",
      },
    },
  },
  plugins: [],
};
