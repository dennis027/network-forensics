import { fileURLToPath, URL } from "node:url";
import { loadEnv, type Plugin } from "vite";
import { defineConfig } from "vitest/config";
import vue from "@vitejs/plugin-vue";

const apiTarget = process.env.VITE_API_TARGET ?? "http://localhost:8000";

/**
 * GitHub Pages cannot send headers, so the cross-site build carries its Content Security
 * Policy in a <meta> tag (the nginx build gets it as a header). It allows scripts from this
 * site only and API calls to the Render origin only, which limits what an injected script
 * could do with the sign-in token in sessionStorage.
 */
function cspMeta(apiBase: string): Plugin {
  const connect = ["'self'", apiBase].filter(Boolean).join(" ");
  const policy = [
    "default-src 'self'", "img-src 'self' data: blob:", "style-src 'self' 'unsafe-inline'", "script-src 'self'",
    `connect-src ${connect}`, "base-uri 'self'", "form-action 'self'", "object-src 'none'",
  ].join("; ");
  return {
    name: "tracehound-csp-meta",
    transformIndexHtml: () => [{ tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: policy }, injectTo: "head-prepend" }],
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  const apiBase = (process.env.VITE_API_BASE || env.VITE_API_BASE || "").replace(/\/+$/, "");
  return {
    base: env.VITE_BASE || "/",
    plugins: [vue(), ...(apiBase ? [cspMeta(apiBase)] : [])],
    resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
    server: {
      proxy: {
        "/api": { target: apiTarget, changeOrigin: false },
        "/admin": { target: apiTarget, changeOrigin: false },
        "/django-static": { target: apiTarget, changeOrigin: false },
      },
    },
    test: { environment: "node" },
  };
});
