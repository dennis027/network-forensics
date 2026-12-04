// Deployment settings baked in at build time (see .env.ghpages and docs/deploy-render.md).

/** API origin, without a trailing slash. Empty for the same-origin (nginx) build. */
export const API_BASE = (import.meta.env.VITE_API_BASE ?? "").replace(/\/+$/, "");

/**
 * Token sign-in for the cross-site build: a session cookie from another site would be a
 * third-party cookie, which Safari, Brave and Firefox block.
 */
export const TOKEN_AUTH = import.meta.env.VITE_AUTH_MODE === "token";

export const DEMO_ACCOUNT =
  import.meta.env.VITE_DEMO_USERNAME && import.meta.env.VITE_DEMO_PASSWORD
    ? { username: import.meta.env.VITE_DEMO_USERNAME, password: import.meta.env.VITE_DEMO_PASSWORD }
    : null;

/** A public asset (public/), under the app's base path (/network-forensics/ on GitHub Pages). */
export const asset = (name: string) => `${import.meta.env.BASE_URL}${name}`;
