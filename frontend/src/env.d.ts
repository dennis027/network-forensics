/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** API origin for a cross-site build, e.g. https://network-forensics.onrender.com. Empty: same origin. */
  readonly VITE_API_BASE?: string;
  /** "token" for the GitHub Pages build (bearer sign-in token); anything else: session cookie. */
  readonly VITE_AUTH_MODE?: string;
  /** Public demo account shown on the sign-in page of the hosted demo. */
  readonly VITE_DEMO_USERNAME?: string;
  readonly VITE_DEMO_PASSWORD?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
