// Thin fetch wrapper. Two modes (src/api/config.ts):
//  - same-origin build (nginx): session cookie + Django CSRF;
//  - cross-site build (GitHub Pages -> Render): bearer sign-in token, no cookies, no CSRF.
import { API_BASE, TOKEN_AUTH } from "./config";

export interface ApiErrorBody {
  error: { code: string; message: string; details: unknown };
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details: unknown = null,
  ) {
    super(message);
  }

  /** First field-level message, for forms. */
  fieldMessage(): string {
    const d = this.details as Record<string, unknown> | null;
    if (d && typeof d === "object") {
      for (const [field, value] of Object.entries(d)) {
        const msg = Array.isArray(value) ? value[0] : value;
        if (typeof msg === "string") return field === "detail" || field === "non_field_errors" ? msg : `${field}: ${msg}`;
      }
    }
    return this.message;
  }
}

export interface Paginated<T> {
  count: number;
  next: string | null;
  previous: string | null;
  results: T[];
}

function readCookie(name: string): string | null {
  const match = document.cookie.split("; ").find((c) => c.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.split("=")[1]) : null;
}

// The sign-in token lives in sessionStorage: it goes when the tab closes, and the API also
// expires it after 8 hours. The page's CSP allows scripts from this site only.
const TOKEN_KEY = "tracehound.signin";
export const signinToken = {
  get: (): string | null => (TOKEN_AUTH ? sessionStorage.getItem(TOKEN_KEY) : null),
  set: (value: string | null) => {
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
  },
};

/** Absolute URL of an API path, for the current deployment. */
export function apiUrl(path: string): URL {
  return new URL(API_BASE + path, window.location.origin);
}

function authHeaders(method: string): Record<string, string> {
  const headers: Record<string, string> = {};
  if (TOKEN_AUTH) {
    const token = signinToken.get();
    if (token) headers.Authorization = `Bearer ${token}`;
  } else if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = readCookie("csrftoken");
    if (csrf) headers["X-CSRFToken"] = csrf;
  }
  return headers;
}

let unauthorizedHandler: (() => void) | null = null;
export function onUnauthorized(handler: () => void) {
  unauthorizedHandler = handler;
}

export async function ensureCsrf(): Promise<void> {
  if (!TOKEN_AUTH && !readCookie("csrftoken")) await request("GET", "/api/auth/csrf/");
}

export async function request<T = unknown>(
  method: string,
  path: string,
  body?: unknown,
  params?: Record<string, string | number | undefined | null>,
): Promise<T> {
  const url = apiUrl(path);
  if (params) {
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
  }
  const headers: Record<string, string> = { Accept: "application/json", ...authHeaders(method) };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(url, {
    method,
    headers,
    credentials: TOKEN_AUTH ? "omit" : "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    if ((res.status === 401 || res.status === 403) && data?.error?.code === "not_authenticated") {
      if (TOKEN_AUTH) signinToken.set(null);
      if (!path.startsWith("/api/auth/")) unauthorizedHandler?.();
    }
    const err = (data as ApiErrorBody | null)?.error;
    throw new ApiError(res.status, err?.code ?? "http_error", err?.message ?? res.statusText, err?.details ?? null);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string, params?: Record<string, string | number | undefined | null>) => request<T>("GET", path, undefined, params),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
};

/** Stream a file as the raw request body, reporting progress (fetch cannot report upload progress). */
export function uploadFile<T>(
  path: string,
  file: File,
  params: Record<string, string | undefined>,
  onProgress: (fraction: number) => void,
): { promise: Promise<T>; abort: () => void } {
  const xhr = new XMLHttpRequest();
  const url = apiUrl(path);
  for (const [k, v] of Object.entries(params)) if (v) url.searchParams.set(k, v);
  const promise = new Promise<T>((resolve, reject) => {
    xhr.open("POST", url);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.setRequestHeader("Accept", "application/json");
    for (const [name, value] of Object.entries(authHeaders("POST"))) xhr.setRequestHeader(name, value);
    xhr.withCredentials = !TOKEN_AUTH;
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    xhr.onload = () => {
      let data: unknown = null;
      try {
        data = JSON.parse(xhr.responseText);
      } catch {
        /* non-JSON (e.g. nginx 413 page) */
      }
      if (xhr.status >= 200 && xhr.status < 300) return resolve(data as T);
      const err = (data as ApiErrorBody | null)?.error;
      const fallback = xhr.status === 413 ? "File is larger than the upload limit." : xhr.statusText || "Upload failed.";
      reject(new ApiError(xhr.status, err?.code ?? "http_error", err?.message ?? fallback, err?.details ?? null));
    };
    xhr.onerror = () => reject(new ApiError(0, "network_error", "Network error during upload."));
    xhr.onabort = () => reject(new ApiError(0, "aborted", "Upload cancelled."));
    xhr.send(file);
  });
  return { promise, abort: () => xhr.abort() };
}

/**
 * Save an API download (evidence, extracted file, report, CSV export).
 *
 * Same-origin build: a plain navigation, so a multi-GB capture streams to disk and the
 * session cookie authenticates it. Cross-site build: a link cannot carry the bearer token,
 * so fetch it with the header and save the blob (hosted uploads are small).
 */
export async function download(path: string): Promise<void> {
  if (!TOKEN_AUTH) {
    const a = document.createElement("a");
    a.href = apiUrl(path).toString();
    a.download = "";
    a.click();
    return;
  }
  const res = await fetch(apiUrl(path), { headers: authHeaders("GET"), credentials: "omit" });
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    const err = (data as ApiErrorBody | null)?.error;
    if (res.status === 401 && err?.code === "not_authenticated") {
      signinToken.set(null);
      unauthorizedHandler?.();
    }
    throw new ApiError(res.status, err?.code ?? "http_error", err?.message ?? res.statusText, err?.details ?? null);
  }
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
  const name = match ? decodeURIComponent(match[1]) : path.split("/").filter(Boolean).pop() ?? "download";
  const href = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = href;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 60_000);
}
