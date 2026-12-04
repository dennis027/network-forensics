// Types and table definitions for network telemetry (Phase 3+). Owned by the analysis/telemetry module.
import { formatBytes, formatDateTime, formatDuration } from "@/utils/format";

export type Row = Record<string, unknown> & { id: number; ts: string; evidence: string; investigation: string };

export interface TelemetrySummary {
  counts: { connections: number; dns: number; http: number; tls: number; files: number; notices: number; alerts: number };
  first_seen: string | null;
  last_seen: string | null;
  total_bytes: number;
  unique_hosts: number;
  protocols: { proto: string; connections: number; bytes: number }[];
  services: { service: string; connections: number }[];
  top_talkers: { src_ip: string; bytes: number; connections: number }[];
  top_destinations: { dst_ip: string; bytes: number; connections: number }[];
  top_ports: { proto: string; dst_port: number; connections: number }[];
  top_queries: { query: string; count: number }[];
  conn_states: { conn_state: string; connections: number }[];
}

export interface AnalysisJob {
  id: number;
  evidence: string;
  pipeline_version: string;
  status: "queued" | "running" | "succeeded" | "failed";
  stage: string;
  progress: number;
  error: string;
  requested_by: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  stats: {
    capture?: { packets: number | null; data_bytes: number | null; duration_seconds: number | null; link_type: string };
    tools?: Record<string, string>;
    logs?: Record<string, { rows: number; skipped: number; errors: string[] }>;
    log_sha256?: Record<string, string>;
    extracted_files?: number;
  };
}

export interface Column {
  key: string;
  label: string;
  value: (r: Row) => string;
  mono?: boolean;
  /** Clicking the cell filters by this query parameter and the cell's raw value. */
  pivot?: { param: string; raw: (r: Row) => string };
  wrap?: boolean;
}

export interface FilterDef {
  param: string;
  label: string;
  placeholder?: string;
  options?: string[];
}

export interface TabDef {
  key: string;
  label: string;
  endpoint: string;
  countKey: keyof TelemetrySummary["counts"];
  columns: Column[];
  filters: FilterDef[];
  ordering: string[];
}

const s = (v: unknown) => (v === null || v === undefined || v === "" ? "—" : String(v));
const ep = (ip: unknown, port: unknown) => (port === null || port === undefined ? s(ip) : `${ip}:${port}`);
const srcPivot = { param: "ip", raw: (r: Row) => String(r.src_ip) };
const dstPivot = { param: "ip", raw: (r: Row) => String(r.dst_ip) };

const TIME: Column = { key: "ts", label: "Time (UTC)", value: (r) => formatDateTime(r.ts), mono: true };
const SRC: Column = { key: "src", label: "Source", value: (r) => ep(r.src_ip, r.src_port), mono: true, pivot: srcPivot };
const DST: Column = { key: "dst", label: "Destination", value: (r) => ep(r.dst_ip, r.dst_port), mono: true, pivot: dstPivot };
const UID: Column = { key: "uid", label: "UID", value: (r) => s(r.uid), mono: true, pivot: { param: "uid", raw: (r) => String(r.uid) } };

const COMMON_FILTERS: FilterDef[] = [
  { param: "ip", label: "IP / CIDR", placeholder: "10.20.0.0/24" },
  { param: "q", label: "Search" },
];

export const TABS: TabDef[] = [
  {
    key: "connections", label: "Connections", endpoint: "/api/telemetry/connections/", countKey: "connections",
    columns: [
      TIME, SRC, DST,
      { key: "proto", label: "Proto", value: (r) => s(r.proto) },
      { key: "service", label: "Service", value: (r) => s(r.service), pivot: { param: "service", raw: (r) => String(r.service) } },
      { key: "duration", label: "Duration", value: (r) => formatDuration(r.duration as number | null) },
      { key: "orig_bytes", label: "Sent", value: (r) => formatBytes(r.orig_bytes as number | null) },
      { key: "resp_bytes", label: "Received", value: (r) => formatBytes(r.resp_bytes as number | null) },
      { key: "conn_state", label: "State", value: (r) => s(r.conn_state), mono: true, pivot: { param: "conn_state", raw: (r) => String(r.conn_state) } },
      UID,
    ],
    filters: [
      ...COMMON_FILTERS,
      { param: "port", label: "Port", placeholder: "443" },
      { param: "proto", label: "Proto", options: ["tcp", "udp", "icmp"] },
      { param: "conn_state", label: "State", options: ["SF", "S0", "REJ", "RSTO", "RSTR", "SH", "OTH"] },
      { param: "min_bytes", label: "Min bytes", placeholder: "1000000" },
    ],
    ordering: ["ts", "-ts", "-orig_bytes", "-resp_bytes", "-duration"],
  },
  {
    key: "dns", label: "DNS", endpoint: "/api/telemetry/dns/", countKey: "dns",
    columns: [
      TIME, SRC, DST,
      { key: "query", label: "Query", value: (r) => s(r.query), mono: true, wrap: true },
      { key: "qtype_name", label: "Type", value: (r) => s(r.qtype_name) },
      { key: "rcode_name", label: "Result", value: (r) => s(r.rcode_name), pivot: { param: "rcode_name", raw: (r) => String(r.rcode_name) } },
      { key: "answers", label: "Answers", value: (r) => ((r.answers as string[]) ?? []).join(", ") || "—", mono: true, wrap: true },
      UID,
    ],
    filters: [...COMMON_FILTERS, { param: "qtype_name", label: "Type", options: ["A", "AAAA", "TXT", "CNAME", "MX", "NULL", "PTR"] },
      { param: "rcode_name", label: "Result", options: ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"] }],
    ordering: ["ts", "-ts", "query"],
  },
  {
    key: "http", label: "HTTP", endpoint: "/api/telemetry/http/", countKey: "http",
    columns: [
      TIME, SRC, DST,
      { key: "method", label: "Method", value: (r) => s(r.method) },
      { key: "host", label: "Host", value: (r) => s(r.host), mono: true, pivot: { param: "host", raw: (r) => String(r.host) } },
      { key: "uri", label: "URI", value: (r) => s(r.uri), mono: true, wrap: true },
      { key: "status_code", label: "Status", value: (r) => s(r.status_code) },
      { key: "request_body_len", label: "Req body", value: (r) => formatBytes(r.request_body_len as number | null) },
      { key: "user_agent", label: "User-Agent", value: (r) => s(r.user_agent), wrap: true },
      UID,
    ],
    filters: [...COMMON_FILTERS, { param: "method", label: "Method", options: ["GET", "POST", "PUT", "HEAD", "CONNECT"] },
      { param: "status_code", label: "Status", placeholder: "200" }],
    ordering: ["ts", "-ts", "-request_body_len", "-response_body_len"],
  },
  {
    key: "tls", label: "TLS", endpoint: "/api/telemetry/tls/", countKey: "tls",
    columns: [
      TIME, SRC, DST,
      { key: "server_name", label: "SNI", value: (r) => s(r.server_name), mono: true, pivot: { param: "server_name", raw: (r) => String(r.server_name) } },
      { key: "version", label: "Version", value: (r) => s(r.version) },
      { key: "subject", label: "Subject", value: (r) => s(r.subject), wrap: true },
      { key: "issuer", label: "Issuer", value: (r) => s(r.issuer), wrap: true },
      { key: "self_signed", label: "Self-signed", value: (r) => (r.self_signed === null ? "—" : r.self_signed ? "yes" : "no") },
      { key: "not_valid_after", label: "Expires", value: (r) => formatDateTime(r.not_valid_after as string | null).slice(0, 10) },
      UID,
    ],
    filters: [...COMMON_FILTERS, { param: "self_signed", label: "Self-signed", options: ["true", "false"] }],
    ordering: ["ts", "-ts", "server_name"],
  },
  {
    key: "files", label: "Files", endpoint: "/api/telemetry/files/", countKey: "files",
    columns: [
      TIME,
      { key: "src", label: "Client", value: (r) => s(r.src_ip), mono: true, pivot: srcPivot },
      { key: "dst", label: "Server", value: (r) => s(r.dst_ip), mono: true, pivot: dstPivot },
      { key: "source", label: "Via", value: (r) => s(r.source) },
      { key: "mime_type", label: "MIME type", value: (r) => s(r.mime_type), mono: true },
      { key: "seen_bytes", label: "Size", value: (r) => formatBytes(r.seen_bytes as number | null) },
      { key: "sha256", label: "SHA-256", value: (r) => (r.sha256 ? `${String(r.sha256).slice(0, 16)}…` : "—"), mono: true,
        pivot: { param: "hash", raw: (r) => String(r.sha256) } },
      UID,
    ],
    filters: [...COMMON_FILTERS, { param: "hash", label: "Hash", placeholder: "MD5 / SHA-1 / SHA-256" },
      { param: "extracted", label: "Extracted", options: ["true", "false"] }],
    ordering: ["ts", "-ts", "-seen_bytes"],
  },
  {
    key: "alerts", label: "Suricata alerts", endpoint: "/api/telemetry/alerts/", countKey: "alerts",
    columns: [
      TIME, SRC, DST,
      { key: "severity", label: "Sev", value: (r) => s(r.severity) },
      { key: "signature", label: "Signature", value: (r) => s(r.signature), wrap: true,
        pivot: { param: "signature_id", raw: (r) => String(r.signature_id) } },
      { key: "category", label: "Category", value: (r) => s(r.category), wrap: true },
      { key: "app_proto", label: "App", value: (r) => s(r.app_proto) },
      UID,
    ],
    filters: [...COMMON_FILTERS, { param: "severity", label: "Severity ≤", options: ["1", "2", "3"] }],
    ordering: ["ts", "-ts", "severity"],
  },
  {
    key: "notices", label: "Zeek notices", endpoint: "/api/telemetry/notices/", countKey: "notices",
    columns: [
      TIME,
      { key: "kind", label: "Kind", value: (r) => s(r.kind) },
      { key: "name", label: "Name", value: (r) => s(r.name), mono: true },
      { key: "src", label: "Source", value: (r) => s(r.src_ip), mono: true, pivot: srcPivot },
      { key: "dst", label: "Destination", value: (r) => ep(r.dst_ip, r.dst_port), mono: true, pivot: dstPivot },
      { key: "message", label: "Message", value: (r) => s(r.message), wrap: true },
      UID,
    ],
    filters: [...COMMON_FILTERS, { param: "kind", label: "Kind", options: ["notice", "weird"] }],
    ordering: ["ts", "-ts"],
  },
];
