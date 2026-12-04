// Types for detections, suppressions, intelligence, packet views, hunting, graph, timeline and reports.
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type TriageStatus = "open" | "investigating" | "true_positive" | "benign" | "false_positive";

export const TRIAGE_LABELS: Record<TriageStatus, string> = {
  open: "Open",
  investigating: "Investigating",
  true_positive: "True positive",
  benign: "Benign",
  false_positive: "False positive",
};
export const CLOSED_TRIAGE: TriageStatus[] = ["true_positive", "benign", "false_positive"];
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Technique { id: string; name: string; tactic: string; url: string }

export interface Suppression {
  id: number;
  investigation: string | null;
  case_number: string | null;
  rule_id: string;
  ip: string;
  domain: string;
  reason: string;
  created_by: string;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  is_active: boolean;
  hidden_detections: number | null;
}

export interface Detection {
  id: number;
  investigation: string;
  case_number: string;
  evidence: string;
  evidence_name: string;
  rule_id: string;
  source: "engine" | "suricata" | "intel";
  title: string;
  severity: Severity;
  confidence: number;
  techniques: string[];
  attack: Technique[];
  explanation: string;
  recommendations: string[];
  src_ip: string | null;
  dst_ip: string | null;
  entities: Record<string, unknown>;
  metrics: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
  event_count: number;
  uids: string[];
  pivot: Record<string, string | number>;
  status: TriageStatus;
  verdict_note: string;
  triaged_by: string | null;
  triaged_at: string | null;
  suppressed: boolean;
  suppression: Suppression | null;
  created_at: string;
  updated_at: string;
}

export interface DetectionSummary {
  total: number;
  by_severity: Partial<Record<Severity, number>>;
  by_status: Partial<Record<TriageStatus, number>>;
  by_rule: Record<string, number>;
  open_high: number;
  suppressed: number;
}

export interface RuleParam { name: string; type: string; default: unknown; value: unknown; help: string; min: number | null; max: number | null }
export interface Rule {
  id: string;
  name: string;
  description: string;
  source: string;
  severity: Severity;
  techniques: Technique[];
  limitations: string;
  recommendations: string[];
  enabled: boolean;
  params: RuleParam[];
  updated_at: string | null;
  updated_by: string | null;
  detections: number;
}

export type IndicatorType = "ip" | "cidr" | "domain" | "url" | "md5" | "sha1" | "sha256";
export interface Indicator {
  id: number;
  type: IndicatorType;
  value: string;
  investigation: string | null;
  case_number: string | null;
  severity: Severity;
  confidence: number;
  source: string;
  description: string;
  tags: string[];
  active: boolean;
  expires_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  sightings: number;
  last_seen: string | null;
}
export interface Sighting {
  id: number;
  indicator: number;
  investigation: string;
  case_number: string;
  evidence: string;
  evidence_name: string;
  field: string;
  count: number;
  first_seen: string;
  last_seen: string;
  hosts: string[];
}
export interface Enrichment {
  id: number;
  provider: string;
  type: string;
  value: string;
  status: "pending" | "ok" | "error";
  summary: Record<string, unknown>;
  error: string;
  requested_at: string;
  fetched_at: string | null;
}

export interface PacketRow { frame: number; ts: number; src: string; dst: string; protocol: string; length: number; flags: string; info: string }
export interface PacketView {
  id: number;
  evidence: string;
  kind: "packets" | "stream" | "frame";
  uid: string;
  proto: string;
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  frame: number | null;
  status: "queued" | "running" | "succeeded" | "failed";
  error: string;
  result: {
    packets?: PacketRow[];
    total?: number;
    truncated?: boolean;
    filter?: string;
    segments?: { node: 0 | 1; hex: string }[];
    bytes?: { client: number; server: number };
    detail?: string;
    hex?: string;
  };
}

export interface StackRow { value: string | number | null; count: number; hosts: number | null; first: string; last: string }
export interface StackResult { dataset: string; field: string; order: "common" | "rare"; records: number; distinct: number; rows: StackRow[] }
export interface LibraryHunt { key: string; name: string; dataset: string; stack_field: string; order: "common" | "rare"; params: Record<string, string | number>; description: string }
export interface SavedHunt { id: number; name: string; description: string; dataset: string; params: Record<string, string | number>; stack_field: string; owner: string; shared: boolean; editable: boolean }

export interface GraphNode {
  id: string; name: string | null; internal: boolean; connections: number; bytes: number; degree: number;
  detections: number; max_severity: Severity | null; rules: string[];
}
export interface EdgeDetections { count: number; max_severity: Severity; rules: string[] }
export interface GraphEdge {
  src: string; dst: string; connections: number; bytes: number; first: string | null; last: string | null;
  detections: EdgeDetections | null;
}
export interface GraphData { nodes: GraphNode[]; edges: GraphEdge[]; rule_names: Record<string, string>; truncated: boolean; total_edges: number }

export interface TimelineEvent {
  ts: string;
  end?: string;
  lane: "network" | "case";
  kind: string;
  title: string;
  detail?: string;
  severity?: Severity;
  status?: TriageStatus;
  actor?: string | null;
  techniques?: string[];
  ref: Record<string, string | number>;
}

export interface Histogram { bucket_seconds: number | null; first?: string; last?: string; buckets: { t: string; connections: number; bytes: number }[] }

export interface ReportOptions {
  include_open: boolean;
  include_dismissed: boolean;
  include_notes: boolean;
  include_custody: boolean;
  include_timeline: boolean;
  include_telemetry: boolean;
}
export interface Report {
  id: string;
  investigation: string;
  case_number: string;
  investigation_title: string;
  title: string;
  summary: string;
  conclusions: string;
  options: ReportOptions;
  status: "draft" | "final";
  created_by: string;
  created_at: string;
  updated_at: string;
  finalized_by: string | null;
  finalized_at: string | null;
  snapshot_sha256: string;
}

/** Explorer URL for a detection's supporting events. */
export function pivotQuery(d: { investigation: string; evidence: string; pivot: Record<string, string | number> }) {
  const q: Record<string, string> = { investigation: d.investigation, evidence: d.evidence };
  for (const [k, v] of Object.entries(d.pivot)) q[k] = String(v);
  return { path: "/traffic", query: q };
}
