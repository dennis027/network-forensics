export type Role = "admin" | "lead" | "analyst" | "viewer";
export type InvestigationStatus = "open" | "investigating" | "escalated" | "contained" | "resolved" | "closed";
export type Priority = "low" | "medium" | "high" | "critical";

export interface UserSummary {
  id: number;
  username: string;
  display_name: string;
  role: Role;
}

export interface CurrentUser extends UserSummary {
  email: string;
  first_name: string;
  last_name: string;
  permissions: { is_admin: boolean; can_create_investigations: boolean; read_only: boolean };
}

export interface AdminUser extends UserSummary {
  email: string;
  first_name: string;
  last_name: string;
  is_active: boolean;
  last_login: string | null;
  date_joined: string;
}

export interface InvestigationListItem {
  id: string;
  case_number: string;
  title: string;
  status: InvestigationStatus;
  priority: Priority;
  lead: UserSummary | null;
  member_count: number;
  is_demo: boolean;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

export interface InvestigationDetail extends Omit<InvestigationListItem, "member_count"> {
  summary: string;
  created_by: UserSummary;
  allowed_transitions: InvestigationStatus[];
  permissions: { can_edit: boolean; can_manage_members: boolean };
}

export interface StatusTransition {
  id: number;
  from_status: InvestigationStatus;
  to_status: InvestigationStatus;
  actor: UserSummary;
  reason: string;
  created_at: string;
}

export interface Member {
  user: UserSummary;
  added_by: UserSummary;
  added_at: string;
}

export interface AuditEvent {
  id: number;
  timestamp: string;
  actor: number | null;
  actor_username: string;
  action: string;
  target_type: string;
  target_id: string;
  investigation: string | null;
  ip_address: string | null;
  details: Record<string, unknown>;
  hash: string;
  case_number?: string;
}

export interface Workflow {
  statuses: { value: InvestigationStatus; label: string }[];
  transitions: Record<InvestigationStatus, InvestigationStatus[]>;
  reason_required: [InvestigationStatus, InvestigationStatus][];
  privileged: [InvestigationStatus, InvestigationStatus][];
}

export interface DashboardSummary {
  investigations: {
    total: number;
    active: number;
    by_status: Record<InvestigationStatus, number>;
    active_by_priority: Partial<Record<Priority, number>>;
  };
  recent_activity: AuditEvent[];
}

export type FileFormat = "pcap" | "pcapng";
export type IntegrityStatus = "verified" | "mismatch" | "missing";
export type JobStatus = "queued" | "running" | "succeeded" | "failed";

export interface AnalysisSummary {
  id: number;
  status: JobStatus;
  stage: string;
  progress: number;
  error: string;
  finished_at: string | null;
}

export interface Evidence {
  id: string;
  investigation: string;
  case_number: string;
  display_name: string;
  description: string;
  source: string;
  acquired_at: string | null;
  file_format: FileFormat;
  size_bytes: number;
  md5: string;
  sha1: string;
  sha256: string;
  uploaded_by: UserSummary;
  uploaded_at: string;
  integrity_status: IntegrityStatus;
  last_verified_at: string | null;
  analysis: AnalysisSummary | null;
}

export interface CustodyEvent {
  id: number;
  action: string;
  actor: number | null;
  actor_username: string;
  timestamp: string;
  ip_address: string | null;
  details: Record<string, unknown>;
}

export interface Note {
  id: number;
  body: string;
  author: UserSummary;
  evidence: string | null;
  evidence_name: string | null;
  pinned: boolean;
  edited: boolean;
  created_at: string;
  updated_at: string;
  can_edit: boolean;
}
