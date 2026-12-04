import type { InvestigationStatus, Workflow } from "@/api/types";

export function needsReason(wf: Workflow | null, from: InvestigationStatus, to: InvestigationStatus): boolean {
  return !!wf?.reason_required.some(([f, t]) => f === from && t === to);
}

export function isPrivileged(wf: Workflow | null, from: InvestigationStatus, to: InvestigationStatus): boolean {
  return !!wf?.privileged.some(([f, t]) => f === from && t === to);
}

export const STATUS_ORDER: InvestigationStatus[] = ["open", "investigating", "escalated", "contained", "resolved", "closed"];
