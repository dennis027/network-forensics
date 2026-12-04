export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function relativeTime(iso: string, now: Date = new Date()): string {
  const seconds = Math.round((now.getTime() - new Date(iso).getTime()) / 1000);
  if (seconds < 45) return "just now";
  const units: [number, string][] = [
    [60, "minute"],
    [3600, "hour"],
    [86400, "day"],
    [86400 * 30, "month"],
    [86400 * 365, "year"],
  ];
  let chosen: [number, string] = units[0];
  for (const u of units) if (seconds >= u[0]) chosen = u;
  const n = Math.round(seconds / chosen[0]);
  return `${n} ${chosen[1]}${n === 1 ? "" : "s"} ago`;
}

const ACTION_LABELS: Record<string, string> = {
  "auth.login": "signed in",
  "auth.login_failed": "failed sign-in",
  "auth.logout": "signed out",
  "user.created": "created user",
  "user.updated": "updated user",
  "investigation.created": "opened investigation",
  "investigation.updated": "updated investigation",
  "investigation.status_changed": "changed status",
  "investigation.member_added": "added member",
  "investigation.member_removed": "removed member",
  "note.created": "added a note",
  "note.updated": "edited a note",
  "evidence.uploaded": "added evidence",
  "evidence.updated": "updated evidence metadata",
  "evidence.verified": "verified evidence integrity",
  "evidence.integrity_failed": "evidence FAILED integrity check",
  "evidence.exported": "downloaded evidence",
  "analysis.queued": "queued analysis",
  "analysis.completed": "analysis completed",
  "analysis.failed": "analysis failed",
  "artifact.exported": "downloaded an extracted file",
  "detections.run": "ran detection rules",
  "detection.triaged": "triaged detection",
  "detection.rule_updated": "tuned a detection rule",
  "suppression.created": "added a suppression",
  "suppression.revoked": "revoked a suppression",
  "indicator.created": "added indicator",
  "indicator.updated": "updated indicator",
  "indicator.imported": "imported indicators",
  "enrichment.requested": "requested enrichment",
  "packets.viewed": "viewed packets",
  "report.created": "created report",
  "report.updated": "edited report",
  "report.finalized": "finalised report",
  "report.exported": "exported report",
  "token.created": "created API token",
  "token.revoked": "revoked API token",
};

export function describeAction(action: string, details: Record<string, unknown>): string {
  const base = ACTION_LABELS[action] ?? action;
  if (action === "investigation.status_changed") return `${base}: ${details.from} → ${details.to}`;
  if (action.startsWith("investigation.member_")) return `${base} ${details.user}`;
  if (action.startsWith("evidence.") && details.filename) return `${base} ${details.filename}`;
  if (action === "detection.triaged") return `${base}: ${details.title} → ${details.to}`;
  if (action === "detection.rule_updated") return `${base} ${details.rule_id}`;
  if (action === "indicator.created") return `${base} ${details.value}`;
  if (action.startsWith("report.") && details.title) return `${base} "${details.title}"`;
  if (action === "packets.viewed") return `${base} (${details.kind}, uid ${details.uid})`;
  if (action === "investigation.updated") return `${base} (${Object.keys((details.changes as object) ?? {}).join(", ")})`;
  return base;
}

export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 2 : 1)} ${units[i]}`;
}

export function formatNumber(n: number | null | undefined): string {
  return n === null || n === undefined ? "—" : n.toLocaleString("en-US");
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const m = Math.floor(seconds / 60);
  if (m < 60) return `${m}m ${Math.round(seconds % 60)}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

export const CUSTODY_LABELS: Record<string, string> = {
  acquired: "Acquired: uploaded and hashed",
  verified: "Integrity verified",
  verification_failed: "Integrity check FAILED",
  exported: "Exported (downloaded)",
  analysis_started: "Analysis started",
  analysis_completed: "Analysis completed",
  analysis_failed: "Analysis failed",
  metadata_updated: "Metadata updated",
  restored: "Restored to the evidence store (hash matched)",
};
