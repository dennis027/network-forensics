"""Assemble a report snapshot: a self-contained, JSON-serialisable record of the case.

The structure keeps three things apart, all the way to the PDF:
  1. observed facts   - evidence, hashes, custody, telemetry statistics (what the data says)
  2. hypotheses       - detections raised by rules (what the platform suspects)
  3. conclusions      - analyst verdicts, notes, summary and conclusions (what people decided)
"""

from __future__ import annotations

import hashlib
import json

from django.apps import apps
from django.db.models import Q
from django.utils import timezone

from . import timeline

SNAPSHOT_VERSION = 1


def canonical(snapshot: dict) -> bytes:
    body = {k: v for k, v in snapshot.items() if k != "integrity"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()


def digest(snapshot: dict) -> str:
    return hashlib.sha256(canonical(snapshot)).hexdigest()


def _iso(value):
    return value.isoformat() if value else None


def build(report, *, generated_by) -> dict:
    inv = report.investigation
    opts = report.options or {}
    members = [m.user.display_name for m in inv.memberships.select_related("user")]
    snap = {
        "version": SNAPSHOT_VERSION,
        "report": {"id": str(report.pk), "title": report.title, "status": report.status,
                   "generated_at": _iso(timezone.now()), "generated_by": generated_by.display_name if generated_by
                   else None, "created_by": report.created_by.display_name},
        "investigation": {"id": str(inv.pk), "case_number": inv.case_number, "title": inv.title,
                          "summary": inv.summary, "status": inv.status, "priority": inv.priority,
                          "lead": inv.lead.display_name if inv.lead else None, "members": members,
                          "opened": _iso(inv.created_at), "closed": _iso(inv.closed_at)},
        "conclusions": {"summary": report.summary, "conclusions": report.conclusions},
        "evidence": _evidence(inv, opts.get("include_custody", True)),
        "methodology": _methodology(inv),
        "telemetry": _telemetry(inv) if opts.get("include_telemetry", True) else None,
        "findings": _findings(inv, opts),
        "indicators": _indicators(inv),
        "notes": _notes(inv) if opts.get("include_notes", True) else [],
        "timeline": [_event(e) for e in timeline.build(inv, confirmed_only=not opts.get("include_open", True))]
        if opts.get("include_timeline", True) else [],
    }
    snap["attack"] = _attack(snap["findings"])
    snap["integrity"] = {"sha256": digest(snap), "algorithm": "SHA-256 over canonical JSON (sorted keys) "
                                                               "of every section except 'integrity'"}
    return snap


def _event(e: dict) -> dict:
    return {k: (_iso(v) if hasattr(v, "isoformat") else v) for k, v in e.items()}


def _evidence(inv, include_custody: bool) -> list[dict]:
    out = []
    for ev in inv.evidence.select_related("uploaded_by").order_by("uploaded_at"):
        item = {"id": str(ev.pk), "name": ev.display_name, "format": ev.file_format, "size_bytes": ev.size_bytes,
                "md5": ev.md5, "sha1": ev.sha1, "sha256": ev.sha256, "source": ev.source,
                "acquired_at": _iso(ev.acquired_at), "uploaded_at": _iso(ev.uploaded_at),
                "uploaded_by": ev.uploaded_by.display_name if ev.uploaded_by else None,
                "integrity": ev.integrity_status, "last_verified": _iso(ev.last_verified_at)}
        if include_custody:
            item["custody"] = [{"at": _iso(c.timestamp), "action": c.action,
                                "actor": c.actor.display_name if c.actor else (c.actor_username or "system"),
                                "details": c.details} for c in ev.custody_events.select_related("actor")]
        out.append(item)
    return out


def _methodology(inv) -> dict:
    tools, pipelines, rule_files, captures = {}, set(), set(), []
    for ev in inv.evidence.all():
        job = ev.analysis_jobs.filter(status="succeeded").order_by("-finished_at").first()
        if not job:
            continue
        pipelines.add(job.pipeline_version)
        tools.update(job.stats.get("tools", {}))
        rule_files.update((job.stats.get("suricata") or {}).get("rule_files", []))
        captures.append({"evidence": ev.display_name, "packets": (job.stats.get("capture") or {}).get("packets"),
                         "log_sha256": job.stats.get("log_sha256", {}),
                         "eve_sha256": (job.stats.get("suricata") or {}).get("eve_sha256")})
    rules = []
    if apps.is_installed("apps.detections"):
        from apps.detections import engine

        rules = [{"id": r.id, "name": r.name, "params": p} for r, p in engine.enabled_rules()]
    return {"pipelines": sorted(pipelines), "tools": tools, "suricata_rule_files": sorted(rule_files),
            "rules": rules, "captures": captures,
            "statement": ("Captures were hashed (MD5, SHA-1, SHA-256) on receipt and stored read-only. Each was "
                          "re-hashed before analysis. Zeek and Suricata parsed the original capture in an isolated "
                          "sandbox; derived logs were hashed (above) and loaded into the case database. Packet "
                          "views were read from the original capture on demand. Detections are rule-generated "
                          "hypotheses; only findings an analyst marked as true positives are conclusions.")}


def _telemetry(inv) -> dict:
    from apps.analysis import summary

    s = summary.compute(investigation_id=inv.pk)
    return {k: s[k] for k in ("counts", "first_seen", "last_seen", "total_bytes", "unique_hosts", "top_talkers",
                              "top_destinations", "top_ports", "top_queries")}


def _findings(inv, opts) -> dict:
    if not apps.is_installed("apps.detections"):
        return {"confirmed": [], "open": [], "dismissed": []}
    from apps.detections.attack import describe
    from apps.detections.models import Detection

    def row(d):
        return {"id": d.pk, "title": d.title, "rule_id": d.rule_id, "source": d.source, "severity": d.severity,
                "confidence": d.confidence, "status": d.status, "explanation": d.explanation,
                "attack": [describe(t) for t in d.techniques], "src_ip": d.src_ip, "dst_ip": d.dst_ip,
                "first_seen": _iso(d.first_seen), "last_seen": _iso(d.last_seen), "event_count": d.event_count,
                "uids": d.uids[:20], "evidence": d.evidence.display_name, "verdict_note": d.verdict_note,
                "triaged_by": d.triaged_by.display_name if d.triaged_by else None,
                "triaged_at": _iso(d.triaged_at), "recommendations": d.recommendations}

    qs = (Detection.objects.filter(investigation=inv, suppressed=False)
          .select_related("evidence", "triaged_by").order_by("-severity_rank", "first_seen"))
    out = {"confirmed": [row(d) for d in qs.filter(status="true_positive")], "open": [], "dismissed": []}
    if opts.get("include_open", True):
        out["open"] = [row(d) for d in qs.filter(status__in=["open", "investigating"])]
    if opts.get("include_dismissed", False):
        out["dismissed"] = [row(d) for d in qs.filter(status__in=["benign", "false_positive"])]
    out["suppressed_count"] = Detection.objects.filter(investigation=inv, suppressed=True).count()
    return out


def _indicators(inv) -> list[dict]:
    if not apps.is_installed("apps.intel"):
        return []
    from apps.intel.models import Indicator, Sighting

    seen = {s.indicator_id: s for s in Sighting.objects.filter(investigation=inv).order_by("-count")}
    qs = Indicator.objects.filter(Q(investigation=inv) | Q(pk__in=list(seen))).order_by("type", "value")
    return [{"type": i.type, "value": i.value, "severity": i.severity, "source": i.source,
             "description": i.description, "scope": "case" if i.investigation_id else "global",
             "seen": i.pk in seen,
             "sightings": sum(s.count for s in Sighting.objects.filter(indicator=i, investigation=inv))}
            for i in qs]


def _notes(inv) -> list[dict]:
    return [{"at": _iso(n.created_at), "author": n.author.display_name, "body": n.body, "pinned": n.pinned}
            for n in inv.notes.select_related("author").order_by("-pinned", "created_at")]


def _attack(findings: dict) -> list[dict]:
    seen: dict[str, dict] = {}
    for f in findings.get("confirmed", []) + findings.get("open", []):
        for t in f["attack"]:
            item = seen.setdefault(t["id"], {**t, "confirmed": 0, "open": 0})
            item["confirmed" if f["status"] == "true_positive" else "open"] += 1
    return sorted(seen.values(), key=lambda t: (t["tactic"], t["id"]))
