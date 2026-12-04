"""One merged timeline per investigation, in two lanes.

``network`` lane: what happened on the wire (capture windows, detections, Zeek notices).
``case`` lane: what the team did (evidence acquired, analysis, triage, notes, reports).
Network times are capture times; case times are wall-clock times of the platform.
"""

from __future__ import annotations

from django.apps import apps


def build(investigation, *, lanes=("network", "case"), limit: int = 2000, confirmed_only: bool = False) -> list[dict]:
    events: list[dict] = []
    add = events.append
    inv = investigation

    if "network" in lanes:
        for ev in inv.evidence.all():
            job = ev.analysis_jobs.filter(status="succeeded").order_by("-finished_at").first()
            cap = (job.stats or {}).get("capture", {}) if job else {}
            if cap.get("first_packet_epoch") and cap.get("last_packet_epoch"):
                import datetime as dt

                start = dt.datetime.fromtimestamp(cap["first_packet_epoch"], dt.UTC)
                end = dt.datetime.fromtimestamp(cap["last_packet_epoch"], dt.UTC)
                add({"ts": start, "end": end, "lane": "network", "kind": "capture",
                     "title": f"Capture window: {ev.display_name}",
                     "detail": f"{cap.get('packets') or 0:,} packets", "ref": {"evidence": str(ev.pk)}})
        if apps.is_installed("apps.detections"):
            from apps.detections.models import Detection

            qs = Detection.objects.filter(investigation=inv, suppressed=False)
            qs = qs.filter(status="true_positive") if confirmed_only else qs.exclude(
                status__in=["false_positive", "benign"])
            for d in qs.order_by("first_seen")[:500]:
                add({"ts": d.first_seen, "end": d.last_seen, "lane": "network", "kind": "detection",
                     "severity": d.severity, "title": d.title, "detail": d.explanation[:400],
                     "status": d.status, "techniques": d.techniques, "ref": {"detection": d.pk}})
        if not confirmed_only:
            from apps.telemetry.models import ZeekNotice

            for n in ZeekNotice.objects.filter(investigation=inv, kind="notice").order_by("ts")[:100]:
                add({"ts": n.ts, "lane": "network", "kind": "notice", "title": f"Zeek notice {n.name}",
                     "detail": n.message[:300], "ref": {"uid": n.uid}})

    if "case" in lanes:
        add({"ts": inv.created_at, "lane": "case", "kind": "case", "title": f"Investigation {inv.case_number} opened",
             "detail": inv.title, "ref": {}})
        for t in inv.transitions.select_related("actor"):
            add({"ts": t.created_at, "lane": "case", "kind": "status",
                 "title": f"Status {t.from_status} → {t.to_status}", "detail": t.reason, "actor": t.actor.username,
                 "ref": {}})
        for ev in inv.evidence.select_related("uploaded_by"):
            add({"ts": ev.uploaded_at, "lane": "case", "kind": "evidence",
                 "title": f"Evidence added: {ev.display_name}",
                 "detail": f"SHA-256 {ev.sha256}", "actor": ev.uploaded_by.username if ev.uploaded_by else None,
                 "ref": {"evidence": str(ev.pk)}})
            for job in ev.analysis_jobs.filter(finished_at__isnull=False):
                add({"ts": job.finished_at, "lane": "case", "kind": "analysis",
                     "title": f"Analysis {job.status}: {ev.display_name}", "detail": job.pipeline_version,
                     "ref": {"evidence": str(ev.pk)}})
        for note in inv.notes.select_related("author"):
            add({"ts": note.created_at, "lane": "case", "kind": "note", "title": "Note added",
                 "detail": note.body[:300], "actor": note.author.username, "ref": {"note": note.pk}})
        if apps.is_installed("apps.detections"):
            from apps.detections.models import Detection

            for d in Detection.objects.filter(investigation=inv, triaged_at__isnull=False).select_related("triaged_by"):
                add({"ts": d.triaged_at, "lane": "case", "kind": "triage",
                     "title": f"Triaged as {d.get_status_display()}: {d.title}", "detail": d.verdict_note[:300],
                     "actor": d.triaged_by.username if d.triaged_by else None, "ref": {"detection": d.pk}})
        for r in inv.reports.filter(finalized_at__isnull=False).select_related("finalized_by"):
            add({"ts": r.finalized_at, "lane": "case", "kind": "report", "title": f"Report finalised: {r.title}",
                 "detail": f"SHA-256 {r.snapshot_sha256}", "actor": r.finalized_by.username if r.finalized_by else None,
                 "ref": {"report": str(r.pk)}})

    events.sort(key=lambda e: e["ts"])
    return events[:limit]
