"""Host communication graph: who talked to whom, how often and how much.

Edges are aggregated once per evidence file at the end of analysis (stored in the job's
stats), because the full ``GROUP BY src_ip, dst_ip`` takes seconds on millions of rows
(see docs/PERFORMANCE.md). An investigation's graph merges its evidence graphs.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from django.conf import settings
from django.db.models import Count, F, Max, Min, Sum, Value
from django.db.models.functions import Coalesce

from .models import Connection

EDGE_LIMIT = 500


def home_networks():
    return [ipaddress.ip_network(n, strict=False) for n in settings.DETECTION_HOME_NETS]


def is_internal(ip: str, nets=None) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in (nets if nets is not None else home_networks()) if n.version == addr.version)


def compute_edges(limit: int = EDGE_LIMIT, **scope) -> list[dict]:
    rows = (Connection.objects.filter(**scope).values("src_ip", "dst_ip")
            .annotate(connections=Count("id"),
                      bytes=Sum(Coalesce(F("orig_bytes"), Value(0)) + Coalesce(F("resp_bytes"), Value(0))),
                      first=Min("ts"), last=Max("ts"))
            .order_by("-connections")[:limit])
    return [{"src": r["src_ip"], "dst": r["dst_ip"], "connections": r["connections"], "bytes": r["bytes"] or 0,
             "first": r["first"].isoformat() if r["first"] else None,
             "last": r["last"].isoformat() if r["last"] else None} for r in rows]


def edges_for_evidence(evidence) -> list[dict]:
    from apps.analysis.models import JobStatus

    job = evidence.analysis_jobs.filter(status=JobStatus.SUCCEEDED).order_by("-finished_at").first()
    if job and isinstance(job.stats.get("graph"), list):
        return job.stats["graph"]
    return compute_edges(evidence_id=evidence.pk)


def build(evidence_list, *, limit: int = 200, investigation=None) -> dict:
    merged: dict[tuple[str, str], dict] = {}
    for ev in evidence_list:
        for e in edges_for_evidence(ev):
            key = (e["src"], e["dst"])
            m = merged.setdefault(key, {"src": e["src"], "dst": e["dst"], "connections": 0, "bytes": 0,
                                        "first": e["first"], "last": e["last"]})
            m["connections"] += e["connections"]
            m["bytes"] += e["bytes"]
            m["first"] = min(filter(None, [m["first"], e["first"]]), default=None)
            m["last"] = max(filter(None, [m["last"], e["last"]]), default=None)
    edges = sorted(merged.values(), key=lambda e: (-e["connections"], -e["bytes"]))[:limit]

    nets = home_networks()
    nodes: dict[str, dict] = defaultdict(lambda: {"connections": 0, "bytes": 0, "peers": set()})
    for e in edges:
        for ip, peer in ((e["src"], e["dst"]), (e["dst"], e["src"])):
            nodes[ip]["connections"] += e["connections"]
            nodes[ip]["bytes"] += e["bytes"]
            nodes[ip]["peers"].add(peer)

    alerts = _detections_by_ip(investigation, list(nodes)) if investigation is not None else {}
    return {
        "nodes": [{"id": ip, "internal": is_internal(ip, nets), "connections": n["connections"], "bytes": n["bytes"],
                   "degree": len(n["peers"]), **alerts.get(ip, {"detections": 0, "max_severity": None})}
                  for ip, n in nodes.items()],
        "edges": edges,
        "truncated": len(merged) > len(edges),
        "total_edges": len(merged),
    }


def _detections_by_ip(investigation, ips: list[str]) -> dict:
    from django.apps import apps

    if not apps.is_installed("apps.detections") or not ips:
        return {}
    from apps.detections.models import SEVERITY_RANK, Detection

    out: dict[str, dict] = {}
    rows = (Detection.objects.filter(investigation=investigation, suppressed=False)
            .exclude(status__in=["false_positive", "benign"]).values_list("src_ip", "dst_ip", "severity"))
    wanted = set(ips)
    for src, dst, sev in rows:
        for ip in {src, dst} & wanted:
            cur = out.setdefault(ip, {"detections": 0, "max_severity": None})
            cur["detections"] += 1
            if cur["max_severity"] is None or SEVERITY_RANK[sev] > SEVERITY_RANK[cur["max_severity"]]:
                cur["max_severity"] = sev
    return out
