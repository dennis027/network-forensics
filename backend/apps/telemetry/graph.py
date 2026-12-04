"""Host communication graph: who talked to whom, how often and how much.

Edges are aggregated once per evidence file at the end of analysis (stored in the job's
stats), because the full ``GROUP BY src_ip, dst_ip`` takes seconds on millions of rows
(see docs/PERFORMANCE.md). An investigation's graph merges its evidence graphs.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from django.conf import settings
from django.db.models import Count, F, Max, Min, Q, Sum, Value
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


FAN_OUT_CAP = 25  # edges kept per flagged host before the rest compete on volume


def build(evidence_list, *, limit: int = 200, investigation=None) -> dict:
    """Merge the evidence graphs and pick the edges worth drawing.

    Edges between hosts a detection names as a pair are always kept (fetched from the
    connection log when the precomputed top-N missed them), then edges touching any
    flagged host, then everything else by connection count. Nodes carry the best-known
    hostname so the picture reads as "workstation -> c2.example" rather than bare IPs.
    """
    merged: dict[tuple[str, str], dict] = {}
    for ev in evidence_list:
        for e in edges_for_evidence(ev):
            _merge(merged, e)

    flags = _detections(investigation, [ev.pk for ev in evidence_list]) if investigation is not None else None
    pairs, hosts, rule_names = flags or ({}, {}, {})
    missing = [p for p in pairs if p not in merged and (p[1], p[0]) not in merged]
    if missing and evidence_list:
        for e in _pair_edges(missing, [ev.pk for ev in evidence_list]):
            _merge(merged, e)

    def pair_of(e):
        return pairs.get((e["src"], e["dst"])) or pairs.get((e["dst"], e["src"]))

    per_host: dict[str, int] = defaultdict(int)
    tier = {}
    for key, e in sorted(merged.items(), key=lambda kv: (-kv[1]["connections"], -kv[1]["bytes"])):
        if pair_of(e):
            tier[key] = 0
            continue
        hot = [ip for ip in key if ip in hosts]
        if hot and all(per_host[ip] < FAN_OUT_CAP for ip in hot):
            for ip in hot:
                per_host[ip] += 1
            tier[key] = 1
        else:
            tier[key] = 2
    edges = sorted(merged.values(), key=lambda e: (tier[(e["src"], e["dst"])], -e["connections"], -e["bytes"]))
    edges = [{**e, "detections": pair_of(e)} for e in edges[:limit]]

    nets = home_networks()
    nodes: dict[str, dict] = defaultdict(lambda: {"connections": 0, "bytes": 0, "peers": set()})
    for e in edges:
        for ip, peer in ((e["src"], e["dst"]), (e["dst"], e["src"])):
            nodes[ip]["connections"] += e["connections"]
            nodes[ip]["bytes"] += e["bytes"]
            nodes[ip]["peers"].add(peer)

    names = hostnames(list(nodes), [ev.pk for ev in evidence_list]) if evidence_list else {}
    empty = {"detections": 0, "max_severity": None, "rules": []}
    return {
        "nodes": [{"id": ip, "name": names.get(ip), "internal": is_internal(ip, nets),
                   "connections": n["connections"], "bytes": n["bytes"], "degree": len(n["peers"]),
                   **hosts.get(ip, empty)}
                  for ip, n in nodes.items()],
        "edges": edges,
        "rule_names": rule_names,
        "truncated": len(merged) > len(edges),
        "total_edges": len(merged),
    }


def _merge(merged: dict, e: dict) -> None:
    key = (e["src"], e["dst"])
    m = merged.setdefault(key, {"src": e["src"], "dst": e["dst"], "connections": 0, "bytes": 0,
                                "first": e["first"], "last": e["last"]})
    m["connections"] += e["connections"]
    m["bytes"] += e["bytes"]
    m["first"] = min(filter(None, [m["first"], e["first"]]), default=None)
    m["last"] = max(filter(None, [m["last"], e["last"]]), default=None)


def _pair_edges(pairs: list[tuple[str, str]], evidence_ids: list) -> list[dict]:
    q = Q()
    for a, b in pairs:
        q |= Q(src_ip=a, dst_ip=b) | Q(src_ip=b, dst_ip=a)
    rows = (Connection.objects.filter(q, evidence_id__in=evidence_ids).values("src_ip", "dst_ip")
            .annotate(connections=Count("id"),
                      bytes=Sum(Coalesce(F("orig_bytes"), Value(0)) + Coalesce(F("resp_bytes"), Value(0))),
                      first=Min("ts"), last=Max("ts")))
    return [{"src": r["src_ip"], "dst": r["dst_ip"], "connections": r["connections"], "bytes": r["bytes"] or 0,
             "first": r["first"].isoformat() if r["first"] else None,
             "last": r["last"].isoformat() if r["last"] else None} for r in rows]


def _better(sev: str, cur: str | None, rank: dict) -> bool:
    return cur is None or rank[sev] > rank[cur]


def _detections(investigation, evidence_ids: list):
    """Open detections, keyed by host pair and by host, plus display names of the rules seen."""
    from django.apps import apps

    if not apps.is_installed("apps.detections"):
        return None
    from apps.detections.models import SEVERITY_RANK, Detection
    from apps.detections.rules import REGISTRY

    rows = (Detection.objects.filter(investigation=investigation, evidence_id__in=evidence_ids, suppressed=False)
            .exclude(status__in=["false_positive", "benign"]).values_list("src_ip", "dst_ip", "severity", "rule_id"))
    pairs: dict[tuple[str, str], dict] = {}
    hosts: dict[str, dict] = {}
    for src, dst, sev, rule in rows:
        if src and dst:
            p = pairs.setdefault((src, dst), {"count": 0, "max_severity": None, "rules": []})
            p["count"] += 1
            if _better(sev, p["max_severity"], SEVERITY_RANK):
                p["max_severity"] = sev
            if rule not in p["rules"]:
                p["rules"].append(rule)
        for ip in filter(None, {src, dst}):
            h = hosts.setdefault(ip, {"detections": 0, "max_severity": None, "rules": []})
            h["detections"] += 1
            if _better(sev, h["max_severity"], SEVERITY_RANK):
                h["max_severity"] = sev
            if rule not in h["rules"]:
                h["rules"].append(rule)
    seen = {r for h in hosts.values() for r in h["rules"]}
    names = {r: getattr(REGISTRY.get(r), "name", r) for r in sorted(seen)}
    return pairs, hosts, names


def hostnames(ips: list[str], evidence_ids: list) -> dict[str, str]:
    """Most frequent name each address went by: DNS answers, then TLS SNI, then HTTP Host."""
    from .models import DnsEvent, HttpEvent, TlsEvent

    if not ips:
        return {}
    votes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    wanted = set(ips)
    dns = (DnsEvent.objects.filter(evidence_id__in=evidence_ids, answers__overlap=ips).exclude(query="")
           .values_list("query", "answers")[:20000])
    for query, answers in dns:
        for ip in set(answers) & wanted:
            votes[ip][query.rstrip(".").lower()] += 1
    out = {ip: _top(v) for ip, v in votes.items()}
    for model, field in ((TlsEvent, "server_name"), (HttpEvent, "host")):
        rows = (model.objects.filter(evidence_id__in=evidence_ids, dst_ip__in=[ip for ip in ips if ip not in out])
                .exclude(**{field: ""}).values("dst_ip", field).annotate(n=Count("id")))
        fallback: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for r in rows:
            name = r[field].split(":")[0].rstrip(".").lower()
            if name and not _is_ip(name):
                fallback[r["dst_ip"]][name] += r["n"]
        out.update({ip: _top(v) for ip, v in fallback.items()})
    return out


def _top(votes: dict[str, int]) -> str:
    return max(votes.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False
