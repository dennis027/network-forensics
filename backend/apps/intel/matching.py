"""Match active indicators against one evidence file's telemetry.

Produces one detection finding per indicator (with every host and field it touched) and
refreshes that evidence's ``Sighting`` rows. Called by the ``ioc_match`` detection rule,
both after analysis and as a retro-hunt when new indicators are added.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from django.db import transaction
from django.db.models import Count, Max, Min, Q

from apps.detections.rules.base import Context, Finding
from apps.telemetry.models import Connection, DnsEvent, ExtractedFile, HttpEvent, TlsEvent

from .models import Indicator, Sighting

SEVERITY_CONFIDENCE_FLOOR = 50


class Hits:
    def __init__(self):
        self.by_indicator: dict[int, dict] = {}

    def add(self, ind: Indicator, field: str, count: int, first, last, hosts, uids):
        h = self.by_indicator.setdefault(ind.pk, {"indicator": ind, "fields": {}, "uids": []})
        f = h["fields"].setdefault(field, {"count": 0, "first": first, "last": last, "hosts": set()})
        f["count"] += count
        f["first"], f["last"] = min(f["first"], first), max(f["last"], last)
        f["hosts"].update(str(x) for x in hosts if x)
        for u in uids:
            if u and u not in h["uids"] and len(h["uids"]) < 200:
                h["uids"].append(u)


def applicable_indicators(evidence):
    return list(Indicator.objects.active().filter(Q(investigation__isnull=True) |
                                                  Q(investigation_id=evidence.investigation_id)))


def _match_ips(ev_id, indicators, hits: Hits, match_dns_answers: bool):
    exact = {i.value: i for i in indicators if i.type == "ip"}
    nets = [(ipaddress.ip_network(i.value), i) for i in indicators if i.type == "cidr"]
    conns = Connection.objects.filter(evidence_id=ev_id)
    for column, other in (("dst_ip", "src_ip"), ("src_ip", "dst_ip")):
        groups = []
        if exact:
            groups.append((conns.filter(**{f"{column}__in": list(exact)}), lambda v: [exact.get(v)]))
        for net, ind in nets:
            groups.append((conns.filter(**{f"{column}__net_within": str(net)}), lambda v, ind=ind: [ind]))
        for qs, resolve in groups:
            rows = (qs.values(column).annotate(n=Count("id"), first=Min("ts"), last=Max("ts"))
                    .order_by())
            for r in rows:
                for ind in filter(None, resolve(r[column])):
                    peers = list(qs.filter(**{column: r[column]}).values_list(other, flat=True).distinct()[:50])
                    uids = list(qs.filter(**{column: r[column]}).values_list("uid", flat=True)[:50])
                    hits.add(ind, f"conn.{column}", r["n"], r["first"], r["last"], peers, uids)
    if match_dns_answers and exact:
        for ip, ind in exact.items():
            qs = DnsEvent.objects.filter(evidence_id=ev_id, answers__contains=[ip])
            agg = qs.aggregate(n=Count("id"), first=Min("ts"), last=Max("ts"))
            if agg["n"]:
                hits.add(ind, "dns.answer", agg["n"], agg["first"], agg["last"],
                         qs.values_list("src_ip", flat=True).distinct()[:50], qs.values_list("uid", flat=True)[:50])


def _suffixes(name: str):
    labels = name.lower().rstrip(".").split(".")
    for i in range(len(labels) - 1):
        yield ".".join(labels[i:])


def _match_domains(ev_id, indicators, hits: Hits):
    domains = {i.value: i for i in indicators if i.type == "domain"}
    if not domains:
        return
    sources = (
        ("dns.query", DnsEvent, "query", "src_ip"),
        ("http.host", HttpEvent, "host", "src_ip"),
        ("tls.sni", TlsEvent, "server_name", "src_ip"),
    )
    for field, model, column, host_col in sources:
        names = (model.objects.filter(evidence_id=ev_id).exclude(**{column: ""}).values(column)
                 .annotate(n=Count("id"), first=Min("ts"), last=Max("ts")).order_by())
        for r in names.iterator(chunk_size=5000):
            name = r[column].split(":")[0] if model is HttpEvent else r[column]
            for suffix in _suffixes(name):
                ind = domains.get(suffix)
                if ind is None:
                    continue
                qs = model.objects.filter(evidence_id=ev_id, **{column: r[column]})
                hits.add(ind, field, r["n"], r["first"], r["last"],
                         qs.values_list(host_col, flat=True).distinct()[:50], qs.values_list("uid", flat=True)[:50])
                break


def _match_urls(ev_id, indicators, hits: Hits):
    urls = [i for i in indicators if i.type == "url"]
    for ind in urls:
        parts = urlsplit(ind.value)
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        host_q = Q(host__iexact=parts.hostname) | Q(host__iexact=f"{parts.hostname}:{parts.port}") \
            if parts.port else Q(host__iexact=parts.hostname)
        qs = HttpEvent.objects.filter(evidence_id=ev_id).filter(host_q)
        qs = qs.filter(uri=path) if parts.query else qs.filter(Q(uri=path) | Q(uri__startswith=f"{path}?"))
        agg = qs.aggregate(n=Count("id"), first=Min("ts"), last=Max("ts"))
        if agg["n"]:
            hits.add(ind, "http.url", agg["n"], agg["first"], agg["last"],
                     qs.values_list("src_ip", flat=True).distinct()[:50], qs.values_list("uid", flat=True)[:50])


def _match_hashes(ev_id, indicators, hits: Hits):
    for t in ("md5", "sha1", "sha256"):
        wanted = {i.value: i for i in indicators if i.type == t}
        if not wanted:
            continue
        files = ExtractedFile.objects.filter(evidence_id=ev_id, **{f"{t}__in": list(wanted)})
        for f in files:
            hits.add(wanted[getattr(f, t)], f"file.{t}", 1, f.ts, f.ts, [f.src_ip, f.dst_ip], [f.uid])


def findings_for_evidence(ctx: Context, *, match_dns_answers: bool = True):
    evidence = ctx.evidence
    indicators = applicable_indicators(evidence)
    hits = Hits()
    if indicators:
        _match_ips(evidence.pk, indicators, hits, match_dns_answers)
        _match_domains(evidence.pk, indicators, hits)
        _match_urls(evidence.pk, indicators, hits)
        _match_hashes(evidence.pk, indicators, hits)
    _store_sightings(evidence, hits)
    for h in hits.by_indicator.values():
        yield _finding(ctx, h)


def _store_sightings(evidence, hits: Hits) -> None:
    with transaction.atomic():
        Sighting.objects.filter(evidence=evidence).delete()
        Sighting.objects.bulk_create([
            Sighting(indicator=h["indicator"], investigation_id=evidence.investigation_id, evidence=evidence,
                     field=field, count=f["count"], first_seen=f["first"], last_seen=f["last"],
                     hosts=sorted(f["hosts"])[:50])
            for h in hits.by_indicator.values() for field, f in h["fields"].items()
        ])


def _finding(ctx: Context, h: dict) -> Finding:
    ind: Indicator = h["indicator"]
    fields = h["fields"]
    total = sum(f["count"] for f in fields.values())
    hosts = sorted({x for f in fields.values() for x in f["hosts"]})
    internal = [x for x in hosts if ctx.is_internal(x)]
    first = min(f["first"] for f in fields.values())
    last = max(f["last"] for f in fields.values())
    where = ", ".join(f"{name} ×{f['count']}" for name, f in sorted(fields.items()))
    src = internal[0] if internal else (hosts[0] if hosts else None)
    dst = ind.value if ind.type == "ip" else None
    scope = "this investigation's" if ind.investigation_id else "the global"
    text = (f"Indicator {ind.type} '{ind.value}' from {scope} library ({ind.source or 'no source recorded'}) "
            f"appeared {total} time(s): {where}. Internal hosts involved: {', '.join(internal[:10]) or 'none'}.")
    if ind.description:
        text += f" Indicator note: {ind.description[:300]}"
    pivot = {"tab": "connections", "ip": ind.value} if ind.type in ("ip", "cidr") else \
        {"tab": "dns", "query": ind.value} if ind.type == "domain" else \
        {"tab": "files", "hash": ind.value} if ind.type in ("md5", "sha1", "sha256") else \
        {"tab": "http", "host": urlsplit(ind.value).hostname or ""}
    return Finding(
        key=(ind.pk,), title=f"Known-bad {ind.get_type_display().lower()} {ind.value[:120]} observed",
        severity=ind.severity, confidence=max(SEVERITY_CONFIDENCE_FLOOR, ind.confidence), explanation=text,
        first_seen=first, last_seen=last, src_ip=src, dst_ip=dst, event_count=total, uids=h["uids"],
        entities={"indicator_id": ind.pk, "indicator": ind.value, "indicator_type": ind.type, "hosts": hosts[:50],
                  "fields": sorted(fields), "source": ind.source, "tags": ind.tags,
                  "domain": ind.value if ind.type == "domain" else ""},
        metrics={"matches": total, "fields": {k: v["count"] for k, v in fields.items()}},
        pivot=pivot, techniques=[],
    )


def evidence_to_rescan(indicators) -> dict:
    """{evidence_id: evidence} for every analysed capture an indicator set could match."""
    from apps.analysis.models import JobStatus
    from apps.evidence.models import Evidence

    scopes = {i.investigation_id for i in indicators}
    qs = Evidence.objects.filter(analysis_jobs__status=JobStatus.SUCCEEDED).distinct()
    if None not in scopes:
        qs = qs.filter(investigation_id__in=scopes)
    return {e.pk: e for e in qs}

