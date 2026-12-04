"""Aggregate views over loaded telemetry: what an analyst looks at first."""

from __future__ import annotations

from django.db.models import Count, F, Max, Min, Sum, Value
from django.db.models.functions import Coalesce

from apps.telemetry.models import Connection, DnsEvent, ExtractedFile, HttpEvent, SensorAlert, TlsEvent, ZeekNotice

TOP_N = 10


def _bytes():
    return Coalesce(F("orig_bytes"), Value(0)) + Coalesce(F("resp_bytes"), Value(0))


def compute(**scope) -> dict:
    """``scope`` filters every table, e.g. ``evidence_id=...`` or ``investigation_id=...``."""
    conns = Connection.objects.filter(**scope)
    span = conns.aggregate(first=Min("ts"), last=Max("ts"), total_bytes=Sum(_bytes()))
    counts = {
        "connections": conns.count(),
        "dns": DnsEvent.objects.filter(**scope).count(),
        "http": HttpEvent.objects.filter(**scope).count(),
        "tls": TlsEvent.objects.filter(**scope).count(),
        "files": ExtractedFile.objects.filter(**scope).count(),
        "notices": ZeekNotice.objects.filter(**scope).count(),
        "alerts": SensorAlert.objects.filter(**scope).count(),
    }
    hosts = set(conns.values_list("src_ip", flat=True).distinct()) | set(
        conns.values_list("dst_ip", flat=True).distinct())
    return {
        "counts": counts,
        "first_seen": span["first"].isoformat() if span["first"] else None,
        "last_seen": span["last"].isoformat() if span["last"] else None,
        "total_bytes": span["total_bytes"] or 0,
        "unique_hosts": len(hosts),
        "protocols": list(conns.values("proto").annotate(connections=Count("id"), bytes=Sum(_bytes()))
                          .order_by("-connections")),
        "services": list(conns.exclude(service="").values("service").annotate(connections=Count("id"))
                         .order_by("-connections")[:TOP_N]),
        "top_talkers": list(conns.values("src_ip").annotate(bytes=Sum(_bytes()), connections=Count("id"))
                            .order_by("-bytes")[:TOP_N]),
        "top_destinations": list(conns.values("dst_ip").annotate(bytes=Sum(_bytes()), connections=Count("id"))
                                 .order_by("-connections")[:TOP_N]),
        "top_ports": list(conns.exclude(dst_port=None).values("proto", "dst_port").annotate(connections=Count("id"))
                          .order_by("-connections")[:TOP_N]),
        "top_queries": list(DnsEvent.objects.filter(**scope).exclude(query="").values("query")
                            .annotate(count=Count("id")).order_by("-count")[:TOP_N]),
        "conn_states": list(conns.values("conn_state").annotate(connections=Count("id")).order_by("-connections")),
    }


def for_evidence(evidence_id) -> dict:
    return compute(evidence_id=evidence_id)
