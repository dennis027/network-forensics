"""Rule framework. A rule is a class with a stable id, ATT&CK mapping, typed parameters
and a ``run`` generator that yields ``Finding`` objects built from real numbers.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import math
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from django.conf import settings
from django.db import connection

REGISTRY: dict[str, type[Rule]] = {}


@dataclass(frozen=True)
class Param:
    default: float | int | str | bool
    help: str
    min: float | None = None
    max: float | None = None

    @property
    def kind(self) -> str:
        return type(self.default).__name__

    def coerce(self, value):
        if isinstance(self.default, bool):
            if isinstance(value, bool):
                return value
            raise ValueError("must be true or false")
        if isinstance(self.default, int | float):
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError("must be a number")
            value = type(self.default)(value)
            if self.min is not None and value < self.min:
                raise ValueError(f"must be at least {self.min}")
            if self.max is not None and value > self.max:
                raise ValueError(f"must be at most {self.max}")
            return value
        if not isinstance(value, str) or len(value) > 500:
            raise ValueError("must be text (max 500 characters)")
        return value.strip()


@dataclass
class Finding:
    key: tuple                      # identity within (rule, evidence): stable across re-runs
    title: str
    severity: str
    confidence: int
    explanation: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    src_ip: str | None = None
    dst_ip: str | None = None
    event_count: int = 0
    uids: list[str] = field(default_factory=list)
    entities: dict = field(default_factory=dict)
    metrics: dict = field(default_factory=dict)
    pivot: dict = field(default_factory=dict)
    techniques: list[str] | None = None      # overrides the rule's own mapping (Suricata, intel)
    recommendations: list[str] | None = None


class Context:
    """What a rule may use: the evidence, its scope, home networks, and a few helpers."""

    def __init__(self, evidence):
        self.evidence = evidence
        self.evidence_id = evidence.pk
        self.home_nets = [ipaddress.ip_network(n, strict=False) for n in settings.DETECTION_HOME_NETS]

    def is_internal(self, ip: str | None) -> bool:
        if not ip:
            return False
        addr = ipaddress.ip_address(ip)
        return any(addr in n for n in self.home_nets if n.version == addr.version)

    def internal_sql(self, column: str) -> tuple[str, list[str]]:
        """SQL fragment true when ``column`` (inet) is inside a home network."""
        if not self.home_nets:
            return "FALSE", []
        return "(" + " OR ".join(f"{column} <<= %s::inet" for _ in self.home_nets) + ")", [
            str(n) for n in self.home_nets]

    def query(self, sql: str, params) -> list[tuple]:
        with connection.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()

    def names_for(self, ip: str, limit: int = 3) -> list[str]:
        """Domain names that resolved to, or were requested from, ``ip`` in this capture."""
        from apps.telemetry.models import DnsEvent, HttpEvent, TlsEvent

        names: list[str] = []
        for qs in (TlsEvent.objects.filter(evidence_id=self.evidence_id, dst_ip=ip).exclude(server_name="")
                   .values_list("server_name", flat=True),
                   HttpEvent.objects.filter(evidence_id=self.evidence_id, dst_ip=ip).exclude(host="")
                   .values_list("host", flat=True),
                   DnsEvent.objects.filter(evidence_id=self.evidence_id, answers__contains=[ip])
                   .values_list("query", flat=True)):
            for name in qs.distinct()[:limit]:
                if name and name != ip and name not in names:
                    names.append(name)
        return names[:limit]


class Rule:
    id: str = ""
    name: str = ""
    description: str = ""
    techniques: list[str] = []
    severity: str = "medium"
    source: str = "engine"
    params: dict[str, Param] = {}
    limitations: str = ""
    recommendations: list[str] = []

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.id:
            REGISTRY[cls.id] = cls

    def run(self, ctx: Context, p: dict) -> Iterator[Finding]:  # pragma: no cover - interface
        raise NotImplementedError


# --- small statistics helpers used by several rules -------------------------------------------

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GiB"


def fmt_span(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 90:
        return f"{seconds:.0f} s"
    if seconds < 5400:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


TWO_LEVEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz",
                      "com.br", "com.cn", "com.mx", "co.za", "co.in", "com.tr", "com.sg", "co.kr"}


def registered_domain(name: str) -> str:
    """Approximate eTLD+1 (no public-suffix download in an offline sandbox)."""
    labels = name.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def severity_at_least(base: str, floor: str) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    return order[max(order.index(base), order.index(floor))]
