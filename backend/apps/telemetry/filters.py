"""Query filters shared by every telemetry endpoint (explorers and hunting)."""

import ipaddress

import django_filters as filters
from django.db.models import F, Q, Value
from django.db.models.functions import Coalesce
from rest_framework.exceptions import ValidationError

from .models import Connection, DnsEvent, ExtractedFile, HttpEvent, SensorAlert, TlsEvent, ZeekNotice


def parse_network(value: str) -> tuple[str, bool]:
    """Return (normalised value, is_network). Raises a 400 for anything that is not an IP or CIDR."""
    value = value.strip()
    try:
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False)), True
        return str(ipaddress.ip_address(value)), False
    except ValueError:
        raise ValidationError({"detail": f"'{value}' is not an IP address or CIDR block."}) from None


def ip_q(field: str, value: str) -> Q:
    norm, is_net = parse_network(value)
    return Q(**{f"{field}__net_within" if is_net else field: norm})


class TelemetryFilter(filters.FilterSet):
    investigation = filters.UUIDFilter(field_name="investigation_id")
    evidence = filters.UUIDFilter(field_name="evidence_id")
    ts_after = filters.IsoDateTimeFilter(field_name="ts", lookup_expr="gte")
    ts_before = filters.IsoDateTimeFilter(field_name="ts", lookup_expr="lte")
    uid = filters.CharFilter(field_name="uid")
    ip = filters.CharFilter(method="filter_ip", label="Source or destination IP/CIDR")
    src_ip = filters.CharFilter(method="filter_src")
    dst_ip = filters.CharFilter(method="filter_dst")
    q = filters.CharFilter(method="filter_text", label="Free-text search")

    text_fields: tuple[str, ...] = ()

    def filter_ip(self, qs, name, value):
        return qs.filter(ip_q("src_ip", value) | ip_q("dst_ip", value))

    def filter_src(self, qs, name, value):
        return qs.filter(ip_q("src_ip", value))

    def filter_dst(self, qs, name, value):
        return qs.filter(ip_q("dst_ip", value))

    def filter_text(self, qs, name, value):
        value = value.strip()
        if not value or not self.text_fields:
            return qs
        q = Q()
        for field in self.text_fields:
            q |= Q(**{f"{field}__icontains": value})
        return qs.filter(q)


class PortsMixin(filters.FilterSet):
    port = filters.NumberFilter(method="filter_port", label="Source or destination port")
    src_port = filters.NumberFilter()
    dst_port = filters.NumberFilter()

    def filter_port(self, qs, name, value):
        return qs.filter(Q(src_port=value) | Q(dst_port=value))


class ConnectionFilter(TelemetryFilter, PortsMixin):
    proto = filters.CharFilter()
    service = filters.CharFilter(lookup_expr="icontains")
    conn_state = filters.CharFilter()
    min_bytes = filters.NumberFilter(method="filter_min_bytes")
    min_duration = filters.NumberFilter(field_name="duration", lookup_expr="gte")
    text_fields = ("service", "history", "uid")

    class Meta:
        model = Connection
        fields = []

    def filter_min_bytes(self, qs, name, value):
        return qs.alias(total=Coalesce(F("orig_bytes"), Value(0)) + Coalesce(F("resp_bytes"), Value(0))).filter(
            total__gte=value)


class DnsFilter(TelemetryFilter, PortsMixin):
    query = filters.CharFilter(lookup_expr="icontains")
    qtype_name = filters.CharFilter()
    rcode_name = filters.CharFilter()
    answer = filters.CharFilter(method="filter_answer", label="Exact answer value")
    text_fields = ("query",)

    class Meta:
        model = DnsEvent
        fields = []

    def filter_answer(self, qs, name, value):
        return qs.filter(answers__contains=[value.strip()])


class HttpFilter(TelemetryFilter, PortsMixin):
    method = filters.CharFilter()
    host = filters.CharFilter(lookup_expr="icontains")
    uri = filters.CharFilter(lookup_expr="icontains")
    user_agent = filters.CharFilter(lookup_expr="icontains")
    status_code = filters.NumberFilter()
    text_fields = ("host", "uri", "user_agent", "referrer")

    class Meta:
        model = HttpEvent
        fields = []


class TlsFilter(TelemetryFilter, PortsMixin):
    server_name = filters.CharFilter(lookup_expr="icontains")
    version = filters.CharFilter()
    self_signed = filters.BooleanFilter()
    cert_fingerprint = filters.CharFilter()
    text_fields = ("server_name", "subject", "issuer", "cert_fingerprint")

    class Meta:
        model = TlsEvent
        fields = []


class FileFilter(TelemetryFilter):
    mime_type = filters.CharFilter(lookup_expr="icontains")
    hash = filters.CharFilter(method="filter_hash", label="MD5, SHA-1 or SHA-256")
    extracted = filters.BooleanFilter(method="filter_extracted")
    text_fields = ("filename", "mime_type", "fuid")

    class Meta:
        model = ExtractedFile
        fields = []

    def filter_hash(self, qs, name, value):
        value = value.strip().lower()
        return qs.filter(Q(md5=value) | Q(sha1=value) | Q(sha256=value))

    def filter_extracted(self, qs, name, value):
        return qs.exclude(extracted_path="") if value else qs.filter(extracted_path="")


class NoticeFilter(TelemetryFilter):
    kind = filters.CharFilter()
    name = filters.CharFilter(lookup_expr="icontains")
    text_fields = ("name", "message", "sub")

    class Meta:
        model = ZeekNotice
        fields = []


class AlertFilter(TelemetryFilter, PortsMixin):
    signature_id = filters.NumberFilter()
    severity = filters.NumberFilter(field_name="severity", lookup_expr="lte", label="Severity at or above (1-4)")
    category = filters.CharFilter(lookup_expr="icontains")
    proto = filters.CharFilter()
    text_fields = ("signature", "category")

    class Meta:
        model = SensorAlert
        fields = []
