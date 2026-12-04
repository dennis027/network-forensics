"""Normalised network telemetry, one row per connection or transaction (never per packet).

Every row carries the Zeek ``uid`` (or file ``fuid``) and the evidence it came from, so any
fact shown in the UI or a report traces back to a log line and to a hash-verified capture.
Rows are derived data: re-running analysis replaces them. Evidence itself never changes.

Bulk loading uses PostgreSQL ``COPY`` (see ``apps.analysis.loaders``), not the ORM.
"""

from django.contrib.postgres.fields import ArrayField
from django.contrib.postgres.indexes import BrinIndex, GinIndex
from django.db import models


class TelemetryQuerySet(models.QuerySet):
    def visible_to(self, user):
        from apps.investigations.models import Investigation

        return self.filter(investigation__in=Investigation.objects.visible_to(user).values("id"))


class TelemetryBase(models.Model):
    evidence = models.ForeignKey("evidence.Evidence", on_delete=models.CASCADE, related_name="+")
    # Denormalised from evidence so that scoping a query to the caller's cases needs no join.
    investigation = models.ForeignKey("investigations.Investigation", on_delete=models.CASCADE, related_name="+")
    ts = models.DateTimeField()

    objects = TelemetryQuerySet.as_manager()

    class Meta:
        abstract = True


class FlowMixin(models.Model):
    uid = models.CharField(max_length=32, blank=True)
    src_ip = models.GenericIPAddressField()  # PostgreSQL inet: CIDR containment queries work
    src_port = models.PositiveIntegerField(null=True)
    dst_ip = models.GenericIPAddressField()
    dst_port = models.PositiveIntegerField(null=True)

    class Meta:
        abstract = True


def _flow_indexes(prefix: str):
    return [
        models.Index(fields=["evidence", "ts"], name=f"{prefix}_ev_ts"),
        models.Index(fields=["investigation", "ts"], name=f"{prefix}_inv_ts"),
        models.Index(fields=["src_ip"], name=f"{prefix}_src"),
        models.Index(fields=["dst_ip"], name=f"{prefix}_dst"),
        models.Index(fields=["uid"], name=f"{prefix}_uid"),
        BrinIndex(fields=["ts"], name=f"{prefix}_ts_brin"),
    ]


class Connection(TelemetryBase, FlowMixin):
    """Zeek conn.log."""

    proto = models.CharField(max_length=8)
    service = models.CharField(max_length=64, blank=True)
    duration = models.FloatField(null=True)
    orig_bytes = models.BigIntegerField(null=True)
    resp_bytes = models.BigIntegerField(null=True)
    conn_state = models.CharField(max_length=8, blank=True)
    history = models.CharField(max_length=64, blank=True)
    missed_bytes = models.BigIntegerField(default=0)
    orig_pkts = models.BigIntegerField(null=True)
    resp_pkts = models.BigIntegerField(null=True)
    orig_ip_bytes = models.BigIntegerField(null=True)
    resp_ip_bytes = models.BigIntegerField(null=True)
    local_orig = models.BooleanField(null=True)
    local_resp = models.BooleanField(null=True)

    class Meta:
        indexes = [*_flow_indexes("conn"), models.Index(fields=["dst_port"], name="conn_dport")]
        ordering = ["ts"]

    def __str__(self):
        return f"{self.proto} {self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port}"

    @property
    def total_bytes(self) -> int:
        return (self.orig_bytes or 0) + (self.resp_bytes or 0)


class DnsEvent(TelemetryBase, FlowMixin):
    """Zeek dns.log: one row per query/response transaction."""

    proto = models.CharField(max_length=8)
    trans_id = models.IntegerField(null=True)
    query = models.CharField(max_length=512, blank=True)
    qtype_name = models.CharField(max_length=16, blank=True)
    rcode_name = models.CharField(max_length=16, blank=True)
    answers = ArrayField(models.CharField(max_length=512), default=list, blank=True)
    ttls = ArrayField(models.FloatField(), default=list, blank=True)
    rtt = models.FloatField(null=True)
    rejected = models.BooleanField(default=False)

    class Meta:
        indexes = [
            *_flow_indexes("dns"),
            GinIndex(fields=["query"], name="dns_query_trgm", opclasses=["gin_trgm_ops"]),
        ]
        ordering = ["ts"]

    def __str__(self):
        return f"{self.qtype_name} {self.query} ({self.rcode_name})"


class HttpEvent(TelemetryBase, FlowMixin):
    """Zeek http.log: one row per request/response pair."""

    trans_depth = models.IntegerField(null=True)
    method = models.CharField(max_length=16, blank=True)
    host = models.CharField(max_length=512, blank=True)
    uri = models.TextField(blank=True)
    referrer = models.TextField(blank=True)
    user_agent = models.TextField(blank=True)
    status_code = models.IntegerField(null=True)
    status_msg = models.CharField(max_length=128, blank=True)
    request_body_len = models.BigIntegerField(null=True)
    response_body_len = models.BigIntegerField(null=True)
    orig_mime_types = ArrayField(models.CharField(max_length=128), default=list, blank=True)
    resp_mime_types = ArrayField(models.CharField(max_length=128), default=list, blank=True)
    orig_fuids = ArrayField(models.CharField(max_length=32), default=list, blank=True)
    resp_fuids = ArrayField(models.CharField(max_length=32), default=list, blank=True)

    class Meta:
        indexes = [
            *_flow_indexes("http"),
            GinIndex(fields=["host"], name="http_host_trgm", opclasses=["gin_trgm_ops"]),
        ]
        ordering = ["ts"]

    def __str__(self):
        return f"{self.method} {self.host}{self.uri[:80]}"


class TlsEvent(TelemetryBase, FlowMixin):
    """Zeek ssl.log joined with the leaf certificate from x509.log."""

    version = models.CharField(max_length=32, blank=True)
    cipher = models.CharField(max_length=128, blank=True)
    server_name = models.CharField(max_length=512, blank=True)
    established = models.BooleanField(null=True)
    resumed = models.BooleanField(null=True)
    validation_status = models.CharField(max_length=255, blank=True)
    cert_fingerprint = models.CharField(max_length=64, blank=True)
    subject = models.TextField(blank=True)
    issuer = models.TextField(blank=True)
    not_valid_before = models.DateTimeField(null=True)
    not_valid_after = models.DateTimeField(null=True)
    san_dns = ArrayField(models.CharField(max_length=512), default=list, blank=True)
    self_signed = models.BooleanField(null=True)

    class Meta:
        indexes = [
            *_flow_indexes("tls"),
            GinIndex(fields=["server_name"], name="tls_sni_trgm", opclasses=["gin_trgm_ops"]),
        ]
        ordering = ["ts"]

    def __str__(self):
        return f"TLS {self.server_name or self.dst_ip}"


class ExtractedFile(TelemetryBase):
    """Zeek files.log. Content, when extracted, sits in the artifacts volume with mode 0400.

    Extracted content is attacker-controlled. It is never executed, previewed or served
    inline: downloads are ``application/octet-stream`` attachments only.
    """

    fuid = models.CharField(max_length=32)
    uid = models.CharField(max_length=32, blank=True)
    # The carrying connection's originator/responder, not the file's sender/receiver.
    src_ip = models.GenericIPAddressField(null=True)
    dst_ip = models.GenericIPAddressField(null=True)
    source = models.CharField(max_length=32, blank=True)
    analyzers = ArrayField(models.CharField(max_length=32), default=list, blank=True)
    mime_type = models.CharField(max_length=128, blank=True)
    filename = models.CharField(max_length=512, blank=True)
    duration = models.FloatField(null=True)
    seen_bytes = models.BigIntegerField(null=True)
    total_bytes = models.BigIntegerField(null=True)
    missing_bytes = models.BigIntegerField(null=True)
    md5 = models.CharField(max_length=32, blank=True)
    sha1 = models.CharField(max_length=40, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    extracted_path = models.CharField(max_length=255, blank=True)
    extracted_size = models.BigIntegerField(null=True)

    class Meta:
        indexes = [
            models.Index(fields=["evidence", "ts"], name="file_ev_ts"),
            models.Index(fields=["investigation", "ts"], name="file_inv_ts"),
            models.Index(fields=["sha256"], name="file_sha256"),
            models.Index(fields=["md5"], name="file_md5"),
            models.Index(fields=["uid"], name="file_uid"),
        ]
        ordering = ["ts"]

    def __str__(self):
        return f"{self.fuid} {self.mime_type}"

    EXECUTABLE_MIME_TYPES = (
        "application/x-dosexec", "application/x-executable", "application/x-msdownload",
        "application/x-mach-o-executable", "application/x-elf", "application/vnd.microsoft.portable-executable",
    )

    @property
    def is_executable(self) -> bool:
        return self.mime_type in self.EXECUTABLE_MIME_TYPES


class NoticeKind(models.TextChoices):
    NOTICE = "notice", "Zeek notice"
    WEIRD = "weird", "Protocol anomaly (weird)"


class ZeekNotice(TelemetryBase):
    """Zeek notice.log and weird.log: protocol anomalies and Zeek's own notices."""

    kind = models.CharField(max_length=8, choices=NoticeKind.choices)
    uid = models.CharField(max_length=32, blank=True)
    src_ip = models.GenericIPAddressField(null=True)
    src_port = models.PositiveIntegerField(null=True)
    dst_ip = models.GenericIPAddressField(null=True)
    dst_port = models.PositiveIntegerField(null=True)
    name = models.CharField(max_length=128)
    message = models.TextField(blank=True)
    sub = models.TextField(blank=True)

    class Meta:
        indexes = [
            models.Index(fields=["evidence", "ts"], name="notice_ev_ts"),
            models.Index(fields=["investigation", "ts"], name="notice_inv_ts"),
        ]
        ordering = ["ts"]

    def __str__(self):
        return f"{self.kind}: {self.name}"


class SensorAlert(TelemetryBase, FlowMixin):
    """Suricata EVE ``alert`` records: signature matches, run in the same sandbox as Zeek.

    ``uid`` is filled after loading by matching the alert's 5-tuple and time against the Zeek
    connection it belongs to, so an alert pivots straight to its connection and stream.
    """

    proto = models.CharField(max_length=16)
    app_proto = models.CharField(max_length=32, blank=True)
    signature_id = models.BigIntegerField()
    rev = models.IntegerField(null=True)
    signature = models.CharField(max_length=512)
    category = models.CharField(max_length=255, blank=True)
    severity = models.PositiveSmallIntegerField()  # Suricata: 1 = highest
    action = models.CharField(max_length=16, blank=True)
    flow_id = models.BigIntegerField(null=True)
    techniques = ArrayField(models.CharField(max_length=16), default=list, blank=True)

    class Meta:
        indexes = [*_flow_indexes("alert"), models.Index(fields=["evidence", "signature_id"], name="alert_ev_sid")]
        ordering = ["ts"]

    def __str__(self):
        return f"[{self.signature_id}] {self.signature}"


class HuntDataset(models.TextChoices):
    CONNECTIONS = "connections", "Connections"
    DNS = "dns", "DNS"
    HTTP = "http", "HTTP"
    TLS = "tls", "TLS"
    FILES = "files", "Files"
    ALERTS = "alerts", "Suricata alerts"


class SavedHunt(models.Model):
    """A named, re-runnable hunting query: a dataset, explorer filters and an optional stack field."""

    name = models.CharField(max_length=120)
    description = models.TextField(blank=True)
    dataset = models.CharField(max_length=16, choices=HuntDataset.choices)
    params = models.JSONField(default=dict, blank=True)
    stack_field = models.CharField(max_length=64, blank=True)
    owner = models.ForeignKey("accounts.User", on_delete=models.CASCADE, related_name="hunts")
    shared = models.BooleanField(default=False, help_text="Visible to every user (read-only for others).")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name
