"""Detections are hypotheses, not conclusions.

A ``Detection`` is what a rule *suspects*, with the numbers that made it fire and links to
the supporting telemetry (observed facts). The analyst's *conclusion* is a separate triage
verdict (``status`` + ``verdict_note``) that only a person sets. Reports keep the three
apart: facts, hypotheses, conclusions.
"""

from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.utils import timezone


class Severity(models.TextChoices):
    INFO = "info", "Info"
    LOW = "low", "Low"
    MEDIUM = "medium", "Medium"
    HIGH = "high", "High"
    CRITICAL = "critical", "Critical"


SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Source(models.TextChoices):
    ENGINE = "engine", "Behavioural rule"
    SURICATA = "suricata", "Suricata signature"
    INTEL = "intel", "Threat-intel match"


class TriageStatus(models.TextChoices):
    OPEN = "open", "Open"
    INVESTIGATING = "investigating", "Investigating"
    TRUE_POSITIVE = "true_positive", "True positive"
    BENIGN = "benign", "Benign (expected activity)"
    FALSE_POSITIVE = "false_positive", "False positive"


CLOSED_STATUSES = (TriageStatus.TRUE_POSITIVE, TriageStatus.BENIGN, TriageStatus.FALSE_POSITIVE)


class RuleConfig(models.Model):
    """Admin overrides for a rule defined in code: enabled flag and parameter values."""

    rule_id = models.CharField(max_length=64, primary_key=True)
    enabled = models.BooleanField(default=True)
    params = models.JSONField(default=dict, blank=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.rule_id


class DetectionRun(models.Model):
    evidence = models.ForeignKey("evidence.Evidence", on_delete=models.CASCADE, related_name="detection_runs")
    status = models.CharField(max_length=16, default="running")
    rules = ArrayField(models.CharField(max_length=64), default=list)
    stats = models.JSONField(default=dict, blank=True)
    created = models.PositiveIntegerField(default=0)
    updated = models.PositiveIntegerField(default=0)
    removed = models.PositiveIntegerField(default=0)
    started_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self):
        return f"detection run {self.pk} ({self.status})"


class DetectionQuerySet(models.QuerySet):
    def visible_to(self, user):
        from apps.investigations.models import Investigation

        return self.filter(investigation__in=Investigation.objects.visible_to(user).values("id"))


class Detection(models.Model):
    investigation = models.ForeignKey("investigations.Investigation", on_delete=models.CASCADE,
                                      related_name="detections")
    evidence = models.ForeignKey("evidence.Evidence", on_delete=models.CASCADE, related_name="detections")
    rule_id = models.CharField(max_length=64, db_index=True)
    source = models.CharField(max_length=16, choices=Source.choices, default=Source.ENGINE)
    fingerprint = models.CharField(max_length=64)

    title = models.CharField(max_length=255)
    severity = models.CharField(max_length=16, choices=Severity.choices)
    severity_rank = models.PositiveSmallIntegerField(default=0)
    confidence = models.PositiveSmallIntegerField(help_text="0-100: how sure the rule is, not how bad it is.")
    techniques = ArrayField(models.CharField(max_length=16), default=list, blank=True)
    explanation = models.TextField()
    recommendations = models.JSONField(default=list, blank=True)

    src_ip = models.GenericIPAddressField(null=True, blank=True)
    dst_ip = models.GenericIPAddressField(null=True, blank=True)
    entities = models.JSONField(default=dict, blank=True)
    metrics = models.JSONField(default=dict, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    event_count = models.PositiveIntegerField(default=0)
    uids = ArrayField(models.CharField(max_length=32), default=list, blank=True)
    pivot = models.JSONField(default=dict, blank=True, help_text="Explorer query that shows the supporting events.")

    status = models.CharField(max_length=16, choices=TriageStatus.choices, default=TriageStatus.OPEN, db_index=True)
    verdict_note = models.TextField(blank=True)
    triaged_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT,
                                   related_name="+")
    triaged_at = models.DateTimeField(null=True, blank=True)
    suppressed = models.BooleanField(default=False, db_index=True)
    suppression = models.ForeignKey("Suppression", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="detections")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = DetectionQuerySet.as_manager()

    class Meta:
        ordering = ["-severity_rank", "-first_seen"]
        constraints = [models.UniqueConstraint(fields=["evidence", "fingerprint"], name="detection_unique_fp")]
        indexes = [
            models.Index(fields=["investigation", "severity_rank"], name="det_inv_sev"),
            models.Index(fields=["investigation", "first_seen"], name="det_inv_ts"),
        ]

    def __str__(self):
        return f"[{self.severity}] {self.title}"

    def save(self, *args, **kwargs):
        self.severity_rank = SEVERITY_RANK.get(self.severity, 0)
        super().save(*args, **kwargs)


class SuppressionQuerySet(models.QuerySet):
    def active(self):
        now = timezone.now()
        return self.filter(revoked_at__isnull=True).filter(models.Q(expires_at__isnull=True) |
                                                           models.Q(expires_at__gt=now))

    def visible_to(self, user):
        from apps.investigations.models import Investigation

        return self.filter(models.Q(investigation__isnull=True) |
                           models.Q(investigation__in=Investigation.objects.visible_to(user).values("id")))


class Suppression(models.Model):
    """Allowlist / suppression entry.

    Matches a detection when every set field matches: ``rule_id`` (blank = any rule, i.e. an
    allowlist entry), ``ip`` (IP or CIDR, against source or destination) and ``domain``
    (the detection's domain or a subdomain of it). Global entries (no investigation) need
    a lead or admin. Entries are revoked, never deleted, so a report can show why a
    detection was hidden.
    """

    investigation = models.ForeignKey("investigations.Investigation", null=True, blank=True,
                                      on_delete=models.CASCADE, related_name="suppressions")
    rule_id = models.CharField(max_length=64, blank=True)
    ip = models.CharField(max_length=64, blank=True, help_text="IP address or CIDR block.")
    domain = models.CharField(max_length=255, blank=True)
    reason = models.TextField()
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT,
                                   related_name="+")

    objects = SuppressionQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        scope = self.investigation_id or "global"
        return f"{self.rule_id or 'any rule'} ip={self.ip or '*'} domain={self.domain or '*'} ({scope})"

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None and (self.expires_at is None or self.expires_at > timezone.now())

    def matches(self, det) -> bool:
        import ipaddress

        if self.investigation_id and self.investigation_id != det.investigation_id:
            return False
        if self.rule_id and self.rule_id != det.rule_id:
            return False
        if self.ip:
            net = ipaddress.ip_network(self.ip, strict=False)
            hits = False
            for value in (det.src_ip, det.dst_ip):
                if not value:
                    continue
                addr = ipaddress.ip_address(value)
                if addr.version == net.version and addr in net:
                    hits = True
            if not hits:
                return False
        if self.domain:
            names = [str(det.entities.get("domain") or ""), *map(str, det.entities.get("domains") or [])]
            d = self.domain.lower().strip(".")
            if not any(n.lower() == d or n.lower().endswith("." + d) for n in names if n):
                return False
        return bool(self.rule_id or self.ip or self.domain)
