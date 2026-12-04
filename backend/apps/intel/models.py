"""Indicators of compromise, where they were seen, and cached third-party enrichment."""

from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.utils import timezone


class IndicatorType(models.TextChoices):
    IP = "ip", "IP address"
    CIDR = "cidr", "Network (CIDR)"
    DOMAIN = "domain", "Domain"
    URL = "url", "URL"
    MD5 = "md5", "MD5"
    SHA1 = "sha1", "SHA-1"
    SHA256 = "sha256", "SHA-256"


class IndicatorQuerySet(models.QuerySet):
    def visible_to(self, user):
        from apps.investigations.models import Investigation

        return self.filter(models.Q(investigation__isnull=True) |
                           models.Q(investigation__in=Investigation.objects.visible_to(user).values("id")))

    def active(self):
        now = timezone.now()
        return self.filter(active=True).filter(models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=now))


class Indicator(models.Model):
    """A known-bad value. ``investigation`` empty = global library, matched in every case."""

    type = models.CharField(max_length=8, choices=IndicatorType.choices)
    value = models.CharField(max_length=2048, help_text="Normalised: lower-case, refanged, canonical IP/CIDR.")
    investigation = models.ForeignKey("investigations.Investigation", null=True, blank=True,
                                      on_delete=models.CASCADE, related_name="indicators")
    severity = models.CharField(max_length=16, default="high",
                                choices=[(s, s) for s in ("low", "medium", "high", "critical")])
    confidence = models.PositiveSmallIntegerField(default=70)
    source = models.CharField(max_length=120, blank=True, help_text="Feed, report or analyst it came from.")
    description = models.TextField(blank=True)
    tags = ArrayField(models.CharField(max_length=48), default=list, blank=True)
    active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = IndicatorQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["type", "value", "investigation"], name="indicator_unique_scoped"),
            models.UniqueConstraint(fields=["type", "value"], condition=models.Q(investigation__isnull=True),
                                    name="indicator_unique_global"),
        ]
        indexes = [models.Index(fields=["type", "value"], name="ioc_type_value")]

    def __str__(self):
        return f"{self.type}:{self.value}"


class Sighting(models.Model):
    """Where an indicator appeared: per evidence file and telemetry field, with counts and time span."""

    indicator = models.ForeignKey(Indicator, on_delete=models.CASCADE, related_name="sightings")
    investigation = models.ForeignKey("investigations.Investigation", on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey("evidence.Evidence", on_delete=models.CASCADE, related_name="+")
    field = models.CharField(max_length=32, help_text="e.g. conn.dst_ip, dns.query, http.url, file.sha256")
    count = models.PositiveIntegerField()
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    hosts = ArrayField(models.GenericIPAddressField(), default=list, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen"]
        constraints = [models.UniqueConstraint(fields=["indicator", "evidence", "field"], name="sighting_unique")]

    def __str__(self):
        return f"{self.indicator} in {self.field} x{self.count}"


class Enrichment(models.Model):
    """A cached answer from an external reputation provider. Only public values are ever sent."""

    provider = models.CharField(max_length=32)
    type = models.CharField(max_length=8, choices=IndicatorType.choices)
    value = models.CharField(max_length=2048)
    status = models.CharField(max_length=16, default="pending")  # pending, ok, error
    summary = models.JSONField(default=dict, blank=True)
    data = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    requested_at = models.DateTimeField(default=timezone.now)
    fetched_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [models.UniqueConstraint(fields=["provider", "type", "value"], name="enrichment_unique")]

    def __str__(self):
        return f"{self.provider}:{self.value} ({self.status})"
