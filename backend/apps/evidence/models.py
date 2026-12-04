import uuid
from pathlib import Path

from django.conf import settings
from django.db import models


class FileFormat(models.TextChoices):
    PCAP = "pcap", "PCAP"
    PCAPNG = "pcapng", "PCAPNG"


class IntegrityStatus(models.TextChoices):
    VERIFIED = "verified", "Verified"
    MISMATCH = "mismatch", "Hash mismatch"
    MISSING = "missing", "File missing"


class EvidenceQuerySet(models.QuerySet):
    def visible_to(self, user):
        from apps.investigations.models import Investigation

        return self.filter(investigation__in=Investigation.objects.visible_to(user).values("id"))


class Evidence(models.Model):
    """One immutable capture file. Never edited on disk, never deleted: reports and custody point at it."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    investigation = models.ForeignKey(
        "investigations.Investigation", on_delete=models.PROTECT, related_name="evidence"
    )
    display_name = models.CharField(max_length=255, help_text="Original filename as supplied by the uploader.")
    description = models.TextField(blank=True)
    source = models.CharField(
        max_length=255, blank=True, help_text="Where/how it was captured, e.g. SPAN on core-sw-01."
    )
    acquired_at = models.DateTimeField(
        null=True, blank=True, help_text="When the capture was taken (analyst-supplied)."
    )
    file_format = models.CharField(max_length=8, choices=FileFormat.choices)
    size_bytes = models.BigIntegerField()
    md5 = models.CharField(max_length=32)
    sha1 = models.CharField(max_length=40)
    sha256 = models.CharField(max_length=64, db_index=True)
    storage_path = models.CharField(max_length=255, unique=True, editable=False)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    uploaded_at = models.DateTimeField(auto_now_add=True, db_index=True)
    integrity_status = models.CharField(
        max_length=16, choices=IntegrityStatus.choices, default=IntegrityStatus.VERIFIED
    )
    last_verified_at = models.DateTimeField(null=True, blank=True)

    objects = EvidenceQuerySet.as_manager()

    class Meta:
        ordering = ["-uploaded_at"]
        verbose_name_plural = "evidence"
        constraints = [
            models.UniqueConstraint(fields=["investigation", "sha256"], name="uniq_evidence_per_investigation"),
        ]

    def __str__(self):
        return f"{self.display_name} ({self.sha256[:12]})"

    @property
    def absolute_path(self) -> Path:
        return Path(settings.EVIDENCE_ROOT) / self.storage_path


class CustodyAction(models.TextChoices):
    ACQUIRED = "acquired", "Acquired (uploaded and hashed)"
    VERIFIED = "verified", "Integrity verified"
    VERIFICATION_FAILED = "verification_failed", "Integrity check failed"
    EXPORTED = "exported", "Exported (downloaded)"
    ANALYSIS_STARTED = "analysis_started", "Analysis started"
    ANALYSIS_COMPLETED = "analysis_completed", "Analysis completed"
    ANALYSIS_FAILED = "analysis_failed", "Analysis failed"
    METADATA_UPDATED = "metadata_updated", "Metadata updated"
    # Hosted demo only: the server's disk is temporary, so the shipped demo capture is copied
    # back after a restart. Done only when its SHA-256 equals the hash taken at acquisition.
    RESTORED = "restored", "Restored to the evidence store (hash matched acquisition)"


class CustodyEventQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise PermissionError("Custody events are append-only.")

    def delete(self):
        raise PermissionError("Custody events are append-only.")


class CustodyEvent(models.Model):
    """Chain-of-custody entry for one evidence item. Append-only (the audit log is the tamper-evident copy)."""

    evidence = models.ForeignKey(Evidence, on_delete=models.PROTECT, related_name="custody_events")
    action = models.CharField(max_length=32, choices=CustodyAction.choices)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="+"
    )
    actor_username = models.CharField(max_length=150, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    details = models.JSONField(default=dict, blank=True)

    objects = CustodyEventQuerySet.as_manager()

    class Meta:
        ordering = ["timestamp", "id"]

    def __str__(self):
        return f"{self.timestamp:%Y-%m-%d %H:%M:%S} {self.action} {self.evidence_id}"

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise PermissionError("Custody events are append-only.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionError("Custody events are append-only.")
