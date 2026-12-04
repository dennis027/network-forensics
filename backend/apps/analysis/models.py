from django.conf import settings
from django.db import models


class JobStatus(models.TextChoices):
    QUEUED = "queued", "Queued"
    RUNNING = "running", "Running"
    SUCCEEDED = "succeeded", "Succeeded"
    FAILED = "failed", "Failed"


ACTIVE_STATUSES = (JobStatus.QUEUED, JobStatus.RUNNING)


class AnalysisJob(models.Model):
    """One run of the analysis pipeline over one evidence file.

    ``stats`` keeps what the run produced: tool versions, capture metadata, row counts and
    the SHA-256 of every raw log, so a report can say exactly how a number was derived.
    """

    evidence = models.ForeignKey("evidence.Evidence", on_delete=models.PROTECT, related_name="analysis_jobs")
    pipeline_version = models.CharField(max_length=32)
    status = models.CharField(max_length=16, choices=JobStatus.choices, default=JobStatus.QUEUED, db_index=True)
    stage = models.CharField(max_length=64, blank=True)
    progress = models.PositiveSmallIntegerField(default=0)
    error = models.TextField(blank=True)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    stats = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            # At most one queued/running job per evidence file.
            models.UniqueConstraint(
                fields=["evidence"], condition=models.Q(status__in=["queued", "running"]),
                name="one_active_job_per_evidence",
            ),
        ]

    def __str__(self):
        return f"job {self.pk} {self.status} ({self.evidence_id})"

    @property
    def is_active(self) -> bool:
        return self.status in ACTIVE_STATUSES

    @property
    def duration_seconds(self) -> float | None:
        if self.started_at and self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None


class PacketViewKind(models.TextChoices):
    PACKETS = "packets", "Packet list"
    STREAM = "stream", "Follow stream"
    FRAME = "frame", "Packet detail"


class PacketView(models.Model):
    """An on-demand TShark read of the original evidence, run in the analysis sandbox.

    The backend never parses captures itself: it records the request, the analysis worker
    reads the hash-verified capture and stores a bounded result here. Results are cached per
    (evidence, flow, kind, frame) and kept, because the capture never changes.
    """

    evidence = models.ForeignKey("evidence.Evidence", on_delete=models.CASCADE, related_name="packet_views")
    kind = models.CharField(max_length=8, choices=PacketViewKind.choices)
    uid = models.CharField(max_length=32, blank=True)
    proto = models.CharField(max_length=8)
    src_ip = models.GenericIPAddressField()
    src_port = models.PositiveIntegerField(null=True)
    dst_ip = models.GenericIPAddressField()
    dst_port = models.PositiveIntegerField(null=True)
    start_ts = models.DateTimeField()
    end_ts = models.DateTimeField()
    frame = models.PositiveIntegerField(null=True, blank=True)
    status = models.CharField(max_length=16, choices=JobStatus.choices, default=JobStatus.QUEUED)
    error = models.TextField(blank=True)
    result = models.JSONField(default=dict, blank=True)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["evidence", "uid", "kind"], name="pv_ev_uid_kind")]

    def __str__(self):
        return f"{self.kind} {self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port}"
