import uuid

from django.conf import settings
from django.db import models


class ReportStatus(models.TextChoices):
    DRAFT = "draft", "Draft"
    FINAL = "final", "Final"


def default_options():
    return {"include_open": True, "include_dismissed": False, "include_notes": True, "include_custody": True,
            "include_timeline": True, "include_telemetry": True}


class ReportQuerySet(models.QuerySet):
    def visible_to(self, user):
        from apps.investigations.models import Investigation

        return self.filter(investigation__in=Investigation.objects.visible_to(user).values("id"))


class Report(models.Model):
    """An investigation report. Drafts are rendered live; finalising freezes a snapshot.

    A final report's content is the stored ``snapshot`` and its SHA-256: every later export
    (PDF, JSON, CSV) renders exactly that content and prints the hash, so a reader can
    check that two copies are the same report.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    investigation = models.ForeignKey("investigations.Investigation", on_delete=models.PROTECT,
                                      related_name="reports")
    title = models.CharField(max_length=200)
    summary = models.TextField(blank=True, help_text="Executive summary, written by the analyst.")
    conclusions = models.TextField(blank=True, help_text="Analyst conclusions and recommendations.")
    options = models.JSONField(default=default_options)
    status = models.CharField(max_length=8, choices=ReportStatus.choices, default=ReportStatus.DRAFT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    finalized_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT,
                                     related_name="+")
    finalized_at = models.DateTimeField(null=True, blank=True)
    snapshot = models.JSONField(null=True, blank=True)
    snapshot_sha256 = models.CharField(max_length=64, blank=True)

    objects = ReportQuerySet.as_manager()

    class Meta:
        ordering = ["-updated_at"]

    def __str__(self):
        return self.title
