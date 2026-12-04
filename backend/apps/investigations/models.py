import uuid

from django.conf import settings
from django.db import models

from . import workflow


class Priority(models.TextChoices):
    LOW = "low", "Low"
    MEDIUM = "medium", "Medium"
    HIGH = "high", "High"
    CRITICAL = "critical", "Critical"


class InvestigationQuerySet(models.QuerySet):
    def visible_to(self, user):
        if not user.is_authenticated:
            return self.none()
        if user.is_platform_admin:
            return self
        return self.filter(
            models.Q(created_by=user) | models.Q(lead=user) | models.Q(memberships__user=user)
        ).distinct()


class Investigation(models.Model):
    """A case. Investigations are closed, never deleted: evidence and audit records point at them."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    case_number = models.CharField(max_length=32, unique=True, editable=False)
    title = models.CharField(max_length=200)
    summary = models.TextField(blank=True)
    status = models.CharField(max_length=16, choices=workflow.STATUS_CHOICES, default=workflow.OPEN, db_index=True)
    priority = models.CharField(max_length=16, choices=Priority.choices, default=Priority.MEDIUM, db_index=True)
    lead = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="led_investigations"
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="created_investigations"
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    is_demo = models.BooleanField(default=False, help_text="Guided demo case seeded from the lab capture.")

    objects = InvestigationQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.case_number} {self.title}"

    def is_participant(self, user) -> bool:
        return (
            user.is_platform_admin
            or self.created_by_id == user.id
            or self.lead_id == user.id
            or self.memberships.filter(user=user).exists()
        )

    def can_edit(self, user) -> bool:
        return not user.is_read_only and self.is_participant(user)

    def can_manage_members(self, user) -> bool:
        return user.is_platform_admin or self.lead_id == user.id


class InvestigationMember(models.Model):
    investigation = models.ForeignKey(Investigation, on_delete=models.CASCADE, related_name="memberships")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="memberships")
    added_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    added_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["investigation", "user"], name="uniq_investigation_member")]
        ordering = ["added_at"]

    def __str__(self):
        return f"{self.user} @ {self.investigation_id}"


class StatusTransition(models.Model):
    investigation = models.ForeignKey(Investigation, on_delete=models.CASCADE, related_name="transitions")
    from_status = models.CharField(max_length=16, choices=workflow.STATUS_CHOICES)
    to_status = models.CharField(max_length=16, choices=workflow.STATUS_CHOICES)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    reason = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        return f"{self.from_status} -> {self.to_status}"


class InvestigationNote(models.Model):
    """Analyst working note. Editable by its author; never deleted (edits are audited with the old text)."""

    investigation = models.ForeignKey(Investigation, on_delete=models.PROTECT, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    body = models.TextField()
    evidence = models.ForeignKey(
        "evidence.Evidence", null=True, blank=True, on_delete=models.PROTECT, related_name="notes"
    )
    pinned = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    edited = models.BooleanField(default=False)

    class Meta:
        ordering = ["-pinned", "-created_at"]

    def __str__(self):
        return f"note {self.pk} on {self.investigation_id}"
