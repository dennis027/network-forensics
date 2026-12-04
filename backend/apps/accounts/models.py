from django.contrib.auth.models import AbstractUser
from django.db import models


class Role(models.TextChoices):
    ADMIN = "admin", "Administrator"
    LEAD = "lead", "Lead analyst"
    ANALYST = "analyst", "Analyst"
    VIEWER = "viewer", "Viewer"


class User(AbstractUser):
    """Platform user. Users are deactivated, never deleted: the audit log references them."""

    role = models.CharField(max_length=16, choices=Role.choices, default=Role.ANALYST)
    email = models.EmailField(unique=True)

    REQUIRED_FIELDS = ["email"]

    @property
    def is_platform_admin(self) -> bool:
        return self.is_superuser or self.role == Role.ADMIN

    @property
    def can_create_investigations(self) -> bool:
        return self.is_platform_admin or self.role in (Role.LEAD, Role.ANALYST)

    @property
    def is_read_only(self) -> bool:
        return self.role == Role.VIEWER and not self.is_superuser

    @property
    def display_name(self) -> str:
        return self.get_full_name() or self.username


class SignInToken(models.Model):
    """A browser sign-in for the cross-site deployment (TRACEHOUND_AUTH_MODE=token).

    Only the SHA-256 of the token is stored. Each sign-in gets its own token, so two people
    using a shared demo account do not sign each other out. Tokens expire after
    SIGNIN_TOKEN_TTL_SECONDS and are deleted at logout. Long-lived API access uses
    ``apps.tokens.ApiToken`` instead.
    """

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="signin_tokens")
    key_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)
    last_used_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"sign-in for {self.user} until {self.expires_at:%Y-%m-%d %H:%M}"
