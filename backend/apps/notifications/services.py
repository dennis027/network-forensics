"""Notification API for other apps.

    notify(users, kind=..., title=...)                 -> list[Notification]
    notify_investigation(investigation, kind=..., ...) -> list[Notification]

Both are safe to call inside a transaction (rows commit or roll back with the caller),
never raise for an empty recipient list, skip inactive users, and de-duplicate users.
Pass ``exclude`` (usually the acting user) so people are not notified of their own actions.
"""

from collections.abc import Iterable

from django.db.models import Q

from .models import Notification, Severity

_TITLE_MAX = 200


def notify(users: Iterable, *, kind: str, title: str, body: str = "", severity: str = Severity.INFO,
           investigation=None, link: str = "", exclude=None) -> list[Notification]:
    excluded = {getattr(exclude, "pk", exclude)} if exclude is not None else set()
    seen, rows = set(), []
    for user in users:
        if user is None or not user.is_active or user.pk in excluded or user.pk in seen:
            continue
        seen.add(user.pk)
        rows.append(Notification(recipient=user, kind=kind, severity=severity, title=title[:_TITLE_MAX],
                                 body=body, investigation=investigation, link=link[:512]))
    return Notification.objects.bulk_create(rows) if rows else []


def investigation_participants(investigation):
    from apps.accounts.models import User

    return User.objects.filter(
        Q(pk=investigation.created_by_id) | Q(pk=investigation.lead_id) | Q(memberships__investigation=investigation),
        is_active=True,
    ).distinct()


def notify_investigation(investigation, *, kind: str, title: str, body: str = "", severity: str = Severity.INFO,
                         link: str = "", exclude=None) -> list[Notification]:
    """Notify everyone working on ``investigation`` (creator, lead and members)."""
    return notify(investigation_participants(investigation), kind=kind, title=title, body=body, severity=severity,
                  investigation=investigation, link=link or f"/investigations/{investigation.pk}", exclude=exclude)
