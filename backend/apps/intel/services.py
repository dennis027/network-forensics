from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.audit import actions
from apps.audit.services import record_event

from . import enrichment
from .models import Enrichment, Indicator
from .parsing import InvalidIndicator, normalise, parse_lines


def _check_scope(actor, investigation):
    if investigation is None:
        if not (actor.is_platform_admin or actor.role == "lead"):
            raise PermissionDenied("Only leads and admins can manage the global indicator library.")
    elif not investigation.can_edit(actor):
        raise PermissionDenied("You cannot add indicators to this investigation.")


def create_indicator(*, actor, request=None, investigation=None, value: str, type: str | None = None,
                     severity="high", confidence=70, source="", description="", tags=None,
                     expires_at=None) -> Indicator:
    _check_scope(actor, investigation)
    try:
        t, v = normalise(value, type or None)
    except InvalidIndicator as exc:
        raise ValidationError(str(exc)) from None
    try:
        with transaction.atomic():
            ind = Indicator.objects.create(type=t, value=v, investigation=investigation, severity=severity,
                                           confidence=confidence, source=source, description=description,
                                           tags=tags or [], expires_at=expires_at, created_by=actor)
    except IntegrityError:
        raise ValidationError(f"{t} '{v}' is already in this library.") from None
    record_event(actions.INDICATOR_CREATED, actor=actor, request=request, target=ind, investigation=investigation,
                 details={"type": t, "value": v, "severity": severity, "global": investigation is None})
    transaction.on_commit(lambda: queue_retro_hunt([ind.pk]))
    return ind


def update_indicator(ind: Indicator, *, actor, request=None, **changes) -> Indicator:
    _check_scope(actor, ind.investigation)
    allowed = {"severity", "confidence", "source", "description", "tags", "active", "expires_at"}
    before = {k: getattr(ind, k) for k in changes if k in allowed}
    for k, v in changes.items():
        if k in allowed:
            setattr(ind, k, v)
    ind.save()
    record_event(actions.INDICATOR_UPDATED, actor=actor, request=request, target=ind,
                 investigation=ind.investigation,
                 details={"value": ind.value, "changes": {k: [str(before[k]), str(getattr(ind, k))] for k in before}})
    transaction.on_commit(lambda: queue_retro_hunt([ind.pk]))
    return ind


def import_indicators(*, actor, request=None, investigation=None, text: str, severity="high", confidence=70,
                      source="", tags=None) -> dict:
    _check_scope(actor, investigation)
    parsed, errors = parse_lines(text)
    existing = set(Indicator.objects.filter(investigation=investigation).values_list("type", "value"))
    new = [Indicator(type=t, value=v, investigation=investigation, severity=severity, confidence=confidence,
                     source=source, description=d, tags=tags or [], created_by=actor)
           for t, v, d in parsed if (t, v) not in existing]
    with transaction.atomic():
        created = Indicator.objects.bulk_create(new, ignore_conflicts=True)
        ids = list(Indicator.objects.filter(investigation=investigation,
                                            value__in=[i.value for i in new]).values_list("pk", flat=True))
        record_event(actions.INDICATORS_IMPORTED, actor=actor, request=request, investigation=investigation,
                     details={"created": len(created), "duplicates": len(parsed) - len(new), "invalid": len(errors),
                              "source": source, "global": investigation is None})
    if ids:
        transaction.on_commit(lambda: queue_retro_hunt(ids))
    return {"created": len(created), "duplicates": len(parsed) - len(new), "errors": errors}


def queue_retro_hunt(indicator_ids: list[int]) -> None:
    from .tasks import retro_hunt

    retro_hunt.delay(indicator_ids)


def request_enrichment(*, actor, request=None, type: str, value: str, refresh: bool = False) -> Enrichment:
    if actor.is_read_only:
        raise PermissionDenied("Viewers cannot send lookups to external providers.")
    if not enrichment.configured():
        raise ValidationError("Enrichment is not configured on this server (ABUSEIPDB_API_KEY).")
    try:
        type, value = normalise(value, type)
    except InvalidIndicator as exc:
        raise ValidationError(str(exc)) from None
    reason = enrichment.eligible(type, value)
    if reason:
        raise ValidationError(reason)
    row, created = Enrichment.objects.get_or_create(provider=enrichment.PROVIDER, type=type, value=value,
                                                    defaults={"requested_by": actor})
    now = timezone.now()
    if not created and not refresh:
        if row.status == "ok" and row.fetched_at and \
                row.fetched_at > now - timedelta(hours=settings.ENRICHMENT_TTL_HOURS):
            return row  # cached answer: nothing leaves the network
        if row.status == "pending" and row.requested_at > now - timedelta(minutes=2):
            return row  # already in flight
    Enrichment.objects.filter(pk=row.pk).update(status="pending", requested_by=actor, error="", requested_at=now)
    record_event(actions.ENRICHMENT_REQUESTED, actor=actor, request=request,
                 details={"provider": enrichment.PROVIDER, "type": type, "value": value})
    from .tasks import enrich

    transaction.on_commit(lambda: enrich.delay(row.pk))
    row.refresh_from_db()
    return row
