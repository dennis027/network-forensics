"""Detection workflows: queueing runs, analyst triage, suppression and rule tuning."""

from __future__ import annotations

import ipaddress

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from apps.audit import actions
from apps.audit.services import record_event

from . import engine
from .models import CLOSED_STATUSES, Detection, RuleConfig, Suppression, TriageStatus
from .rules import REGISTRY


def queue_detection_run(evidence, only: list[str] | None = None) -> None:
    """Called by the analysis pipeline after a successful run (signature fixed by that hook)."""
    from .tasks import run_detections

    run_detections.apply_async(args=[str(evidence.pk), only], queue="analysis")


def queue_investigation_run(investigation, *, actor, request=None, only: list[str] | None = None) -> int:
    from apps.analysis.models import JobStatus

    if not investigation.can_edit(actor):
        raise PermissionDenied("You cannot run detections in this investigation.")
    evidence = [e for e in investigation.evidence.all()
                if e.analysis_jobs.filter(status=JobStatus.SUCCEEDED).exists()]
    for ev in evidence:
        transaction.on_commit(lambda ev=ev: queue_detection_run(ev, only))
    return len(evidence)


def triage(detection: Detection, *, actor, request=None, status: str | None = None,
           verdict_note: str | None = None) -> Detection:
    if not detection.investigation.can_edit(actor):
        raise PermissionDenied("You cannot triage detections in this investigation.")
    if status is not None and status not in TriageStatus.values:
        raise ValidationError(f"Unknown status '{status}'.")
    if status in CLOSED_STATUSES and not (verdict_note if verdict_note is not None else detection.verdict_note).strip():
        raise ValidationError("Explain the verdict: a closing status needs a note.")
    before = {"status": detection.status, "verdict_note": detection.verdict_note}
    if status is not None:
        detection.status = status
    if verdict_note is not None:
        detection.verdict_note = verdict_note.strip()
    detection.triaged_by, detection.triaged_at = actor, timezone.now()
    detection.save()
    record_event(actions.DETECTION_TRIAGED, actor=actor, request=request, target=detection,
                 investigation=detection.investigation,
                 details={"rule_id": detection.rule_id, "title": detection.title, "from": before["status"],
                          "to": detection.status, "note_changed": before["verdict_note"] != detection.verdict_note})
    return detection


def _validate_ip(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    try:
        return str(ipaddress.ip_network(value, strict=False)) if "/" in value else str(ipaddress.ip_address(value))
    except ValueError:
        raise ValidationError(f"'{value}' is not an IP address or CIDR block.") from None


def create_suppression(*, actor, request=None, investigation=None, rule_id: str = "", ip: str = "",
                       domain: str = "", reason: str, expires_at=None) -> Suppression:
    if investigation is None:
        if not (actor.is_platform_admin or actor.role == "lead"):
            raise PermissionDenied("Only leads and admins can create global suppressions.")
    elif not investigation.can_edit(actor):
        raise PermissionDenied("You cannot change suppressions in this investigation.")
    if rule_id and rule_id not in REGISTRY:
        raise ValidationError(f"Unknown rule '{rule_id}'.")
    ip, domain = _validate_ip(ip), domain.strip().lower().strip(".")
    if not (ip or domain or rule_id):
        raise ValidationError("A suppression needs at least a rule, an IP/CIDR or a domain.")
    if not ip and not domain and investigation is None:
        raise ValidationError("A global suppression must be limited to an IP/CIDR or a domain.")
    if not reason.strip():
        raise ValidationError("Give a reason: it is shown wherever the suppression hides a detection.")
    if ip and ipaddress.ip_network(ip, strict=False).prefixlen < 8:
        raise ValidationError("CIDR block is too broad (minimum /8).")
    with transaction.atomic():
        sup = Suppression.objects.create(investigation=investigation, rule_id=rule_id, ip=ip, domain=domain,
                                         reason=reason.strip(), created_by=actor, expires_at=expires_at)
        changed = engine.apply_suppressions(_scope(sup))
        record_event(actions.SUPPRESSION_CREATED, actor=actor, request=request, target=sup,
                     investigation=investigation,
                     details={"rule_id": rule_id, "ip": ip, "domain": domain, "reason": sup.reason,
                              "global": investigation is None, "detections_hidden": changed})
    return sup


def revoke_suppression(sup: Suppression, *, actor, request=None) -> Suppression:
    if sup.investigation is None:
        if not (actor.is_platform_admin or actor.role == "lead"):
            raise PermissionDenied("Only leads and admins can revoke global suppressions.")
    elif not sup.investigation.can_edit(actor):
        raise PermissionDenied("You cannot change suppressions in this investigation.")
    if sup.revoked_at:
        return sup
    with transaction.atomic():
        sup.revoked_at, sup.revoked_by = timezone.now(), actor
        sup.save(update_fields=["revoked_at", "revoked_by"])
        changed = engine.apply_suppressions(_scope(sup))
        record_event(actions.SUPPRESSION_REVOKED, actor=actor, request=request, target=sup,
                     investigation=sup.investigation, details={"detections_restored": changed})
    return sup


def _scope(sup: Suppression):
    qs = Detection.objects.all()
    if sup.investigation_id:
        qs = qs.filter(investigation_id=sup.investigation_id)
    if sup.rule_id:
        qs = qs.filter(rule_id=sup.rule_id)
    return qs


def update_rule(rule_id: str, *, actor, request=None, enabled: bool | None = None,
                params: dict | None = None) -> RuleConfig:
    if not actor.is_platform_admin:
        raise PermissionDenied("Only admins can tune detection rules.")
    rule = REGISTRY.get(rule_id)
    if rule is None:
        raise ValidationError(f"Unknown rule '{rule_id}'.")
    cfg, _ = RuleConfig.objects.get_or_create(rule_id=rule_id)
    before = {"enabled": cfg.enabled, "params": dict(cfg.params)}
    if params is not None:
        clean = {}
        for name, value in params.items():
            spec = rule.params.get(name)
            if spec is None:
                raise ValidationError(f"{rule_id} has no parameter '{name}'.")
            try:
                clean[name] = spec.coerce(value)
            except ValueError as exc:
                raise ValidationError(f"{name} {exc}.") from None
        cfg.params = {**cfg.params, **clean}
    if enabled is not None:
        cfg.enabled = enabled
    cfg.updated_by = actor
    cfg.save()
    record_event(actions.DETECTION_RULE_UPDATED, actor=actor, request=request,
                 details={"rule_id": rule_id, "before": before, "after": {"enabled": cfg.enabled,
                                                                          "params": cfg.params}})
    return cfg


def rule_info(rule_cls, cfg: RuleConfig | None) -> dict:
    from .attack import describe

    rule = rule_cls()
    effective = engine.effective_params(rule, cfg)
    return {
        "id": rule.id, "name": rule.name, "description": rule.description, "source": rule.source,
        "severity": rule.severity, "techniques": [describe(t) for t in rule.techniques],
        "limitations": rule.limitations, "recommendations": rule.recommendations,
        "enabled": cfg.enabled if cfg else True,
        "params": [{"name": n, "type": s.kind, "default": s.default, "value": effective[n], "help": s.help,
                    "min": s.min, "max": s.max} for n, s in rule.params.items()],
        "updated_at": cfg.updated_at if cfg else None,
        "updated_by": cfg.updated_by.username if cfg and cfg.updated_by else None,
    }
