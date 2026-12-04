from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from apps.audit import actions
from apps.audit.services import record_event

from . import builder
from .models import Report, ReportStatus, default_options

OPTION_KEYS = set(default_options())


def _clean_options(options: dict | None) -> dict:
    merged = default_options()
    for k, v in (options or {}).items():
        if k in OPTION_KEYS:
            merged[k] = bool(v)
    return merged


def create_report(investigation, *, actor, request=None, title: str, summary="", conclusions="",
                  options=None) -> Report:
    if not investigation.can_edit(actor):
        raise PermissionDenied("You cannot write reports in this investigation.")
    report = Report.objects.create(investigation=investigation, title=title.strip() or "Investigation report",
                                   summary=summary, conclusions=conclusions, options=_clean_options(options),
                                   created_by=actor)
    record_event(actions.REPORT_CREATED, actor=actor, request=request, target=report, investigation=investigation,
                 details={"title": report.title})
    return report


def update_report(report: Report, *, actor, request=None, **changes) -> Report:
    if not report.investigation.can_edit(actor):
        raise PermissionDenied("You cannot edit reports in this investigation.")
    if report.status == ReportStatus.FINAL:
        raise ValidationError("A final report cannot be edited. Create a new report instead.")
    for k in ("title", "summary", "conclusions"):
        if k in changes:
            setattr(report, k, changes[k])
    if "options" in changes:
        report.options = _clean_options({**report.options, **(changes["options"] or {})})
    report.save()
    record_event(actions.REPORT_UPDATED, actor=actor, request=request, target=report,
                 investigation=report.investigation, details={"fields": sorted(changes)})
    return report


def finalize_report(report: Report, *, actor, request=None) -> Report:
    inv = report.investigation
    if not (actor.is_platform_admin or inv.lead_id == actor.id or (inv.can_edit(actor) and actor.role == "lead")):
        raise PermissionDenied("Only the case lead or an admin can finalise a report.")
    if report.status == ReportStatus.FINAL:
        raise ValidationError("This report is already final.")
    if not report.summary.strip():
        raise ValidationError("Write an executive summary before finalising.")
    with transaction.atomic():
        report.status = ReportStatus.FINAL
        report.finalized_by, report.finalized_at = actor, timezone.now()
        snap = builder.build(report, generated_by=actor)
        report.snapshot, report.snapshot_sha256 = snap, snap["integrity"]["sha256"]
        report.save()
        record_event(actions.REPORT_FINALIZED, actor=actor, request=request, target=report, investigation=inv,
                     details={"title": report.title, "sha256": report.snapshot_sha256,
                              "confirmed_findings": len(snap["findings"]["confirmed"])})
    return report


def snapshot_for(report: Report, *, actor) -> dict:
    """The frozen snapshot of a final report, or a freshly built one for a draft."""
    if report.status == ReportStatus.FINAL and report.snapshot:
        return report.snapshot
    return builder.build(report, generated_by=actor)
