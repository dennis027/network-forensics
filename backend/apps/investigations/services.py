"""Investigation use cases. Views authorise and validate input; these functions change state."""

from django.core.exceptions import PermissionDenied
from django.db import connection, transaction
from django.utils import timezone

from apps.audit import actions
from apps.audit.services import record_event
from apps.notifications.services import notify, notify_investigation

from . import workflow
from .models import Investigation, InvestigationMember, InvestigationNote, StatusTransition

EDITABLE_FIELDS = ("title", "summary", "priority", "lead")


def _next_case_number() -> str:
    with connection.cursor() as cur:
        cur.execute("SELECT nextval('investigation_case_seq')")
        (seq,) = cur.fetchone()
    return f"INV-{timezone.now():%Y}-{seq:05d}"


@transaction.atomic
def create_investigation(*, actor, request=None, title, summary="", priority="medium", lead=None) -> Investigation:
    if not actor.can_create_investigations:
        raise PermissionDenied("Your role cannot create investigations.")
    investigation = Investigation.objects.create(
        case_number=_next_case_number(),
        title=title,
        summary=summary,
        priority=priority,
        lead=lead or actor,
        created_by=actor,
    )
    for user in {actor, investigation.lead}:
        InvestigationMember.objects.create(investigation=investigation, user=user, added_by=actor)
    record_event(
        actions.INVESTIGATION_CREATED, actor=actor, request=request, target=investigation,
        investigation=investigation,
        details={"case_number": investigation.case_number, "title": title, "priority": priority,
                 "lead": investigation.lead.username},
    )
    return investigation


@transaction.atomic
def update_investigation(investigation, *, actor, request=None, **changes) -> Investigation:
    investigation = Investigation.objects.select_for_update().get(pk=investigation.pk)
    if not investigation.can_edit(actor):
        raise PermissionDenied("You cannot edit this investigation.")
    if "lead" in changes and changes["lead"] != investigation.lead and not investigation.can_manage_members(actor):
        raise PermissionDenied("Only the case lead or an administrator can reassign the lead.")
    diff = {}
    for field in EDITABLE_FIELDS:
        if field in changes and changes[field] != getattr(investigation, field):
            old, new = getattr(investigation, field), changes[field]
            diff[field] = [getattr(old, "username", old), getattr(new, "username", new)]
            setattr(investigation, field, new)
    if not diff:
        return investigation
    investigation.save()
    if "lead" in diff and investigation.lead:
        InvestigationMember.objects.get_or_create(
            investigation=investigation, user=investigation.lead, defaults={"added_by": actor}
        )
        notify([investigation.lead], kind="investigation.lead_assigned", severity="medium", exclude=actor,
               title=f"You are now lead on {investigation.case_number}", body=investigation.title,
               investigation=investigation, link=f"/investigations/{investigation.pk}")
    record_event(actions.INVESTIGATION_UPDATED, actor=actor, request=request, target=investigation,
                 investigation=investigation, details={"changes": diff})
    return investigation


@transaction.atomic
def change_status(investigation, *, actor, request=None, to_status: str, reason: str = "") -> Investigation:
    investigation = Investigation.objects.select_for_update().get(pk=investigation.pk)
    if not investigation.can_edit(actor):
        raise PermissionDenied("You cannot change the status of this investigation.")
    privileged = actor.is_platform_admin or actor.role == "lead"
    from_status = investigation.status
    workflow.validate_transition(from_status, to_status, reason, privileged=privileged)

    investigation.status = to_status
    investigation.closed_at = timezone.now() if to_status == workflow.CLOSED else None
    investigation.save(update_fields=["status", "closed_at", "updated_at"])
    StatusTransition.objects.create(
        investigation=investigation, from_status=from_status, to_status=to_status, actor=actor, reason=reason.strip()
    )
    record_event(actions.INVESTIGATION_STATUS_CHANGED, actor=actor, request=request, target=investigation,
                 investigation=investigation, details={"from": from_status, "to": to_status, "reason": reason.strip()})
    notify_investigation(
        investigation, kind="investigation.status_changed", exclude=actor,
        severity="high" if to_status == workflow.ESCALATED else "info",
        title=f"{investigation.case_number} is now {to_status}",
        body=f"{actor.display_name}: {reason.strip()}" if reason.strip() else f"Changed by {actor.display_name}.",
    )
    return investigation


@transaction.atomic
def add_member(investigation, *, actor, request=None, user) -> InvestigationMember:
    if not investigation.can_manage_members(actor):
        raise PermissionDenied("Only the case lead or an administrator can manage members.")
    if not user.is_active:
        raise ValueError("Cannot add an inactive user.")
    member, created = InvestigationMember.objects.get_or_create(
        investigation=investigation, user=user, defaults={"added_by": actor}
    )
    if created:
        record_event(actions.INVESTIGATION_MEMBER_ADDED, actor=actor, request=request, target=investigation,
                     investigation=investigation, details={"user": user.username})
        notify([user], kind="investigation.member_added", exclude=actor,
               title=f"You were added to {investigation.case_number}", body=investigation.title,
               investigation=investigation, link=f"/investigations/{investigation.pk}")
    return member


@transaction.atomic
def remove_member(investigation, *, actor, request=None, user) -> None:
    if not investigation.can_manage_members(actor):
        raise PermissionDenied("Only the case lead or an administrator can manage members.")
    if investigation.lead_id == user.id:
        raise ValueError("Reassign the case lead before removing them.")
    deleted, _ = InvestigationMember.objects.filter(investigation=investigation, user=user).delete()
    if deleted:
        record_event(actions.INVESTIGATION_MEMBER_REMOVED, actor=actor, request=request, target=investigation,
                     investigation=investigation, details={"user": user.username})


@transaction.atomic
def add_note(investigation, *, actor, request=None, body: str, evidence=None, pinned=False) -> InvestigationNote:
    if not investigation.can_edit(actor):
        raise PermissionDenied("You cannot add notes to this investigation.")
    if evidence is not None and evidence.investigation_id != investigation.id:
        raise ValueError("That evidence belongs to a different investigation.")
    note = InvestigationNote.objects.create(
        investigation=investigation, author=actor, body=body.strip(), evidence=evidence, pinned=pinned
    )
    record_event(actions.NOTE_CREATED, actor=actor, request=request, target=note, investigation=investigation,
                 details={"note_id": note.pk, "evidence": str(evidence.pk) if evidence else None,
                          "length": len(note.body)})
    return note


@transaction.atomic
def update_note(note, *, actor, request=None, **changes) -> InvestigationNote:
    note = InvestigationNote.objects.select_for_update().select_related("investigation").get(pk=note.pk)
    if not note.investigation.can_edit(actor):
        raise PermissionDenied("You cannot edit notes in this investigation.")
    if "body" in changes and note.author_id != actor.id:
        raise PermissionDenied("Only the author can change the text of a note.")
    diff = {}
    if "body" in changes and changes["body"].strip() != note.body:
        diff["body"] = {"previous": note.body}
        note.body = changes["body"].strip()
        note.edited = True
    if "pinned" in changes and changes["pinned"] != note.pinned:
        diff["pinned"] = [note.pinned, changes["pinned"]]
        note.pinned = changes["pinned"]
    if diff:
        note.save()
        record_event(actions.NOTE_UPDATED, actor=actor, request=request, target=note,
                     investigation=note.investigation, details={"note_id": note.pk, "changes": diff})
    return note
