"""Evidence use cases: ingest, verify, export, and custody recording."""

import logging

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.audit import actions
from apps.audit.services import record_event
from apps.core.requests import client_ip
from apps.investigations import workflow

from . import storage
from .models import CustodyAction, CustodyEvent, Evidence, IntegrityStatus

logger = logging.getLogger(__name__)


class DuplicateEvidence(Exception):
    def __init__(self, existing: Evidence):
        super().__init__(f"This file is already evidence in this investigation ({existing.display_name}).")
        self.existing = existing


def record_custody(evidence, action, *, actor=None, request=None, details=None) -> CustodyEvent:
    if actor is not None and not getattr(actor, "is_authenticated", False):
        actor = None
    return CustodyEvent.objects.create(
        evidence=evidence,
        action=action,
        actor=actor,
        actor_username=actor.get_username() if actor else "",
        ip_address=client_ip(request) or None,
        details=details or {},
    )


def ingest_upload(
    investigation, *, actor, request=None, stream, filename, declared_length=None,
    description="", source="", acquired_at=None,
) -> Evidence:
    if not investigation.can_edit(actor):
        raise PermissionDenied("You cannot add evidence to this investigation.")
    if investigation.status == workflow.CLOSED:
        raise ValueError("Reopen the investigation before adding evidence.")

    received = storage.receive_stream(stream, max_bytes=settings.EVIDENCE_MAX_BYTES, declared_length=declared_length)
    display_name = storage.sanitize_filename(filename)
    committed_path = None
    try:
        with transaction.atomic():
            existing = Evidence.objects.filter(investigation=investigation, sha256=received.sha256).first()
            if existing:
                raise DuplicateEvidence(existing)
            evidence = Evidence(
                investigation=investigation,
                display_name=display_name,
                description=description,
                source=source,
                acquired_at=acquired_at,
                file_format=received.file_format,
                size_bytes=received.size,
                uploaded_by=actor,
                last_verified_at=timezone.now(),
                **received.hashes,
            )
            committed_path = storage.commit(received, evidence.id)
            evidence.storage_path = committed_path
            evidence.save()
            details = {"filename": display_name, "size_bytes": received.size, "format": received.file_format,
                       **received.hashes}
            record_custody(evidence, CustodyAction.ACQUIRED, actor=actor, request=request, details=details)
            record_event(actions.EVIDENCE_UPLOADED, actor=actor, request=request, target=evidence,
                         investigation=investigation, details=details)
            transaction.on_commit(lambda: _after_ingest(evidence))
    except IntegrityError as exc:
        # Lost a race with a concurrent upload of the same file.
        _rollback_files(received, committed_path)
        existing = Evidence.objects.filter(investigation=investigation, sha256=received.sha256).first()
        if existing:
            raise DuplicateEvidence(existing) from exc
        raise
    except BaseException:
        _rollback_files(received, committed_path)
        raise
    return evidence


def _rollback_files(received, committed_path):
    if committed_path:
        storage.remove_committed(committed_path)
    else:
        storage.discard(received)


def _after_ingest(evidence):
    """Hook run after the upload commits: queue automatic analysis (Phase 3)."""
    try:
        from apps.analysis.services import queue_analysis
    except ImportError:  # analysis app not installed
        return
    if settings.ANALYSIS_AUTO_START:
        queue_analysis(evidence, actor=evidence.uploaded_by)


def verify_integrity(evidence, *, actor=None, request=None) -> Evidence:
    """Re-hash the stored file and compare with the hashes taken at acquisition."""
    path = evidence.absolute_path
    if not path.exists():
        status, details = IntegrityStatus.MISSING, {"error": "file not found in evidence store"}
    else:
        observed = storage.hash_file(path)
        expected = {"md5": evidence.md5, "sha1": evidence.sha1, "sha256": evidence.sha256,
                    "size_bytes": evidence.size_bytes}
        ok = observed == expected
        status = IntegrityStatus.VERIFIED if ok else IntegrityStatus.MISMATCH
        details = {"expected": expected, "observed": observed}
    with transaction.atomic():
        Evidence.objects.filter(pk=evidence.pk).update(integrity_status=status, last_verified_at=timezone.now())
        evidence.refresh_from_db()
        ok = status == IntegrityStatus.VERIFIED
        record_custody(evidence, CustodyAction.VERIFIED if ok else CustodyAction.VERIFICATION_FAILED,
                       actor=actor, request=request, details=details)
        record_event(actions.EVIDENCE_VERIFIED if ok else actions.EVIDENCE_INTEGRITY_FAILED, actor=actor,
                     request=request, target=evidence, investigation=evidence.investigation,
                     details={"result": status, "sha256": evidence.sha256})
    if not ok:
        logger.error("evidence %s failed integrity verification: %s", evidence.pk, status)
    return evidence


def record_export(evidence, *, actor, request=None) -> None:
    with transaction.atomic():
        record_custody(evidence, CustodyAction.EXPORTED, actor=actor, request=request,
                       details={"sha256": evidence.sha256})
        record_event(actions.EVIDENCE_EXPORTED, actor=actor, request=request, target=evidence,
                     investigation=evidence.investigation, details={"sha256": evidence.sha256})


METADATA_FIELDS = ("description", "source", "acquired_at")


@transaction.atomic
def update_metadata(evidence, *, actor, request=None, **changes) -> Evidence:
    if not evidence.investigation.can_edit(actor):
        raise PermissionDenied("You cannot edit this evidence.")
    diff = {}
    for field in METADATA_FIELDS:
        if field in changes and changes[field] != getattr(evidence, field):
            diff[field] = [getattr(evidence, field), changes[field]]
            setattr(evidence, field, changes[field])
    if diff:
        evidence.save(update_fields=list(diff))
        record_custody(evidence, CustodyAction.METADATA_UPDATED, actor=actor, request=request,
                       details={"changes": diff})
        record_event(actions.EVIDENCE_UPDATED, actor=actor, request=request, target=evidence,
                     investigation=evidence.investigation, details={"changes": diff})
    return evidence
