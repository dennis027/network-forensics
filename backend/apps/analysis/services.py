"""Queueing analysis. The pipeline itself runs in the sandbox (see ``pipeline.py``)."""

from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction

from apps.audit import actions
from apps.audit.services import record_event

from .models import ACTIVE_STATUSES, AnalysisJob, JobStatus
from .pipeline import PIPELINE_VERSION


class AnalysisInProgress(Exception):
    def __init__(self, job):
        super().__init__("Analysis is already queued or running for this evidence.")
        self.job = job


def queue_analysis(evidence, *, actor=None, request=None, force=False) -> AnalysisJob:
    """Create a job and send it to the analysis queue once the transaction commits.

    Without ``force`` this is idempotent per ``(evidence, pipeline_version)``: an existing
    successful run of the current pipeline is returned instead of starting another.
    """
    if actor is not None and request is not None and not evidence.investigation.can_edit(actor):
        raise PermissionDenied("You cannot run analysis in this investigation.")
    active = evidence.analysis_jobs.filter(status__in=ACTIVE_STATUSES).first()
    if active:
        raise AnalysisInProgress(active)
    if not force:
        done = evidence.analysis_jobs.filter(status=JobStatus.SUCCEEDED, pipeline_version=PIPELINE_VERSION).first()
        if done:
            return done
    try:
        with transaction.atomic():
            job = AnalysisJob.objects.create(evidence=evidence, pipeline_version=PIPELINE_VERSION,
                                             requested_by=actor if getattr(actor, "is_authenticated", False) else None,
                                             stage="Queued")
            record_event(actions.ANALYSIS_QUEUED, actor=actor, request=request, target=evidence,
                         investigation=evidence.investigation,
                         details={"job": job.pk, "pipeline_version": PIPELINE_VERSION,
                                  "filename": evidence.display_name, "rerun": force})
    except IntegrityError as exc:  # lost a race against another request
        raise AnalysisInProgress(evidence.analysis_jobs.filter(status__in=ACTIVE_STATUSES).first()) from exc
    transaction.on_commit(lambda: _dispatch(job))
    return job


def _dispatch(job):
    from .tasks import run_analysis

    run_analysis.apply_async(args=[job.pk], queue="analysis")
