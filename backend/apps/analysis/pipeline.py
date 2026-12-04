"""Analysis pipeline: verify → capinfos → Zeek → Suricata → load → summarise → detect. Runs in the analysis sandbox.

The job row is the single source of truth for progress; the UI polls it. Telemetry for the
evidence is replaced inside one transaction, so a failed run never leaves half a dataset.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.audit import actions
from apps.audit.services import record_event
from apps.evidence.models import CustodyAction, IntegrityStatus
from apps.evidence.services import record_custody, verify_integrity

from . import loaders, summary, tools
from .models import AnalysisJob, JobStatus

logger = logging.getLogger(__name__)

# Bump when parsing or loading changes, so old results can be told apart and re-run.
PIPELINE_VERSION = "zeek9-suri7-p4.0"


class PipelineError(Exception):
    """A failure with a message that is safe to show to the analyst."""


def artifacts_root() -> Path:
    return Path(settings.ARTIFACTS_ROOT)


def job_dir(job: AnalysisJob) -> Path:
    return artifacts_root() / "jobs" / str(job.pk)


def _progress(job: AnalysisJob, stage: str, progress: int) -> None:
    AnalysisJob.objects.filter(pk=job.pk).update(stage=stage, progress=progress)
    job.stage, job.progress = stage, progress
    logger.info("job %s: %s (%d%%)", job.pk, stage, progress)


def _claim(job_id: int) -> AnalysisJob | None:
    """Mark the job running. A redelivered task (worker lost) may re-claim a running job."""
    with transaction.atomic():
        job = (AnalysisJob.objects.select_for_update(of=("self",))
               .select_related("evidence__investigation", "requested_by").filter(pk=job_id).first())
        if job is None or job.status not in (JobStatus.QUEUED, JobStatus.RUNNING):
            return None
        job.status, job.started_at, job.error, job.progress = JobStatus.RUNNING, timezone.now(), "", 0
        job.save(update_fields=["status", "started_at", "error", "progress"])
    return job


def _collect_extracted(workdir: Path) -> dict[str, tuple[str, int]]:
    """Lock down Zeek's extracted files: 0400, recorded relative to the artifacts root."""
    out = {}
    extract_dir = workdir / "extract_files"
    if not extract_dir.is_dir():
        return out
    for path in extract_dir.iterdir():
        if not path.is_file() or path.is_symlink():
            continue
        os.chmod(path, 0o400)
        out[path.name] = (str(path.relative_to(artifacts_root())), path.stat().st_size)
    return out


def _log_digests(workdir: Path) -> dict[str, str]:
    digests = {}
    for path in sorted(workdir.glob("*.log")):
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while chunk := fh.read(1024 * 1024):
                h.update(chunk)
        digests[path.name] = h.hexdigest()
        os.chmod(path, 0o440)
    return digests


def run_job(job_id: int) -> str:
    job = _claim(job_id)
    if job is None:
        return "skipped"
    evidence = job.evidence
    record_custody(evidence, CustodyAction.ANALYSIS_STARTED, actor=job.requested_by,
                   details={"job": job.pk, "pipeline_version": job.pipeline_version})
    try:
        stats = _execute(job)
    except Exception as exc:
        message = str(exc) if isinstance(exc, PipelineError | tools.ToolError) else "Internal error during analysis."
        logger.exception("analysis job %s failed", job.pk)
        _finish(job, JobStatus.FAILED, error=message)
        return "failed"
    _finish(job, JobStatus.SUCCEEDED, stats=stats)
    return "succeeded"


def _execute(job: AnalysisJob) -> dict:
    evidence = job.evidence
    _progress(job, "Verifying evidence hash", 5)
    verify_integrity(evidence, actor=None)
    if evidence.integrity_status != IntegrityStatus.VERIFIED:
        raise PipelineError(f"Evidence integrity check failed ({evidence.integrity_status}); analysis refused.")

    workdir = job_dir(job)
    if workdir.exists():  # left over from a crashed attempt of this same job
        shutil.rmtree(workdir)
    zeek_dir = workdir / "zeek"
    zeek_dir.mkdir(parents=True)

    _progress(job, "Reading capture metadata", 10)
    capture = tools.capinfos(evidence.absolute_path)

    _progress(job, "Running Zeek", 20)
    zeek_result = tools.zeek(evidence.absolute_path, zeek_dir)

    _progress(job, "Running Suricata signatures", 45)
    suricata_dir = workdir / "suricata"
    suricata_stats = _run_suricata(evidence, suricata_dir)

    _progress(job, "Loading telemetry", 60)
    extracted = _collect_extracted(zeek_dir)
    with transaction.atomic():
        loaders.delete_for_evidence(evidence.pk)
        loaded = loaders.load_all(zeek_dir, evidence_id=evidence.pk, investigation_id=evidence.investigation_id,
                                  extracted=extracted)
        if (suricata_dir / "eve.json").exists():
            suricata_stats.update(loaders.load_suricata(suricata_dir / "eve.json", evidence_id=evidence.pk,
                                                        investigation_id=evidence.investigation_id))

    _progress(job, "Summarising", 90)
    from apps.telemetry import graph

    return {
        "suricata": suricata_stats,
        "graph": graph.compute_edges(evidence_id=evidence.pk),
        "capture": capture,
        "tools": tools.versions(),
        "logs": loaded,
        "log_sha256": _log_digests(zeek_dir),
        "extracted_files": len(extracted),
        "zeek_warnings": [line for line in zeek_result.stderr.splitlines() if line.strip()][-10:],
        "summary": summary.for_evidence(evidence.pk),
    }


def _run_suricata(evidence, outdir: Path) -> dict:
    """Signatures supplement Zeek; a Suricata failure is recorded, not fatal to the analysis."""
    try:
        res = tools.suricata(evidence.absolute_path, outdir, list(settings.DETECTION_HOME_NETS))
    except tools.ToolError as exc:
        logger.warning("suricata skipped for %s: %s", evidence.pk, exc)
        return {"error": str(exc)[:500]}
    rule_files = [p.name for p in tools.suricata_rule_files()]
    eve = outdir / "eve.json"
    digest = hashlib.sha256(eve.read_bytes()).hexdigest() if eve.exists() else None
    if eve.exists():
        os.chmod(eve, 0o440)
    return {"rule_files": rule_files, "eve_sha256": digest,
            "warnings": [line for line in (res.stderr or "").splitlines() if line.strip()][-10:]}


def _finish(job: AnalysisJob, status: str, *, stats: dict | None = None, error: str = "") -> None:
    evidence = job.evidence
    with transaction.atomic():
        job.status, job.error, job.finished_at = status, error[:2000], timezone.now()
        job.progress = 100 if status == JobStatus.SUCCEEDED else job.progress
        job.stage = "Complete" if status == JobStatus.SUCCEEDED else "Failed"
        if stats is not None:
            job.stats = stats
        job.save(update_fields=["status", "error", "finished_at", "progress", "stage", "stats"])
        ok = status == JobStatus.SUCCEEDED
        details = {"job": job.pk, "pipeline_version": job.pipeline_version}
        if ok:
            details["rows"] = {k: v["rows"] for k, v in (stats or {}).get("logs", {}).items()}
        else:
            details["error"] = job.error
        record_custody(evidence, CustodyAction.ANALYSIS_COMPLETED if ok else CustodyAction.ANALYSIS_FAILED,
                       details=details)
        record_event(actions.ANALYSIS_COMPLETED if ok else actions.ANALYSIS_FAILED, target=evidence,
                     investigation=evidence.investigation, details={**details, "filename": evidence.display_name})
        _notify(evidence, ok)
    if ok:
        transaction.on_commit(lambda: _after_success(job))


def _notify(evidence, ok: bool) -> None:
    from django.apps import apps

    if not apps.is_installed("apps.notifications"):
        return
    from apps.notifications.services import notify_investigation

    notify_investigation(
        evidence.investigation,
        kind="analysis.completed" if ok else "analysis.failed",
        severity="info" if ok else "medium",
        title=f"Analysis {'finished' if ok else 'failed'}: {evidence.display_name}",
    )


def _after_success(job: AnalysisJob) -> None:
    """Hook for later stages (detections in Phase 4)."""
    from django.apps import apps

    if apps.is_installed("apps.detections"):
        from apps.detections.services import queue_detection_run

        queue_detection_run(job.evidence)
