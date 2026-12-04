"""Start-up housekeeping for the single-container hosted deployment (Render).

    python manage.py hosted_boot

Runs once per start, on a thread of the serving process (``config.inprocess``):

1. Jobs that were queued or running when the previous process stopped can never finish
   (their thread died with it): mark them failed, with the reason, through the normal
   pipeline so custody and audit record it.
2. DEMO_MODE: create or reset the demo accounts, then create the guided demo case from the
   capture shipped in the image (DEMO_CAPTURE), or, if the case exists, put the capture
   back in the evidence store. The disk is temporary on Render's free plan; the database
   (Neon) is not. The capture is restored only when its SHA-256 equals the hash recorded at
   acquisition, and the restore is written to the chain of custody.
3. Queue analysis for demo evidence that has no finished analysis for the current pipeline
   version (first boot, an interrupted run, or a new pipeline version).
"""

import logging
import shutil
from pathlib import Path

from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from apps.analysis.models import ACTIVE_STATUSES, AnalysisJob, JobStatus, PacketView
from apps.evidence import storage
from apps.evidence.models import CustodyAction, Evidence
from apps.evidence.services import record_custody, verify_integrity

logger = logging.getLogger(__name__)
INTERRUPTED = "Interrupted: the server restarted while this ran. Start it again."


class Command(BaseCommand):
    help = "Start-up housekeeping for the hosted (single-container) deployment."

    def handle(self, *args, **opts):
        self.fail_interrupted()
        if not settings.DEMO_MODE:
            return
        call_command("seed_demo_users", stdout=self.stdout)
        self.ensure_demo_case()

    # -- 1 -------------------------------------------------------------------------------
    def fail_interrupted(self):
        from apps.analysis import pipeline
        from apps.detections.models import DetectionRun

        for job in AnalysisJob.objects.filter(status__in=ACTIVE_STATUSES).select_related("evidence__investigation"):
            pipeline._finish(job, JobStatus.FAILED, error=INTERRUPTED)
            self.stdout.write(f"failed interrupted analysis job {job.pk}")
        n = PacketView.objects.filter(status__in=ACTIVE_STATUSES).update(
            status=JobStatus.FAILED, error=INTERRUPTED, finished_at=timezone.now())
        m = DetectionRun.objects.filter(status="running").update(status="failed", finished_at=timezone.now())
        if n or m:
            self.stdout.write(f"failed {n} interrupted packet view(s), {m} detection run(s)")

    # -- 2, 3 ----------------------------------------------------------------------------
    def ensure_demo_case(self):
        from apps.analysis.pipeline import PIPELINE_VERSION
        from apps.analysis.services import AnalysisInProgress, queue_analysis
        from apps.investigations.models import Investigation

        capture = Path(settings.DEMO_CAPTURE)
        if not capture.is_file():
            self.stdout.write(f"no demo capture at {capture}; skipping the demo case")
            return
        if not Investigation.objects.filter(is_demo=True).exists():
            call_command("seed_demo_investigation", str(capture), stdout=self.stdout)
            return  # ingest queued the first analysis
        shipped = None
        for ev in Evidence.objects.filter(investigation__is_demo=True).select_related("investigation"):
            if not ev.absolute_path.is_file():
                shipped = shipped or storage.hash_file(capture)
                if not self.restore(ev, capture, shipped):
                    continue
            if not ev.analysis_jobs.filter(status=JobStatus.SUCCEEDED, pipeline_version=PIPELINE_VERSION).exists():
                try:
                    queue_analysis(ev)
                    self.stdout.write(f"queued analysis of {ev.display_name}")
                except AnalysisInProgress:
                    pass

    def restore(self, ev, capture: Path, shipped: dict) -> bool:
        if shipped["sha256"] != ev.sha256 or shipped["size_bytes"] != ev.size_bytes:
            logger.warning("not restoring %s: the shipped demo capture does not match its acquisition hash",
                           ev.display_name)
            return False
        dest = ev.absolute_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".restoring")
        shutil.copyfile(capture, tmp)
        tmp.chmod(0o440)
        tmp.replace(dest)
        with transaction.atomic():
            record_custody(ev, CustodyAction.RESTORED, details={
                "reason": "hosted demo: the server's disk is temporary; capture copied back from the deployment image",
                "sha256": shipped["sha256"]})
        verify_integrity(ev)  # re-hashes the copy in place and records the result
        self.stdout.write(f"restored {ev.display_name} (sha256 {ev.sha256[:16]}…)")
        return True
