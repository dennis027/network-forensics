"""Single-container hosted mode: in-process task lanes and the start-up housekeeping."""

import pytest
from django.core.management import call_command

from apps.accounts.models import User
from apps.analysis.models import AnalysisJob, JobStatus
from apps.evidence.models import CustodyAction, Evidence, IntegrityStatus
from apps.investigations.models import Investigation

from .conftest import make_pcap

pytestmark = pytest.mark.django_db


@pytest.fixture
def demo(settings, tmp_path, monkeypatch):
    settings.DEMO_MODE = True
    monkeypatch.setenv("DEMO_PASSWORD", "public-demo-password-1")
    monkeypatch.setenv("DEMO_ADMIN_PASSWORD", "private-admin-password-1")
    capture = tmp_path / "lab.pcap"
    capture.write_bytes(make_pcap(b"lab" * 100))
    settings.DEMO_CAPTURE = str(capture)
    return capture


def test_lanes_keep_quick_requests_out_from_behind_analysis():
    from config import inprocess

    assert inprocess.lane("analysis.run") == inprocess.lane("detections.run") == "analysis"
    for name in ("analysis.packet_view", "intel.enrich", "intel.retro_hunt", "evidence.verify_integrity"):
        assert inprocess.lane(name) == "interactive"


def test_submit_runs_the_task_on_a_thread_and_closes_its_connection(transactional_db):
    from apps.core.tasks import ping
    from config import inprocess

    future = inprocess.submit(ping)
    future.result(timeout=30)
    assert future.exception() is None


def test_boot_fails_jobs_interrupted_by_a_restart(evidence, fake_tools):
    job = AnalysisJob.objects.create(evidence=evidence, pipeline_version="x", status=JobStatus.RUNNING)
    call_command("hosted_boot")
    job.refresh_from_db()
    assert job.status == JobStatus.FAILED and "server restarted" in job.error
    assert evidence.custody_events.filter(action=CustodyAction.ANALYSIS_FAILED).exists()


def test_boot_creates_demo_case_and_separates_admin_password(demo, fake_tools):
    call_command("hosted_boot")
    inv = Investigation.objects.get(is_demo=True)
    ev = Evidence.objects.get(investigation=inv)
    assert ev.absolute_path.read_bytes() == demo.read_bytes()
    assert User.objects.get(username="analyst").check_password("public-demo-password-1")
    assert User.objects.get(username="admin").check_password("private-admin-password-1")
    assert not User.objects.get(username="lead").check_password("public-demo-password-1")
    # A second boot changes nothing.
    call_command("hosted_boot")
    assert Investigation.objects.filter(is_demo=True).count() == 1


def test_boot_restores_the_capture_after_the_disk_was_wiped(demo, fake_tools):
    call_command("hosted_boot")
    ev = Evidence.objects.get(investigation__is_demo=True)
    ev.absolute_path.chmod(0o600)
    ev.absolute_path.unlink()  # what a Render restart does to the evidence store

    call_command("hosted_boot")
    ev.refresh_from_db()
    assert ev.absolute_path.read_bytes() == demo.read_bytes()
    assert ev.integrity_status == IntegrityStatus.VERIFIED
    actions = list(ev.custody_events.order_by("pk").values_list("action", flat=True))
    assert actions[-2:] == [CustodyAction.RESTORED, CustodyAction.VERIFIED]


def test_boot_refuses_to_restore_a_capture_whose_hash_differs(demo, fake_tools):
    call_command("hosted_boot")
    ev = Evidence.objects.get(investigation__is_demo=True)
    ev.absolute_path.chmod(0o600)
    ev.absolute_path.unlink()
    demo.write_bytes(make_pcap(b"tampered" * 40))  # a different image shipped a different file

    call_command("hosted_boot")
    assert not ev.absolute_path.exists()
    assert not ev.custody_events.filter(action=CustodyAction.RESTORED).exists()


def test_boot_queues_analysis_when_none_finished_for_this_pipeline(demo, fake_tools,
                                                                   django_capture_on_commit_callbacks):
    call_command("hosted_boot")  # ANALYSIS_AUTO_START is off in tests: nothing ran yet
    ev = Evidence.objects.get(investigation__is_demo=True)
    with django_capture_on_commit_callbacks(execute=True):
        call_command("hosted_boot")
    assert ev.analysis_jobs.filter(status=JobStatus.SUCCEEDED).count() == 1
    with django_capture_on_commit_callbacks(execute=True):
        call_command("hosted_boot")  # already analysed: not queued again
    assert ev.analysis_jobs.count() == 1


def test_boot_without_demo_mode_only_does_housekeeping(settings):
    settings.DEMO_MODE = False
    call_command("hosted_boot")
    assert not User.objects.exists()
