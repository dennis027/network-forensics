import os
import stat

import pytest

from apps.analysis import pipeline, services
from apps.analysis.models import AnalysisJob
from apps.audit.models import AuditEvent
from apps.audit.services import verify_chain
from apps.evidence.models import CustodyEvent
from apps.telemetry.models import Connection, DnsEvent, ExtractedFile, HttpEvent, TlsEvent, ZeekNotice

from .conftest import EXE_FUID, fixture_lines

pytestmark = pytest.mark.django_db


def run(evidence, actor=None, force=False):
    job = services.queue_analysis(evidence, actor=actor, force=force)
    assert pipeline.run_job(job.pk) in ("succeeded", "failed")
    job.refresh_from_db()
    return job


def test_pipeline_loads_every_log_and_records_provenance(evidence, analyst, fake_tools):
    job = run(evidence, analyst)
    assert job.status == "succeeded", job.error
    assert job.progress == 100 and job.stage == "Complete"

    assert Connection.objects.filter(evidence=evidence).count() == fixture_lines("conn.log")
    assert DnsEvent.objects.filter(evidence=evidence).count() == fixture_lines("dns.log")
    assert HttpEvent.objects.filter(evidence=evidence).count() == fixture_lines("http.log")
    assert TlsEvent.objects.filter(evidence=evidence).count() == fixture_lines("ssl.log")
    assert ExtractedFile.objects.filter(evidence=evidence).count() == fixture_lines("files.log")
    assert ZeekNotice.objects.filter(evidence=evidence).count() == fixture_lines("notice.log") + fixture_lines(
        "weird.log")

    stats = job.stats
    assert stats["logs"]["conn.log"]["rows"] == fixture_lines("conn.log")
    assert set(stats["log_sha256"]) >= {"conn.log", "dns.log", "ssl.log"}
    assert stats["summary"]["counts"]["connections"] == fixture_lines("conn.log")
    assert stats["tools"]["zeek"].startswith("zeek version")

    actions = list(CustodyEvent.objects.filter(evidence=evidence).values_list("action", flat=True))
    assert actions == ["acquired", "analysis_started", "verified", "analysis_completed"]
    assert AuditEvent.objects.filter(action="analysis.completed").exists()
    assert verify_chain().valid


def test_tls_rows_are_joined_with_their_certificate(evidence, fake_tools):
    run(evidence)
    c2 = TlsEvent.objects.filter(dst_ip="203.0.113.50").first()
    assert c2.subject == "CN=localhost" and c2.self_signed is True
    assert c2.not_valid_after.year == 2026 and c2.cert_fingerprint
    legit = TlsEvent.objects.filter(server_name="portal.example.org").first()
    assert legit.self_signed is False and legit.san_dns == ["portal.example.org"]


def test_extracted_files_are_locked_down(evidence, fake_tools, settings):
    run(evidence)
    exe = ExtractedFile.objects.get(fuid=EXE_FUID)
    assert exe.is_executable and exe.extracted_path and exe.extracted_size == 11
    path = os.path.join(settings.ARTIFACTS_ROOT, exe.extracted_path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o400


def test_rerun_replaces_rather_than_duplicates(evidence, fake_tools):
    run(evidence)
    first = Connection.objects.filter(evidence=evidence).count()
    assert services.queue_analysis(evidence).status == "succeeded"  # idempotent without force
    run(evidence, force=True)
    assert Connection.objects.filter(evidence=evidence).count() == first
    assert AnalysisJob.objects.filter(evidence=evidence).count() == 2


def test_tampered_evidence_is_refused(evidence, fake_tools):
    os.chmod(evidence.absolute_path, 0o640)
    with open(evidence.absolute_path, "ab") as fh:
        fh.write(b"x")
    job = run(evidence)
    assert job.status == "failed" and "integrity" in job.error
    assert not fake_tools, "Zeek must not run on evidence that fails verification"
    assert Connection.objects.count() == 0
    assert CustodyEvent.objects.filter(evidence=evidence, action="analysis_failed").exists()


def test_tool_failure_is_reported_without_internal_detail(evidence, monkeypatch, fake_tools):
    from apps.analysis import tools

    def boom(pcap, workdir):
        raise RuntimeError("/secret/path exploded")

    monkeypatch.setattr(tools, "zeek", boom)
    job = run(evidence)
    assert job.status == "failed" and job.error == "Internal error during analysis."


def test_only_one_active_job_per_evidence(evidence):
    services.queue_analysis(evidence)
    with pytest.raises(services.AnalysisInProgress):
        services.queue_analysis(evidence, force=True)


def test_analyse_endpoint_permissions(evidence, case, client_for, analyst, viewer, fake_tools):
    client = client_for(analyst)
    client.post(f"/api/investigations/{case['id']}/members/", {"user": viewer.id}, format="json")
    assert client_for(viewer).post(f"/api/evidence/{evidence.pk}/analyse/").status_code == 403
    res = client.post(f"/api/evidence/{evidence.pk}/analyse/")
    assert res.status_code == 202 and res.json()["status"] == "queued"
    assert client.post(f"/api/evidence/{evidence.pk}/analyse/").status_code == 409
    jobs = client_for(viewer).get(f"/api/evidence/{evidence.pk}/analysis/").json()
    assert len(jobs) == 1
