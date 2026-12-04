import json

import pytest

from apps.analysis import loaders, pipeline, services
from apps.detections.models import Detection
from apps.detections.tests import factories as f
from apps.telemetry.models import SensorAlert

pytestmark = pytest.mark.django_db


def test_eve_loader_maps_alerts_and_links_uid(analyst, tmp_path):
    inv = f.make_case(analyst)
    ev = f.make_evidence(inv, analyst)
    c = f.conn(ev, "10.20.0.23", "203.0.113.50", 80, t=600, sport=53092, duration=0.5)
    eve = tmp_path / "eve.json"
    records = [
        {"timestamp": "2026-11-20T08:10:00.180400+0000", "event_type": "alert", "src_ip": "203.0.113.50",
         "src_port": 80, "dest_ip": "10.20.0.23", "dest_port": 53092, "proto": "TCP",
         "alert": {"signature_id": 9100005, "signature": "reply direction", "severity": 2, "rev": 1}},
        {"timestamp": "2026-11-20T09:00:00Z", "event_type": "alert", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2",
         "proto": "ICMP", "alert": {"signature_id": 1, "signature": "unlinked", "severity": 3}},
        {"event_type": "alert", "src_ip": "x", "alert": {}},
        {"event_type": "flow"},
    ]
    eve.write_text("\n".join(json.dumps(r) for r in records) + "\nnot json\n")
    res = loaders.load_suricata(eve, evidence_id=ev.pk, investigation_id=inv.pk)
    assert res["rows"] == 2 and res["skipped"] == 2 and res["linked"] == 1
    linked = SensorAlert.objects.get(signature_id=9100005)
    assert linked.uid == c.uid and linked.proto == "tcp"


def test_pipeline_runs_suricata_and_then_detections(evidence, fake_tools, django_capture_on_commit_callbacks):
    job = services.queue_analysis(evidence)
    with django_capture_on_commit_callbacks(execute=True):
        assert pipeline.run_job(job.pk) == "succeeded"
    job.refresh_from_db()
    assert ("suricata", evidence.absolute_path) in fake_tools
    assert job.stats["suricata"]["rows"] == 1 and job.stats["suricata"]["eve_sha256"]
    assert job.stats["suricata"]["rule_files"][0] == "tracehound.rules"
    assert isinstance(job.stats["graph"], list) and job.stats["graph"]
    # the on-commit hook ran detections (eager Celery in tests)
    assert Detection.objects.filter(evidence=evidence, rule_id="suricata").exists()


def test_suricata_failure_is_not_fatal(evidence, fake_tools, monkeypatch):
    from apps.analysis import tools

    def broken(*a, **k):
        raise tools.ToolError("suricata exited with 1")

    monkeypatch.setattr(tools, "suricata", broken)
    job = services.queue_analysis(evidence)
    assert pipeline.run_job(job.pk) == "succeeded"
    job.refresh_from_db()
    assert job.stats["suricata"] == {"error": "suricata exited with 1"}
