import os
import time

import pytest

from apps.audit.models import AuditEvent
from apps.evidence.models import CustodyEvent, Evidence
from apps.evidence.tests.test_evidence import make_pcap
from apps.investigations.models import Investigation
from apps.sensor.models import IngestedFile
from apps.sensor.services import SensorNotConfigured, candidate_files, scan

pytestmark = pytest.mark.django_db


@pytest.fixture
def ingest(tmp_path, settings, client_for, lead_user):
    case = client_for(lead_user).post("/api/investigations/", {"title": "Live capture"}, format="json").json()
    settings.SENSOR_INVESTIGATION = case["case_number"]
    settings.SENSOR_INTERFACE = "eth1"
    settings.SENSOR_MIN_FILE_AGE = 0
    d = tmp_path / "ingest"
    d.mkdir()
    return d


def write(d, name, data, age):
    path = d / name
    path.write_bytes(data)
    t = time.time() - age
    os.utime(path, (t, t))
    return path


def test_finished_files_become_evidence_newest_is_left_alone(ingest):
    write(ingest, "cap-0001.pcap", make_pcap(b"a" * 100), age=600)
    write(ingest, "cap-0002.pcap", make_pcap(b"b" * 100), age=300)
    write(ingest, "cap-0003.pcap", make_pcap(b"c" * 100), age=1)  # still being written
    results = scan(ingest)
    assert [(r.name, r.status) for r in results] == [("cap-0001.pcap", "ingested"), ("cap-0002.pcap", "ingested")]

    ev = Evidence.objects.get(display_name="cap-0001.pcap")
    assert ev.investigation.case_number == Investigation.objects.get().case_number
    assert ev.uploaded_by.username == "sensor" and not ev.uploaded_by.has_usable_password()
    assert ev.source == "Live capture sensor (eth1)" and ev.acquired_at is not None
    assert CustodyEvent.objects.filter(evidence=ev, action="acquired").exists()
    assert AuditEvent.objects.filter(action="evidence.uploaded", actor_username="sensor").count() == 2

    assert scan(ingest) == []  # idempotent


def test_rewritten_ring_slot_is_ingested_again_and_header_only_files_rejected(ingest):
    write(ingest, "cap-0001.pcap", make_pcap(b"a" * 100), age=900)
    write(ingest, "cap-0002.pcap", make_pcap()[:24], age=600)  # header only: no packets
    write(ingest, "cap-0009.pcap", make_pcap(b"z"), age=0)
    scan(ingest)
    assert IngestedFile.objects.get(name="cap-0002.pcap").status == "rejected"
    write(ingest, "cap-0001.pcap", make_pcap(b"new data" * 50), age=300)  # ring wrapped
    assert [r.status for r in scan(ingest)] == ["ingested"]
    assert Evidence.objects.filter(display_name="cap-0001.pcap").count() == 2


def test_identical_content_is_recorded_as_duplicate(ingest):
    write(ingest, "a.pcap", make_pcap(b"same" * 10), age=600)
    write(ingest, "b.pcap", make_pcap(b"same" * 10), age=500)
    write(ingest, "c.pcap", make_pcap(b"x"), age=0)
    assert [r.status for r in scan(ingest)] == ["ingested", "duplicate"]


def test_non_capture_files_ignored_and_min_age_respected(ingest, settings):
    write(ingest, "notes.txt", b"hello", age=600)
    write(ingest, ".partial.pcap", make_pcap(), age=600)
    write(ingest, "x.pcap", make_pcap(), age=10)
    write(ingest, "y.pcap", make_pcap(b"y"), age=0)
    assert [p.name for p in candidate_files(ingest, min_age=30)] == []
    assert [p.name for p in candidate_files(ingest, min_age=5)] == ["x.pcap"]


def test_unconfigured_sensor_fails_clearly(ingest, settings):
    settings.SENSOR_INVESTIGATION = ""
    with pytest.raises(SensorNotConfigured):
        scan(ingest)
    settings.SENSOR_INVESTIGATION = "INV-1999-00001"
    with pytest.raises(SensorNotConfigured, match="does not exist"):
        scan(ingest)
