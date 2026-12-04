"""Detection ground truth over the real lab capture, in the analysis image: ``make test-analysis``.

Every scenario the lab generator plants must produce exactly the right detection, and the
benign baseline traffic must produce none.
"""

import pytest

from apps.analysis import packets, pipeline, services
from apps.analysis.lab.generator import GROUND_TRUTH, generate
from apps.analysis.models import PacketView
from apps.detections.models import Detection
from apps.telemetry.models import Connection, SensorAlert

from .conftest import upload

pytestmark = [pytest.mark.tools, pytest.mark.django_db]


@pytest.fixture(scope="module")
def lab_pcap(tmp_path_factory):
    path = tmp_path_factory.mktemp("lab") / "lab.pcap"
    generate(path)
    return path.read_bytes()


@pytest.fixture
def detected(lab_pcap, client_for, analyst, django_capture_on_commit_callbacks):
    client = client_for(analyst)
    case = client.post("/api/investigations/", {"title": "Lab"}, format="json").json()
    res = upload(client, case["id"], lab_pcap, filename="lab.pcap")
    from apps.evidence.models import Evidence

    ev = Evidence.objects.get(pk=res.json()["id"])
    job = services.queue_analysis(ev)
    with django_capture_on_commit_callbacks(execute=True):
        assert pipeline.run_job(job.pk) == "succeeded"
    return ev, _by_rule(ev)


def _by_rule(ev):
    out = {}
    for d in Detection.objects.filter(evidence=ev):
        out.setdefault(d.rule_id, []).append(d)
    return out


def test_behavioural_detections_match_ground_truth(detected):
    _, by = detected
    gt = GROUND_TRUTH
    (beacon,) = by["beaconing"]
    assert (beacon.src_ip, beacon.dst_ip) == (gt["beacon"]["src"], gt["beacon"]["dst"])
    assert 58 < beacon.metrics["interval_s"] < 62 and beacon.entities["domain"] == gt["beacon"]["domain"]
    (scan,) = by["port_scan"]
    assert scan.src_ip == gt["port_scan"]["src"] and scan.dst_ip == gt["port_scan"]["dst"]
    assert scan.metrics["failed"] >= 290
    (tunnel,) = by["dns_tunnel"]
    assert tunnel.src_ip == gt["dns_tunnel"]["src"] and tunnel.metrics["unique_subdomains"] == 250
    (dga,) = by["dga"]
    assert dga.src_ip == gt["dga"]["src"] and dga.metrics["nxdomain"] == 80
    (exfil,) = by["data_exfiltration"]
    assert (exfil.src_ip, exfil.dst_ip) == (gt["exfil"]["src"], gt["exfil"]["dst"])
    assert exfil.metrics["bytes_out"] > 12 * 1024 * 1024
    (ssh,) = by["long_connection"]
    assert ssh.dst_ip == gt["long_connection"]["dst"] and ssh.metrics["longest_s"] > 7200
    (brute,) = by["brute_force"]
    assert (brute.src_ip, brute.dst_ip) == (gt["brute_force"]["src"], gt["brute_force"]["dst"])
    (cert,) = by["suspicious_tls"]
    assert cert.dst_ip == gt["self_signed_tls"]["dst"] and cert.event_count == 6
    (exe,) = by["executable_download"]
    assert exe.src_ip == gt["exe_download"]["src"] and exe.severity == "high"


def test_no_detections_on_baseline_hosts(detected):
    ev, _ = detected
    for host in ("192.0.2.80", "192.0.2.81", "192.0.2.44"):  # legitimate sites in the baseline
        assert not Detection.objects.filter(evidence=ev, dst_ip=host).exists(), host


def test_suricata_bundled_rules_fire_and_link_to_zeek(detected):
    ev, by = detected
    sids = set(SensorAlert.objects.filter(evidence=ev).values_list("signature_id", flat=True))
    assert sids == set(range(9100001, 9100009))
    assert SensorAlert.objects.filter(evidence=ev).exclude(uid="").count() >= 50
    assert len(by["suricata"]) >= 8


def test_tshark_packets_stream_and_frame(detected, analyst):
    ev, by = detected
    beacon = by["beaconing"][0]
    conn = Connection.objects.get(evidence=ev, uid=beacon.uids[0])
    results = {}
    for kind in ("packets", "stream"):
        pv, _ = packets.queue_packet_view(ev, conn, kind, None, actor=analyst)
        assert packets.run(pv.pk) == "succeeded", PacketView.objects.get(pk=pv.pk).error
        results[kind] = PacketView.objects.get(pk=pv.pk).result
    assert results["packets"]["total"] == 10 and results["packets"]["packets"][0]["flags"] == "S"
    client = bytes.fromhex(results["stream"]["segments"][0]["hex"])
    assert client.startswith(b"POST /gate.php HTTP/1.1")
    assert results["stream"]["segments"][1]["node"] == 1
    frame = results["packets"]["packets"][3]["frame"]
    pv, _ = packets.queue_packet_view(ev, conn, "frame", frame, actor=analyst)
    assert packets.run(pv.pk) == "succeeded"
    detail = PacketView.objects.get(pk=pv.pk).result
    assert "Hypertext Transfer Protocol" in detail["detail"] and detail["hex"]
