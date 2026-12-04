"""End-to-end over the real tools, in the analysis image: ``make test-analysis``.

The lab generator knows exactly what it put on the wire (GROUND_TRUTH), so these tests
check that Zeek's view, after our loaders, matches what really happened.
"""

import pytest
from django.db.models import Count

from apps.analysis import pipeline, services, tools
from apps.analysis.lab.generator import GROUND_TRUTH, generate
from apps.telemetry.models import Connection, DnsEvent, ExtractedFile, HttpEvent, TlsEvent

from .conftest import upload

pytestmark = [pytest.mark.tools, pytest.mark.django_db]


@pytest.fixture(scope="module")
def lab_pcap(tmp_path_factory):
    path = tmp_path_factory.mktemp("lab") / "lab.pcap"
    generate(path)
    return path.read_bytes()


@pytest.fixture
def analysed(lab_pcap, client_for, analyst):
    client = client_for(analyst)
    case = client.post("/api/investigations/", {"title": "Lab"}, format="json").json()
    res = upload(client, case["id"], lab_pcap, filename="lab.pcap")
    assert res.status_code == 201, res.content
    from apps.evidence.models import Evidence

    ev = Evidence.objects.get(pk=res.json()["id"])
    job = services.queue_analysis(ev)
    assert pipeline.run_job(job.pk) == "succeeded", job.__class__.objects.get(pk=job.pk).error
    job.refresh_from_db()
    return ev, job


def test_capture_metadata_and_tool_versions(analysed):
    _, job = analysed
    assert job.stats["capture"]["packets"] > 10000
    assert job.stats["capture"]["first_packet_epoch"] < job.stats["capture"]["last_packet_epoch"]
    assert "zeek" in job.stats["tools"] and "tshark" in job.stats["tools"]
    assert set(job.stats["log_sha256"]) >= {"conn.log", "dns.log", "http.log", "ssl.log", "files.log"}


def test_beacon_ground_truth(analysed):
    ev, _ = analysed
    gt = GROUND_TRUTH["beacon"]
    posts = HttpEvent.objects.filter(evidence=ev, src_ip=gt["src"], dst_ip=gt["dst"], uri="/gate.php")
    assert posts.count() == 45
    assert set(posts.values_list("method", flat=True)) == {"POST"}


def test_dns_tunnel_and_dga_ground_truth(analysed):
    ev, _ = analysed
    tunnel = DnsEvent.objects.filter(evidence=ev, src_ip=GROUND_TRUTH["dns_tunnel"]["src"], qtype_name="TXT",
                                     query__endswith=GROUND_TRUTH["dns_tunnel"]["domain"])
    assert tunnel.count() == 250
    nx = DnsEvent.objects.filter(evidence=ev, src_ip=GROUND_TRUTH["dga"]["src"], rcode_name="NXDOMAIN")
    assert nx.count() == 80


def test_scan_exfil_and_long_connection_ground_truth(analysed):
    ev, _ = analysed
    scan = Connection.objects.filter(evidence=ev, src_ip=GROUND_TRUTH["port_scan"]["src"],
                                     dst_ip=GROUND_TRUTH["port_scan"]["dst"])
    assert scan.values("dst_port").distinct().count() == 300
    states = dict(scan.values_list("conn_state").annotate(n=Count("id")))
    assert states.get("REJ", 0) >= 290

    gt = GROUND_TRUTH["exfil"]
    exfil = Connection.objects.get(evidence=ev, src_ip=gt["src"], dst_ip=gt["dst"])
    assert exfil.orig_bytes > 12 * 1024 * 1024

    ssh = Connection.objects.get(evidence=ev, src_ip=GROUND_TRUTH["long_connection"]["src"],
                                 dst_ip=GROUND_TRUTH["long_connection"]["dst"], dst_port=22)
    assert ssh.duration > 2 * 3600


def test_tls_and_executable_ground_truth(analysed):
    ev, _ = analysed
    c2 = TlsEvent.objects.filter(evidence=ev, dst_ip=GROUND_TRUTH["self_signed_tls"]["dst"])
    assert c2.count() == 6 and all(t.self_signed for t in c2)
    assert all(t.server_name == GROUND_TRUTH["self_signed_tls"]["sni"] for t in c2)
    assert c2.first().not_valid_after < c2.first().ts  # expired at the time of capture

    exe = ExtractedFile.objects.get(evidence=ev, mime_type="application/x-dosexec")
    # src/dst are the connection's originator/responder: the workstation fetched it from the server.
    assert exe.src_ip == GROUND_TRUTH["exe_download"]["src"] and exe.dst_ip == GROUND_TRUTH["exe_download"]["dst"]
    assert exe.extracted_path and exe.sha256


def test_versions_reports_all_three_tools():
    found = tools.versions()
    assert {"zeek", "tshark", "suricata"} <= set(found)
