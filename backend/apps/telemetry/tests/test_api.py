import pytest

from apps.analysis import pipeline, services
from apps.analysis.tests.conftest import EXE_FUID, case, evidence, fake_tools, fixture_lines  # noqa: F401
from apps.audit.models import AuditEvent

pytestmark = pytest.mark.django_db


@pytest.fixture
def analysed(evidence, fake_tools):  # noqa: F811
    job = services.queue_analysis(evidence)
    pipeline.run_job(job.pk)
    return evidence


def test_connections_are_scoped_to_visible_investigations(analysed, client_for, analyst, other_analyst):
    url = "/api/telemetry/connections/"
    assert client_for(analyst).get(url).json()["count"] == fixture_lines("conn.log")
    assert client_for(other_analyst).get(url).json()["count"] == 0
    assert client_for(None).get(url).status_code == 403


def test_ip_and_cidr_filters(analysed, client_for, analyst):
    client = client_for(analyst)
    url = "/api/telemetry/connections/"
    scan = client.get(url, {"src_ip": "10.20.0.66"}).json()
    assert scan["count"] > 0 and all(r["src_ip"] == "10.20.0.66" for r in scan["results"])
    net = client.get(url, {"ip": "203.0.113.0/24"}).json()
    assert net["count"] > 0
    assert all("203.0.113." in r["src_ip"] + r["dst_ip"] for r in net["results"])
    res = client.get(url, {"ip": "not-an-ip"})
    assert res.status_code == 400 and "not an IP" in res.json()["error"]["message"]


def test_protocol_specific_filters(analysed, client_for, analyst):
    client = client_for(analyst)
    nx = client.get("/api/telemetry/dns/", {"rcode_name": "NXDOMAIN"}).json()
    assert nx["count"] > 0 and all(r["rcode_name"] == "NXDOMAIN" for r in nx["results"])
    gate = client.get("/api/telemetry/http/", {"q": "gate.php"}).json()
    assert gate["count"] > 0 and all("gate.php" in r["uri"] for r in gate["results"])
    ss = client.get("/api/telemetry/tls/", {"self_signed": "true"}).json()
    assert ss["count"] > 0 and {r["dst_ip"] for r in ss["results"]} == {"203.0.113.50"}
    exe = client.get("/api/telemetry/files/", {"hash": "", "extracted": "true"}).json()
    assert [f["fuid"] for f in exe["results"]] == [EXE_FUID] and exe["results"][0]["is_executable"]


def test_summary(analysed, client_for, analyst, other_analyst):
    res = client_for(analyst).get("/api/telemetry/summary/", {"investigation": str(analysed.investigation_id)})
    body = res.json()
    assert body["counts"]["connections"] == fixture_lines("conn.log")
    assert body["top_talkers"] and body["protocols"]
    assert client_for(other_analyst).get("/api/telemetry/summary/",
                                         {"evidence": str(analysed.pk)}).status_code == 404


def test_extracted_file_download_is_an_audited_attachment(analysed, client_for, analyst):
    client = client_for(analyst)
    f = client.get("/api/telemetry/files/", {"extracted": "true"}).json()["results"][0]
    res = client.get(f"/api/telemetry/files/{f['id']}/download/")
    assert res.status_code == 200
    assert res["Content-Type"] == "application/octet-stream"
    assert res["Content-Disposition"].startswith("attachment;")
    assert res["Content-Security-Policy"] == "sandbox"
    assert b"".join(res.streaming_content).startswith(b"MZ")
    assert AuditEvent.objects.filter(action="artifact.exported").exists()
    not_extracted = client.get("/api/telemetry/files/", {"extracted": "false"}).json()["results"][0]
    assert client.get(f"/api/telemetry/files/{not_extracted['id']}/download/").status_code == 404
