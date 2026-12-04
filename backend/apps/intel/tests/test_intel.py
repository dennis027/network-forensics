import pytest

from apps.audit.models import AuditEvent
from apps.detections.models import Detection
from apps.detections.tests import factories as f
from apps.intel import enrichment
from apps.intel.models import Enrichment, Indicator, Sighting
from apps.intel.parsing import InvalidIndicator, normalise, parse_lines


@pytest.mark.parametrize("raw,expected", [
    ("203.0.113.50", ("ip", "203.0.113.50")),
    ("203.0.113[.]50", ("ip", "203.0.113.50")),
    ("2001:DB8::1", ("ip", "2001:db8::1")),
    ("198.51.100.0/24", ("cidr", "198.51.100.0/24")),
    ("Evil.Example[.]NET.", ("domain", "evil.example.net")),
    ("*.evil.example", ("domain", "evil.example")),
    ("hxxps://Evil.example/Gate.php?x=1", ("url", "https://evil.example/Gate.php?x=1")),
    ("D41D8CD98F00B204E9800998ECF8427E", ("md5", "d41d8cd98f00b204e9800998ecf8427e")),
    ("a" * 64, ("sha256", "a" * 64)),
])
def test_normalise(raw, expected):
    assert normalise(raw) == expected


@pytest.mark.parametrize("raw", ["", "not an ioc", "10.0.0.0/2", "http://", "999.1.1.1"])
def test_normalise_rejects(raw):
    with pytest.raises(InvalidIndicator):
        normalise(raw)


def test_parse_lines_dedupes_and_reports_errors():
    parsed, errors = parse_lines("# feed\n1.2.3.4,bad host\n1.2.3[.]4\nnonsense\nevil.example\n")
    assert parsed == [("ip", "1.2.3.4", "bad host"), ("domain", "evil.example", "")]
    assert len(errors) == 1 and "line 4" in errors[0]


@pytest.fixture
def lab(analyst):
    inv = f.make_case(analyst)
    ev = f.make_evidence(inv, analyst)
    from apps.analysis.models import AnalysisJob

    AnalysisJob.objects.create(evidence=ev, pipeline_version="test", status="succeeded")
    for i in range(3):
        f.conn(ev, "10.20.0.23", "203.0.113.50", 80, t=i * 60)
    f.dns(ev, "10.20.0.23", "cdn-update-check.example.net", answers=["203.0.113.50"])
    f.http(ev, "10.20.0.23", "203.0.113.50", host="cdn-update-check.example.net", uri="/gate.php", method="POST")
    f.exe(ev, "10.20.0.15", "198.51.100.23", sha256="b" * 64)
    return inv, ev


@pytest.mark.django_db
def test_adding_indicator_retro_hunts_and_creates_detection(lab, client_for, analyst):
    inv, ev = lab
    c = client_for(analyst)
    res = c.post("/api/intel/indicators/", {"value": "example.net", "investigation": str(inv.pk),
                                            "severity": "critical", "source": "vendor"}, format="json")
    assert res.status_code == 201, res.content
    det = Detection.objects.get(evidence=ev, rule_id="ioc_match")
    assert det.severity == "critical" and det.source == "intel"
    assert det.entities["fields"] == ["dns.query", "http.host"]
    assert "10.20.0.23" in det.entities["hosts"]
    assert Sighting.objects.filter(indicator_id=res.json()["id"]).count() == 2
    listed = c.get("/api/intel/indicators/?seen=true").json()["results"]
    assert listed[0]["sightings"] == 2 and listed[0]["last_seen"]


@pytest.mark.django_db
def test_ip_cidr_url_and_hash_matching(lab, client_for, analyst, lead_user):
    inv, ev = lab
    c = client_for(lead_user)  # global library needs a lead
    text = "203.0.113.50\n198.51.100.0/24\nhttp://cdn-update-check.example.net/gate.php\n" + "b" * 64
    res = c.post("/api/intel/indicators/import/", {"text": text, "source": "feed"}, format="json")
    assert res.json() == {"created": 4, "duplicates": 0, "errors": []}
    fields = {d.entities["indicator_type"]: d.entities["fields"]
              for d in Detection.objects.filter(evidence=ev, rule_id="ioc_match")}
    assert fields["ip"] == ["conn.dst_ip", "dns.answer"]
    assert "cidr" not in fields  # the exe server (198.51.100.23) only appears in files.log, never in conn
    assert fields["url"] == ["http.url"]
    assert fields["sha256"] == ["file.sha256"]
    # re-import is idempotent
    assert c.post("/api/intel/indicators/import/", {"text": text}, format="json").json()["duplicates"] == 4


@pytest.mark.django_db
def test_scope_rules(lab, client_for, analyst, other_analyst):
    inv, _ = lab
    assert client_for(analyst).post("/api/intel/indicators/", {"value": "1.2.3.4"},
                                    format="json").status_code == 403  # global needs lead
    assert client_for(other_analyst).post("/api/intel/indicators/", {"value": "1.2.3.4",
                                          "investigation": str(inv.pk)}, format="json").status_code == 404
    client_for(analyst).post("/api/intel/indicators/", {"value": "1.2.3.4", "investigation": str(inv.pk)},
                             format="json")
    assert client_for(other_analyst).get("/api/intel/indicators/").json()["count"] == 0


@pytest.mark.django_db
def test_deactivating_indicator_removes_open_detection(lab, client_for, analyst):
    inv, ev = lab
    c = client_for(analyst)
    ind = c.post("/api/intel/indicators/", {"value": "203.0.113.50", "investigation": str(inv.pk)},
                 format="json").json()
    assert Detection.objects.filter(rule_id="ioc_match").count() == 1
    c.patch(f"/api/intel/indicators/{ind['id']}/", {"active": False}, format="json")
    assert Detection.objects.filter(rule_id="ioc_match").count() == 0
    assert AuditEvent.objects.filter(action="indicator.updated").exists()


@pytest.mark.django_db
def test_export_csv_neutralises_formulas(lab, client_for, analyst):
    inv, _ = lab
    c = client_for(analyst)
    c.post("/api/intel/indicators/", {"value": "1.2.3.4", "investigation": str(inv.pk),
                                      "description": "=HYPERLINK(\"x\")"}, format="json")
    body = c.get("/api/intel/indicators/export/").content.decode()
    assert "'=HYPERLINK" in body


@pytest.mark.django_db
def test_enrichment_guards(client_for, analyst, settings):
    c = client_for(analyst)
    settings.ABUSEIPDB_API_KEY = ""
    assert c.post("/api/intel/enrich/", {"value": "8.8.8.8"}, format="json").status_code == 400
    settings.ABUSEIPDB_API_KEY = "k"
    res = c.post("/api/intel/enrich/", {"value": "10.20.0.23"}, format="json")
    assert res.status_code == 400 and "never sent" in res.json()["error"]["message"]
    assert c.post("/api/intel/enrich/", {"value": "203.0.113.50"}, format="json").status_code == 400  # TEST-NET


@pytest.mark.django_db
def test_enrichment_fetches_once_and_caches(client_for, analyst, settings, monkeypatch):
    settings.ABUSEIPDB_API_KEY = "k"
    calls = []

    def fake(ip):
        calls.append(ip)
        return {"score": 97, "country": "NL"}, {"abuseConfidenceScore": 97}

    monkeypatch.setattr(enrichment, "fetch_abuseipdb", fake)
    c = client_for(analyst)
    first = c.post("/api/intel/enrich/", {"value": "8.8.4.4"}, format="json")
    assert first.status_code in (200, 202)  # eager Celery in tests answers at once
    row = c.get(f"/api/intel/enrichments/{first.json()['id']}/").json()
    assert row["status"] == "ok" and row["summary"]["score"] == 97
    again = c.post("/api/intel/enrich/", {"value": "8.8.4.4"}, format="json")
    assert again.status_code == 200 and calls == ["8.8.4.4"]
    assert Enrichment.objects.count() == 1


@pytest.mark.django_db
def test_enrichment_budget(settings):
    settings.ABUSEIPDB_API_KEY = "k"
    settings.ABUSEIPDB_DAILY_LIMIT = 1
    assert enrichment._budget_ok() is True
    assert enrichment._budget_ok() is False


@pytest.mark.django_db
def test_viewer_cannot_enrich(client_for, settings):
    from conftest import make_user

    settings.ABUSEIPDB_API_KEY = "k"
    viewer = make_user("v1", "viewer")
    assert client_for(viewer).post("/api/intel/enrich/", {"value": "8.8.8.8"}, format="json").status_code == 403


def test_indicator_model_str():
    assert str(Indicator(type="ip", value="1.2.3.4")) == "ip:1.2.3.4"
