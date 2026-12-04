import json

import pytest

from apps.audit.models import AuditEvent
from apps.detections import engine
from apps.detections.models import Detection
from apps.detections.tests import factories as f
from apps.investigations import services as inv_services
from apps.reports import builder

pytestmark = pytest.mark.django_db


@pytest.fixture
def case(analyst, lead_user):
    inv = inv_services.create_investigation(actor=lead_user, title="Lab case", lead=lead_user)
    inv_services.add_member(inv, actor=lead_user, user=analyst)
    ev = f.make_evidence(inv, lead_user, name="span.pcap")
    for i in range(5):
        f.alert(ev, "10.20.0.23", "203.0.113.50", t=i)
    for port in range(1, 121):
        f.conn(ev, "10.20.0.66", "10.20.0.10", port, state="REJ")
    engine.run_for_evidence(ev)
    inv_services.add_note(inv, actor=analyst, body="Host isolated at 10:42.", pinned=True)
    sig = Detection.objects.get(rule_id="suricata")
    sig.status, sig.verdict_note = "true_positive", "C2 confirmed by stream content"
    sig.save()
    return inv, ev


def test_create_preview_and_export_draft(case, client_for, analyst):
    inv, _ = case
    c = client_for(analyst)
    res = c.post("/api/reports/", {"investigation": str(inv.pk), "title": "Incident report",
                                   "summary": "Workstation beaconed to C2."}, format="json")
    assert res.status_code == 201, res.content
    rid = res.json()["id"]
    snap = c.get(f"/api/reports/{rid}/preview/").json()
    assert [x["title"] for x in snap["findings"]["confirmed"]] == ["TRACEHOUND test"]
    assert [x["rule_id"] for x in snap["findings"]["open"]] == ["port_scan"]
    assert snap["evidence"][0]["sha256"] and snap["evidence"][0]["custody"] == []
    assert snap["notes"][0]["body"] == "Host isolated at 10:42."
    assert snap["attack"][0]["id"] == "T1071.001" and snap["attack"][0]["confirmed"] == 1
    assert snap["integrity"]["sha256"] == builder.digest(snap)
    for fmt, magic in (("pdf", b"%PDF"), ("json", b"{"), ("csv", b"\xef\xbb\xbfcategory")):
        resp = c.get(f"/api/reports/{rid}/export/?type={fmt}")
        assert resp.status_code == 200 and resp.content.startswith(magic), fmt
    assert AuditEvent.objects.filter(action="report.exported").count() == 3


def test_finalize_freezes_snapshot(case, client_for, analyst, lead_user):
    inv, _ = case
    rid = client_for(analyst).post("/api/reports/", {"investigation": str(inv.pk), "title": "R"},
                                   format="json").json()["id"]
    assert client_for(analyst).post(f"/api/reports/{rid}/finalize/").status_code == 403  # lead only
    c = client_for(lead_user)
    assert c.post(f"/api/reports/{rid}/finalize/").status_code == 400  # summary required
    c.patch(f"/api/reports/{rid}/", {"summary": "Confirmed C2.", "options": {"include_dismissed": True}},
            format="json")
    res = c.post(f"/api/reports/{rid}/finalize/")
    assert res.status_code == 200 and res.json()["status"] == "final"
    sha = res.json()["snapshot_sha256"]
    # later changes to the case do not change a final report
    Detection.objects.filter(rule_id="port_scan").update(status="benign", verdict_note="authorised")
    exported = json.loads(c.get(f"/api/reports/{rid}/export/?type=json").content)
    assert exported["integrity"]["sha256"] == sha
    assert [x["rule_id"] for x in exported["findings"]["open"]] == ["port_scan"]
    assert c.patch(f"/api/reports/{rid}/", {"title": "x"}, format="json").status_code == 400
    assert c.get(f"/api/reports/{rid}/export/?type=pdf")["X-Report-SHA256"] == sha


def test_reports_scoped_to_visible_cases(case, client_for, analyst, other_analyst):
    inv, _ = case
    rid = client_for(analyst).post("/api/reports/", {"investigation": str(inv.pk), "title": "R"},
                                   format="json").json()["id"]
    assert client_for(other_analyst).get(f"/api/reports/{rid}/").status_code == 404
    assert client_for(other_analyst).get(f"/api/reports/{rid}/export/?type=pdf").status_code == 404


def test_timeline_lanes(case, client_for, analyst):
    inv, _ = case
    events = client_for(analyst).get(f"/api/investigations/{inv.pk}/timeline/").json()["events"]
    kinds = {e["kind"] for e in events}
    assert {"case", "evidence", "detection", "note"} <= kinds
    assert [e["ts"] for e in events] == sorted(e["ts"] for e in events)
    net = client_for(analyst).get(f"/api/investigations/{inv.pk}/timeline/?lane=network").json()["events"]
    assert {e["lane"] for e in net} == {"network"}


def test_csv_formula_injection_neutralised(case, client_for, analyst):
    inv, _ = case
    Detection.objects.filter(rule_id="suricata").update(verdict_note="=cmd|' /C calc'!A0")
    rid = client_for(analyst).post("/api/reports/", {"investigation": str(inv.pk), "title": "R"},
                                   format="json").json()["id"]
    body = client_for(analyst).get(f"/api/reports/{rid}/export/?type=csv").content.decode("utf-8-sig")
    assert "'=cmd" in body
