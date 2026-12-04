import pytest

from apps.audit.models import AuditEvent
from apps.detections import engine
from apps.detections.models import Detection, RuleConfig
from apps.investigations import services as inv_services
from apps.notifications.models import Notification

from . import factories as f

pytestmark = pytest.mark.django_db


@pytest.fixture
def scanned(analyst):
    inv = f.make_case(analyst)
    ev = f.make_evidence(inv, analyst)
    for port in range(1, 121):
        f.conn(ev, "10.20.0.66", "10.20.0.10", port, t=port * 0.1, state="REJ")
    engine.run_for_evidence(ev)
    return inv, ev


def test_run_records_audit_and_notifies_once(scanned, analyst):
    inv, ev = scanned
    assert Detection.objects.filter(evidence=ev, rule_id="port_scan").count() == 1
    assert AuditEvent.objects.filter(action="detections.run").count() == 1
    # port scan is medium: no high-severity notification
    assert not Notification.objects.filter(kind="detections.new").exists()


def test_rerun_is_idempotent_and_keeps_triage(scanned, client_for, analyst):
    inv, ev = scanned
    det = Detection.objects.get(evidence=ev)
    res = client_for(analyst).patch(f"/api/detections/{det.pk}/", {"status": "true_positive",
                                                                  "verdict_note": "Unauthorised nmap"}, format="json")
    assert res.status_code == 200, res.content
    run = engine.run_for_evidence(ev)
    assert run.created == 0 and run.updated >= 1
    det.refresh_from_db()
    assert det.status == "true_positive" and det.verdict_note == "Unauthorised nmap"


def test_closing_status_requires_note(scanned, client_for, analyst):
    _, ev = scanned
    det = Detection.objects.get(evidence=ev)
    res = client_for(analyst).patch(f"/api/detections/{det.pk}/", {"status": "false_positive"}, format="json")
    assert res.status_code == 400
    assert "note" in res.json()["error"]["message"].lower()


def test_stale_untriaged_detection_removed_on_rerun(scanned):
    _, ev = scanned
    from apps.telemetry.models import Connection

    Connection.objects.filter(evidence=ev).delete()
    run = engine.run_for_evidence(ev)
    assert run.removed == 1 and not Detection.objects.filter(evidence=ev).exists()


def test_visibility_and_viewer_cannot_triage(scanned, client_for, analyst, other_analyst, db):
    from conftest import make_user

    inv, ev = scanned
    det = Detection.objects.get(evidence=ev)
    assert client_for(other_analyst).get(f"/api/detections/{det.pk}/").status_code == 404
    assert client_for(other_analyst).get("/api/detections/").json()["count"] == 0
    viewer = make_user("viewer9", "viewer")
    inv.lead = analyst
    inv.save()
    inv_services.add_member(inv, actor=analyst, user=viewer)
    assert client_for(viewer).get(f"/api/detections/{det.pk}/").status_code == 200
    res = client_for(viewer).patch(f"/api/detections/{det.pk}/", {"status": "investigating"}, format="json")
    assert res.status_code == 403


def test_suppression_hides_and_revoke_restores(scanned, client_for, analyst):
    inv, ev = scanned
    c = client_for(analyst)
    res = c.post("/api/suppressions/", {"investigation": str(inv.pk), "rule_id": "port_scan", "ip": "10.20.0.66",
                                        "reason": "Authorised Nessus scanner"}, format="json")
    assert res.status_code == 201, res.content
    assert res.json()["hidden_detections"] == 1
    assert c.get(f"/api/detections/?investigation={inv.pk}").json()["count"] == 0
    assert c.get(f"/api/detections/?investigation={inv.pk}&suppressed=true").json()["count"] == 1
    # new runs respect it too
    engine.run_for_evidence(ev)
    assert Detection.objects.get(evidence=ev).suppressed
    assert c.delete(f"/api/suppressions/{res.json()['id']}/").status_code == 204
    assert c.get(f"/api/detections/?investigation={inv.pk}").json()["count"] == 1
    assert AuditEvent.objects.filter(action="suppression.revoked").exists()


def test_global_suppression_requires_lead(client_for, analyst, lead_user):
    body = {"ip": "10.20.0.66", "reason": "Scanner"}
    assert client_for(analyst).post("/api/suppressions/", body, format="json").status_code == 403
    assert client_for(lead_user).post("/api/suppressions/", body, format="json").status_code == 201
    too_broad = {"ip": "10.0.0.0/4", "reason": "x"}
    assert client_for(lead_user).post("/api/suppressions/", too_broad, format="json").status_code == 400


def test_rule_tuning_admin_only_and_validated(client_for, analyst, admin_user):
    assert client_for(analyst).patch("/api/detection-rules/port_scan/", {"params": {"min_targets": 50}},
                                     format="json").status_code == 403
    c = client_for(admin_user)
    assert c.patch("/api/detection-rules/port_scan/", {"params": {"min_targets": "lots"}},
                   format="json").status_code == 400
    res = c.patch("/api/detection-rules/port_scan/", {"params": {"min_targets": 50}, "enabled": False}, format="json")
    assert res.status_code == 200
    rule = res.json()
    assert rule["enabled"] is False and {p["name"]: p["value"] for p in rule["params"]}["min_targets"] == 50
    assert RuleConfig.objects.get(rule_id="port_scan").params == {"min_targets": 50}
    rules = {r["id"]: r for r in c.get("/api/detection-rules/").json()}
    assert len(rules) >= 11 and rules["beaconing"]["techniques"][0]["id"] == "T1071.001"


def test_disabled_rule_does_not_run(analyst, admin_user):
    RuleConfig.objects.create(rule_id="port_scan", enabled=False)
    inv = f.make_case(analyst)
    ev = f.make_evidence(inv, analyst)
    for port in range(1, 121):
        f.conn(ev, "10.20.0.66", "10.20.0.10", port, state="REJ")
    run = engine.run_for_evidence(ev)
    assert "port_scan" not in run.rules and not Detection.objects.exists()


def test_high_severity_notifies_team(analyst, lead_user):
    inv = inv_services.create_investigation(actor=analyst, title="x", lead=lead_user)
    ev = f.make_evidence(inv, analyst)
    for i in range(5):
        f.alert(ev, "10.20.0.23", "203.0.113.50", t=i)
    engine.run_for_evidence(ev)
    notes = Notification.objects.filter(kind="detections.new")
    assert {n.recipient for n in notes} == {analyst, lead_user}
    assert notes.first().severity == "high"


def test_summary_and_rerun_endpoint(scanned, client_for, analyst):
    inv, _ = scanned
    c = client_for(analyst)
    s = c.get(f"/api/detections/summary/?investigation={inv.pk}").json()
    assert s["total"] == 1 and s["by_rule"] == {"port_scan": 1}
    res = c.post(f"/api/investigations/{inv.pk}/detections/run/", {}, format="json")
    assert res.status_code == 202 and res.json()["queued"] == 0  # no successful analysis job in this test


def test_broken_rule_does_not_stop_others(scanned, monkeypatch):
    from apps.detections.rules.network import Beaconing

    def boom(self, ctx, p):
        raise RuntimeError("bad")
        yield

    monkeypatch.setattr(Beaconing, "run", boom)
    _, ev = scanned
    run = engine.run_for_evidence(ev)
    assert "error" in run.stats["beaconing"] and run.stats["port_scan"]["findings"] == 1
    assert run.status == "succeeded"


def test_job_creating_posts_are_throttled_but_reads_are_not(scanned, client_for, analyst, monkeypatch):
    from apps.core.throttling import JobCreateThrottle

    rates = {**JobCreateThrottle.THROTTLE_RATES, "detection_runs": "2/min"}
    monkeypatch.setattr(JobCreateThrottle, "THROTTLE_RATES", rates)
    inv, _ = scanned
    c = client_for(analyst)
    url = f"/api/investigations/{inv.pk}/detections/run/"
    codes = [c.post(url, {}, format="json").status_code for _ in range(3)]
    assert codes == [202, 202, 429]
    assert c.get(f"/api/detections/summary/?investigation={inv.pk}").status_code == 200
