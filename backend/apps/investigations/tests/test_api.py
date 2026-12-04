import re

import pytest
from django.urls import reverse

from apps.audit.models import AuditEvent
from apps.audit.services import verify_chain
from apps.investigations.models import Investigation

pytestmark = pytest.mark.django_db

LIST = "/api/investigations/"


def detail(inv_id, suffix=""):
    return f"/api/investigations/{inv_id}/{suffix}"


@pytest.fixture
def case(client_for, analyst):
    res = client_for(analyst).post(LIST, {"title": "Beaconing from 10.0.4.17", "priority": "high"}, format="json")
    assert res.status_code == 201, res.content
    return res.json()


def test_create_assigns_case_number_lead_and_audit(case, analyst):
    assert re.fullmatch(r"INV-\d{4}-\d{5}", case["case_number"])
    assert case["status"] == "open"
    assert case["lead"]["username"] == "analyst1"
    assert case["permissions"] == {"can_edit": True, "can_manage_members": True}
    event = AuditEvent.objects.get(action="investigation.created")
    assert str(event.investigation_id) == case["id"]


def test_case_numbers_are_unique_and_increasing(client_for, analyst):
    client = client_for(analyst)
    numbers = [client.post(LIST, {"title": f"Case {i}"}, format="json").json()["case_number"] for i in range(3)]
    assert len(set(numbers)) == 3 and numbers == sorted(numbers)


def test_viewer_cannot_create(client_for, viewer):
    res = client_for(viewer).post(LIST, {"title": "nope"}, format="json")
    assert res.status_code == 403


def test_viewer_cannot_be_case_lead(client_for, analyst, viewer):
    res = client_for(analyst).post(LIST, {"title": "x", "lead": viewer.id}, format="json")
    assert res.status_code == 400


def test_visibility_is_limited_to_participants(case, client_for, other_analyst, admin_user):
    assert client_for(other_analyst).get(LIST).json()["count"] == 0
    assert client_for(other_analyst).get(detail(case["id"])).status_code == 404
    assert client_for(admin_user).get(detail(case["id"])).status_code == 200


def test_member_gains_access_and_viewer_member_is_read_only(case, client_for, analyst, viewer):
    owner = client_for(analyst)
    assert owner.post(detail(case["id"], "members/"), {"user": viewer.id}, format="json").status_code == 201
    v = client_for(viewer)
    res = v.get(detail(case["id"]))
    assert res.status_code == 200
    assert res.json()["permissions"]["can_edit"] is False
    assert v.patch(detail(case["id"]), {"title": "hijack"}, format="json").status_code == 403
    assert v.post(detail(case["id"], "transition/"), {"to_status": "investigating"}, format="json").status_code == 403


def test_only_lead_manages_members(case, client_for, analyst, other_analyst, viewer):
    client_for(analyst).post(detail(case["id"], "members/"), {"user": other_analyst.id}, format="json")
    res = client_for(other_analyst).post(detail(case["id"], "members/"), {"user": viewer.id}, format="json")
    assert res.status_code == 403


def test_cannot_remove_case_lead(case, client_for, analyst):
    res = client_for(analyst).delete(detail(case["id"], f"members/{analyst.id}/"))
    assert res.status_code == 400


def test_status_lifecycle_records_history_and_audit(case, client_for, analyst, lead_user):
    client = client_for(analyst)
    steps = [("investigating", ""), ("contained", ""), ("resolved", ""), ("closed", "Host reimaged, creds rotated")]
    for to_status, reason in steps:
        res = client.post(detail(case["id"], "transition/"), {"to_status": to_status, "reason": reason}, format="json")
        assert res.status_code == 200, res.content
    body = res.json()
    assert body["status"] == "closed" and body["closed_at"] is not None

    history = client.get(detail(case["id"], "transitions/")).json()
    assert [h["to_status"] for h in history] == ["investigating", "contained", "resolved", "closed"]
    assert history[-1]["reason"] == "Host reimaged, creds rotated"

    # An analyst cannot reopen; a lead-role member can.
    reopen = {"to_status": "investigating", "reason": "new IOC"}
    res = client.post(detail(case["id"], "transition/"), reopen, format="json")
    assert res.status_code == 400
    client.post(detail(case["id"], "members/"), {"user": lead_user.id}, format="json")
    res = client_for(lead_user).post(detail(case["id"], "transition/"), reopen, format="json")
    assert res.status_code == 200 and res.json()["closed_at"] is None

    assert AuditEvent.objects.filter(action="investigation.status_changed").count() == 5
    assert verify_chain().valid


def test_invalid_transition_returns_readable_error(case, client_for, analyst):
    res = client_for(analyst).post(detail(case["id"], "transition/"), {"to_status": "resolved"}, format="json")
    assert res.status_code == 400
    assert "Cannot move from 'open' to 'resolved'" in str(res.json())


def test_update_records_diff(case, client_for, analyst):
    res = client_for(analyst).patch(detail(case["id"]), {"priority": "critical", "title": "Renamed"}, format="json")
    assert res.status_code == 200
    event = AuditEvent.objects.get(action="investigation.updated")
    assert event.details["changes"] == {
        "priority": ["high", "critical"],
        "title": ["Beaconing from 10.0.4.17", "Renamed"],
    }


def test_investigations_cannot_be_deleted(case, client_for, admin_user):
    assert client_for(admin_user).delete(detail(case["id"])).status_code == 405
    assert Investigation.objects.count() == 1


def test_list_filters_and_search(client_for, analyst):
    client = client_for(analyst)
    client.post(LIST, {"title": "DNS tunnelling suspected", "priority": "critical"}, format="json")
    client.post(LIST, {"title": "Port scan from guest Wi-Fi", "priority": "low"}, format="json")
    assert client.get(LIST, {"priority": "critical"}).json()["count"] == 1
    assert client.get(LIST, {"search": "port scan"}).json()["results"][0]["title"].startswith("Port scan")


def test_dashboard_summary_counts_visible_cases_only(case, client_for, analyst, other_analyst):
    mine = client_for(analyst).get(reverse("dashboard-summary")).json()
    assert mine["investigations"]["active"] == 1
    assert mine["investigations"]["active_by_priority"] == {"high": 1}
    assert mine["recent_activity"][0]["case_number"] == case["case_number"]
    theirs = client_for(other_analyst).get(reverse("dashboard-summary")).json()
    assert theirs["investigations"]["total"] == 0 and theirs["recent_activity"] == []


def test_dashboard_summary_counts_each_case_once(case, client_for, analyst, viewer, other_analyst):
    from apps.investigations.models import InvestigationMember

    for u in (viewer, other_analyst):
        InvestigationMember.objects.create(investigation_id=case["id"], user=u, added_by=analyst)
    for who in (analyst, viewer):
        inv = client_for(who).get(reverse("dashboard-summary")).json()["investigations"]
        assert inv["total"] == 1 and inv["active"] == 1 and inv["active_by_priority"] == {"high": 1}
