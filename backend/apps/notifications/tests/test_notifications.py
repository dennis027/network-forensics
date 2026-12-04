import pytest

from apps.notifications.models import Notification
from apps.notifications.services import notify, notify_investigation

pytestmark = pytest.mark.django_db


@pytest.fixture
def case(client_for, analyst):
    return client_for(analyst).post("/api/investigations/", {"title": "C2 beacon"}, format="json").json()


def test_added_member_is_notified_but_not_the_actor(case, client_for, analyst, other_analyst):
    client_for(analyst).post(f"/api/investigations/{case['id']}/members/", {"user": other_analyst.id}, format="json")
    mine = client_for(other_analyst).get("/api/notifications/").json()["results"]
    assert len(mine) == 1 and mine[0]["kind"] == "investigation.member_added"
    assert mine[0]["case_number"] == case["case_number"] and mine[0]["link"] == f"/investigations/{case['id']}"
    assert not Notification.objects.filter(recipient=analyst).exists()


def test_status_change_notifies_team_and_escalation_is_high(case, client_for, analyst, other_analyst):
    client = client_for(analyst)
    client.post(f"/api/investigations/{case['id']}/members/", {"user": other_analyst.id}, format="json")
    client.post(f"/api/investigations/{case['id']}/transition/", {"to_status": "escalated", "reason": "C2 confirmed"},
                format="json")
    note = Notification.objects.get(recipient=other_analyst, kind="investigation.status_changed")
    assert note.severity == "high" and "C2 confirmed" in note.body
    assert not Notification.objects.filter(recipient=analyst, kind="investigation.status_changed").exists()


def test_read_flow_and_unread_count(case, client_for, analyst, other_analyst):
    client_for(analyst).post(f"/api/investigations/{case['id']}/members/", {"user": other_analyst.id}, format="json")
    client = client_for(other_analyst)
    assert client.get("/api/notifications/unread-count/").json() == {"unread": 1}
    note_id = client.get("/api/notifications/?unread=true").json()["results"][0]["id"]
    assert client.post(f"/api/notifications/{note_id}/read/").json()["read_at"] is not None
    assert client.get("/api/notifications/unread-count/").json() == {"unread": 0}
    assert client.get("/api/notifications/?unread=true").json()["count"] == 0


def test_notifications_are_private(case, client_for, analyst, other_analyst):
    client_for(analyst).post(f"/api/investigations/{case['id']}/members/", {"user": other_analyst.id}, format="json")
    note = Notification.objects.get(recipient=other_analyst)
    assert client_for(analyst).post(f"/api/notifications/{note.id}/read/").status_code == 404
    assert client_for(analyst).post("/api/notifications/read-all/").json() == {"marked_read": 0}


def test_service_dedupes_and_skips_inactive_and_excluded(analyst, other_analyst, viewer):
    viewer.is_active = False
    viewer.save()
    created = notify([analyst, analyst, other_analyst, viewer, None], kind="x", title="t" * 500, exclude=other_analyst)
    assert [n.recipient for n in created] == [analyst]
    assert len(created[0].title) == 200
    assert notify([], kind="x", title="none") == []


def test_notify_investigation_reaches_all_participants(case, client_for, analyst, other_analyst):
    from apps.investigations.models import Investigation

    client_for(analyst).post(f"/api/investigations/{case['id']}/members/", {"user": other_analyst.id}, format="json")
    Notification.objects.all().delete()
    created = notify_investigation(Investigation.objects.get(pk=case["id"]), kind="detection.created",
                                   title="3 high detections", severity="high")
    assert {n.recipient for n in created} == {analyst, other_analyst}
