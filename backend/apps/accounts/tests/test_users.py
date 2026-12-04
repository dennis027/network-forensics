import pytest
from django.urls import reverse

from apps.accounts.models import User
from apps.audit.models import AuditEvent

pytestmark = pytest.mark.django_db


def test_only_admin_manages_users(client_for, analyst, admin_user):
    assert client_for(analyst).get(reverse("user-admin-list")).status_code == 403
    assert client_for(admin_user).get(reverse("user-admin-list")).status_code == 200


def test_admin_creates_user_with_validated_password(client_for, admin_user):
    client = client_for(admin_user)
    weak = client.post(reverse("user-admin-list"),
                       {"username": "new", "email": "n@example.test", "role": "viewer", "password": "short"},
                       format="json")
    assert weak.status_code == 400
    ok = client.post(reverse("user-admin-list"),
                     {"username": "new", "email": "n@example.test", "role": "viewer",
                      "password": "A-much-longer-passphrase-1"}, format="json")
    assert ok.status_code == 201
    assert "password" not in ok.json()
    assert User.objects.get(username="new").check_password("A-much-longer-passphrase-1")
    assert AuditEvent.objects.filter(action="user.created").exists()


def test_user_cannot_be_deleted_only_deactivated(client_for, admin_user, analyst):
    client = client_for(admin_user)
    url = reverse("user-admin-detail", args=[analyst.id])
    assert client.delete(url).status_code == 405
    res = client.patch(url, {"is_active": False}, format="json")
    assert res.status_code == 200
    event = AuditEvent.objects.get(action="user.updated")
    assert event.details["changes"] == {"is_active": [True, False]}


def test_directory_lists_active_users_without_emails(client_for, analyst, viewer):
    viewer.is_active = False
    viewer.save()
    res = client_for(analyst).get(reverse("user-directory-list"))
    assert res.status_code == 200
    names = [u["username"] for u in res.json()]
    assert names == ["analyst1"]
    assert "email" not in res.json()[0]
