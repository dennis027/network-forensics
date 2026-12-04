import pytest
from django.urls import reverse

from apps.audit.models import AuditEvent
from conftest import PASSWORD

pytestmark = pytest.mark.django_db


def test_login_success_sets_session_and_audits(client_for, analyst):
    client = client_for()
    res = client.post(reverse("auth-login"), {"username": "analyst1", "password": PASSWORD}, format="json")
    assert res.status_code == 200
    assert res.json()["username"] == "analyst1"
    assert res.json()["permissions"]["can_create_investigations"] is True
    assert client.get(reverse("auth-me")).status_code == 200
    assert AuditEvent.objects.filter(action="auth.login", actor=analyst).exists()


def test_login_failure_is_generic_and_audited(client_for, analyst):
    res = client_for().post(reverse("auth-login"), {"username": "analyst1", "password": "wrong"}, format="json")
    assert res.status_code == 401
    assert res.json()["error"]["code"] == "invalid_credentials"
    event = AuditEvent.objects.get(action="auth.login_failed")
    assert event.details == {"username": "analyst1"}
    assert event.actor is None


def test_inactive_user_cannot_log_in(client_for, analyst):
    analyst.is_active = False
    analyst.save()
    res = client_for().post(reverse("auth-login"), {"username": "analyst1", "password": PASSWORD}, format="json")
    assert res.status_code == 401


def test_login_requires_csrf_token(client_for, analyst):
    client = client_for(csrf=True)
    res = client.post(reverse("auth-login"), {"username": "analyst1", "password": PASSWORD}, format="json")
    assert res.status_code == 403
    token = client.get(reverse("auth-csrf")).json()["csrfToken"]
    res = client.post(reverse("auth-login"), {"username": "analyst1", "password": PASSWORD},
                      format="json", HTTP_X_CSRFTOKEN=token)
    assert res.status_code == 200


def test_login_is_throttled(client_for, analyst):
    """Default rate is 10/min (LOGIN_THROTTLE_RATE); the 11th attempt is refused."""
    client = client_for()
    codes = [client.post(reverse("auth-login"), {"username": "x", "password": "y"}, format="json").status_code
             for _ in range(11)]
    assert codes[:10] == [401] * 10
    assert codes[10] == 429


def test_unauthenticated_requests_are_rejected(client_for):
    res = client_for().get(reverse("auth-me"))
    assert res.status_code == 403
    assert res.json()["error"]["code"] == "not_authenticated"


def test_logout(client_for, analyst):
    client = client_for(analyst)
    assert client.post(reverse("auth-logout")).status_code == 204
    assert client.get(reverse("auth-me")).status_code == 403
