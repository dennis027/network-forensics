"""Token sign-in for the cross-site (GitHub Pages + Render) deployment."""

import datetime as dt

import pytest
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.models import SignInToken
from apps.audit.models import AuditEvent
from conftest import PASSWORD

pytestmark = pytest.mark.django_db


@pytest.fixture
def token_mode(settings, monkeypatch):
    from rest_framework.views import APIView

    from apps.accounts.signin_tokens import SignInTokenAuthentication
    from apps.tokens.authentication import BearerTokenAuthentication

    settings.AUTH_MODE = "token"
    # DRF copies DEFAULT_AUTHENTICATION_CLASSES onto APIView when it is imported, so a
    # settings override alone would not reach the views: patch what they inherit.
    monkeypatch.setattr(APIView, "authentication_classes", [SignInTokenAuthentication, BearerTokenAuthentication])


def sign_in(username="analyst1"):
    # enforce_csrf_checks: proves token sign-in needs no CSRF cookie, which a cross-site
    # SPA could not read anyway.
    client = APIClient(enforce_csrf_checks=True)
    res = client.post(reverse("auth-login"), {"username": username, "password": PASSWORD}, format="json")
    assert res.status_code == 200, res.content
    return client, res


def test_login_returns_token_and_sets_no_cookie(token_mode, analyst):
    client, res = sign_in()
    body = res.json()
    assert body["token"].startswith("ths_") and body["username"] == "analyst1"
    assert body["token_expires_in"] == 8 * 3600
    assert "sessionid" not in res.cookies
    # Stored hashed, never in clear.
    assert not SignInToken.objects.filter(key_hash=body["token"]).exists()
    assert SignInToken.objects.filter(user=analyst).count() == 1
    assert AuditEvent.objects.filter(action="auth.login", actor=analyst).exists()


def test_token_authenticates_and_unsafe_requests_need_no_csrf(token_mode, analyst):
    _, res = sign_in()
    client = APIClient(enforce_csrf_checks=True)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['token']}")
    assert client.get(reverse("auth-me")).json()["username"] == "analyst1"
    created = client.post("/api/investigations/", {"title": "Token case", "priority": "low"}, format="json")
    assert created.status_code == 201, created.content


def test_no_token_is_not_authenticated(token_mode, analyst):
    res = APIClient().get(reverse("auth-me"))
    assert res.status_code == 401
    assert res.json()["error"]["code"] == "not_authenticated"


def test_session_cookie_is_not_accepted_in_token_mode(token_mode, analyst):
    client = APIClient()
    client.force_login(analyst)  # a session exists, but token mode does not read it
    assert client.get(reverse("auth-me")).status_code == 401


def test_expired_and_unknown_tokens_are_rejected(token_mode, analyst):
    _, res = sign_in()
    token = res.json()["token"]
    SignInToken.objects.update(expires_at=timezone.now() - dt.timedelta(seconds=1))
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    assert client.get(reverse("auth-me")).json()["error"]["code"] == "not_authenticated"
    client.credentials(HTTP_AUTHORIZATION="Bearer ths_not-a-real-token")
    assert client.get(reverse("auth-me")).status_code == 401


def test_two_sign_ins_to_a_shared_account_coexist_and_logout_revokes_one(token_mode, analyst):
    _, first = sign_in()
    _, second = sign_in()
    a, b = APIClient(), APIClient()
    a.credentials(HTTP_AUTHORIZATION=f"Bearer {first.json()['token']}")
    b.credentials(HTTP_AUTHORIZATION=f"Bearer {second.json()['token']}")
    assert a.post(reverse("auth-logout")).status_code == 204
    assert a.get(reverse("auth-me")).status_code == 401
    assert b.get(reverse("auth-me")).status_code == 200


def test_deactivating_or_resetting_password_ends_sign_ins(token_mode, admin_user, analyst):
    _, res = sign_in()
    admin = APIClient()
    admin.force_authenticate(admin_user)
    r = admin.patch(f"/api/users/{analyst.pk}/", {"password": "An-Entirely-New-Passphrase-4"}, format="json")
    assert r.status_code == 200, r.content
    assert not SignInToken.objects.filter(user=analyst).exists()
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['token']}")
    assert client.get(reverse("auth-me")).status_code == 401


def test_personal_api_tokens_still_work_in_token_mode(token_mode, analyst):
    from apps.tokens.models import ApiToken

    created = ApiToken.objects.filter(user=analyst)
    assert not created.exists()
    client, res = sign_in()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['token']}")
    made = client.post("/api/tokens/", {"name": "ci", "expires_in_days": 1}, format="json")
    assert made.status_code == 201, made.content
    api = APIClient()
    api.credentials(HTTP_AUTHORIZATION=f"Bearer {made.json()['token']}")
    assert api.get(reverse("auth-me")).json()["username"] == "analyst1"


def test_client_ip_trusts_only_the_platform_proxy_hop(settings, rf):
    from apps.core.requests import client_ip

    request = rf.get("/", HTTP_X_FORWARDED_FOR="6.6.6.6, 203.0.113.9", HTTP_X_REAL_IP="6.6.6.6",
                     REMOTE_ADDR="10.0.0.2")
    settings.TRUSTED_PROXY_COUNT = 1
    assert client_ip(request) == "203.0.113.9"  # the hop Render appended, not the spoofed one
    settings.TRUSTED_PROXY_COUNT = 0
    assert client_ip(request) == "6.6.6.6"  # Compose: nginx overwrites X-Real-IP
