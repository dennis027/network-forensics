import datetime as dt

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from apps.audit.models import AuditEvent
from apps.tokens.models import ApiToken, hash_token

pytestmark = pytest.mark.django_db


def bearer(raw):
    client = APIClient(enforce_csrf_checks=True)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {raw}")
    return client


@pytest.fixture
def issued(client_for, analyst):
    res = client_for(analyst).post("/api/tokens/", {"name": "ci pipeline"}, format="json")
    assert res.status_code == 201, res.content
    return res.json()


def test_token_shown_once_and_only_hash_stored(issued, client_for, analyst):
    raw = issued["token"]
    assert raw.startswith(issued["prefix"] + "_")
    stored = ApiToken.objects.get(pk=issued["id"])
    assert stored.key_hash == hash_token(raw) and raw not in stored.key_hash
    listed = client_for(analyst).get("/api/tokens/").json()
    assert "token" not in listed[0] and listed[0]["prefix"] == issued["prefix"]
    assert AuditEvent.objects.filter(action="token.created").exists()


def test_token_authenticates_as_owner_without_csrf(issued, analyst):
    client = bearer(issued["token"])
    me = client.get("/api/auth/me/")
    assert me.status_code == 200 and me.json()["username"] == analyst.username
    # Header auth: unsafe methods work without a CSRF token.
    res = client.post("/api/investigations/", {"title": "Created via API"}, format="json")
    assert res.status_code == 201
    assert ApiToken.objects.get(pk=issued["id"]).last_used_at is not None


def test_read_only_token_refuses_writes(client_for, analyst):
    raw = client_for(analyst).post("/api/tokens/", {"name": "ro", "read_only": True}, format="json").json()["token"]
    client = bearer(raw)
    assert client.get("/api/investigations/").status_code == 200
    assert client.post("/api/investigations/", {"title": "x"}, format="json").status_code == 403


# Rejected tokens get 403 like any unauthenticated request (session auth sets the API contract).
def test_revoked_expired_and_bogus_tokens_rejected(issued, client_for, analyst):
    assert bearer("th_deadbeef_not-a-real-token").get("/api/auth/me/").status_code == 403
    ApiToken.objects.filter(pk=issued["id"]).update(expires_at=timezone.now() - dt.timedelta(seconds=1))
    assert bearer(issued["token"]).get("/api/auth/me/").status_code == 403

    other = client_for(analyst).post("/api/tokens/", {"name": "second"}, format="json").json()
    assert client_for(analyst).delete(f"/api/tokens/{other['id']}/").status_code == 204
    assert bearer(other["token"]).get("/api/auth/me/").status_code == 403
    assert ApiToken.objects.get(pk=other["id"]).revoked_at is not None  # kept, not deleted
    assert AuditEvent.objects.filter(action="token.revoked").exists()


def test_deactivated_user_token_rejected(issued, analyst):
    analyst.is_active = False
    analyst.save()
    assert bearer(issued["token"]).get("/api/auth/me/").status_code == 403


def test_token_cannot_manage_tokens(issued):
    client = bearer(issued["token"])
    assert client.post("/api/tokens/", {"name": "escalate"}, format="json").status_code == 403
    assert client.delete(f"/api/tokens/{issued['id']}/").status_code == 403


def test_tokens_are_private_to_owner(issued, client_for, other_analyst):
    assert client_for(other_analyst).get("/api/tokens/").json() == []
    assert client_for(other_analyst).delete(f"/api/tokens/{issued['id']}/").status_code == 404


def test_expiry_capped(client_for, analyst, settings):
    settings.API_TOKEN_MAX_DAYS = 30
    res = client_for(analyst).post("/api/tokens/", {"name": "x", "expires_in_days": 400}, format="json")
    assert res.status_code == 400
