import json

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from rest_framework.test import APIClient

from apps.audit.models import AuditEvent
from apps.audit.services import record_event
from apps.ops.anchoring import make_anchor

pytestmark = pytest.mark.django_db


def test_metrics_require_admin_or_scrape_token(client_for, analyst, admin_user, settings):
    settings.METRICS_TOKEN = "scrape-secret-0123456789"
    assert client_for(analyst).get("/api/metrics").status_code == 403
    assert client_for(None).get("/api/metrics").status_code == 403
    bad = APIClient()
    bad.credentials(HTTP_AUTHORIZATION="Bearer wrong")
    assert bad.get("/api/metrics").status_code == 403

    scraper = APIClient()
    scraper.credentials(HTTP_AUTHORIZATION="Bearer scrape-secret-0123456789")
    res = scraper.get("/api/metrics")
    assert res.status_code == 200 and res["Content-Type"].startswith("text/plain")
    assert client_for(admin_user).get("/api/metrics").status_code == 200


def test_metrics_content(client_for, admin_user, analyst):
    client_for(analyst).post("/api/investigations/", {"title": "x"}, format="json")
    text = client_for(admin_user).get("/api/metrics").content.decode()
    assert 'tracehound_investigations{status="open"} 1' in text
    assert "tracehound_evidence_files 0" in text
    assert 'tracehound_up{dependency="database"} 1' in text
    assert "# TYPE tracehound_audit_events_total counter" in text


def test_empty_scrape_token_never_matches(settings):
    settings.METRICS_TOKEN = ""
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer ")
    assert client.get("/api/metrics").status_code == 403


def test_anchor_detects_chain_rewrite(tmp_path, analyst, settings):
    settings.AUDIT_ANCHOR_KEY = "anchor-key"
    record_event("test.one", actor=analyst)
    anchors = tmp_path / "anchors.jsonl"
    call_command("anchor_audit_chain", output=str(anchors))
    record_event("test.two", actor=analyst)
    call_command("anchor_audit_chain", output=str(anchors))
    call_command("verify_audit_anchors", str(anchors))  # passes

    # A forged/rewritten hash in the anchor no longer matches the stored chain.
    lines = anchors.read_text().splitlines()
    forged = json.loads(lines[0])
    forged["hash"] = "f" * 64
    anchors.write_text(json.dumps(forged) + "\n" + lines[1] + "\n")
    with pytest.raises(CommandError):
        call_command("verify_audit_anchors", str(anchors))


def test_anchor_without_key_has_no_hmac_and_matches_head(analyst, settings):
    settings.AUDIT_ANCHOR_KEY = ""
    event = record_event("test.x", actor=analyst)
    anchor = make_anchor()
    assert "hmac" not in anchor
    assert anchor["event_id"] == event.id and anchor["hash"] == event.hash
    assert anchor["event_count"] == AuditEvent.objects.count()
