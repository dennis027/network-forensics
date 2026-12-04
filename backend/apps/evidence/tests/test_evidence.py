import hashlib
import os
import stat
import struct
from pathlib import Path

import pytest

from apps.audit.models import AuditEvent
from apps.audit.services import verify_chain
from apps.evidence.models import CustodyEvent, Evidence

pytestmark = pytest.mark.django_db


def make_pcap(payload: bytes = b"hello") -> bytes:
    """Minimal valid little-endian pcap: global header + one raw-IP packet record."""
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)  # linktype 101 = raw IP
    record = struct.pack("<IIII", 1_700_000_000, 0, len(payload), len(payload)) + payload
    return header + record


def upload(client, inv_id, data: bytes, filename="capture.pcap", **params):
    query = "&".join(f"{k}={v}" for k, v in {"filename": filename, **params}.items())
    return client.post(f"/api/investigations/{inv_id}/evidence/?{query}", data=data,
                       content_type="application/octet-stream")


@pytest.fixture
def case(client_for, analyst):
    return client_for(analyst).post("/api/investigations/", {"title": "Exfil via DNS"}, format="json").json()


def test_upload_hashes_stores_read_only_and_records_custody(case, client_for, analyst, settings):
    data = make_pcap(b"x" * 3000)
    res = upload(client_for(analyst), case["id"], data, filename="core-sw01.pcap", source="SPAN core-sw-01")
    assert res.status_code == 201, res.content
    body = res.json()
    assert body["sha256"] == hashlib.sha256(data).hexdigest()
    assert body["md5"] == hashlib.md5(data).hexdigest()  # noqa: S324 - verifying a stored digest
    assert body["sha1"] == hashlib.sha1(data).hexdigest()  # noqa: S324
    assert body["size_bytes"] == len(data)
    assert body["file_format"] == "pcap"
    assert body["display_name"] == "core-sw01.pcap"
    assert body["source"] == "SPAN core-sw-01"

    ev = Evidence.objects.get(pk=body["id"])
    path = ev.absolute_path
    assert path.read_bytes() == data
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o440
    # Stored under a server-generated name, not the client's filename.
    assert path.name == f"{ev.id}.pcap" and path.parent.name == ev.sha256[:2]
    assert not any((Path(settings.EVIDENCE_ROOT) / ".quarantine").iterdir())

    custody = CustodyEvent.objects.get(evidence=ev)
    assert custody.action == "acquired" and custody.details["sha256"] == ev.sha256
    assert AuditEvent.objects.filter(action="evidence.uploaded", investigation_id=case["id"]).exists()
    assert verify_chain().valid


def test_pcapng_is_detected(case, client_for, analyst):
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb = b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28) + body + struct.pack("<I", 28)
    res = upload(client_for(analyst), case["id"], shb, filename="x.pcapng")
    assert res.status_code == 201, res.content
    assert res.json()["file_format"] == "pcapng"


@pytest.mark.parametrize("data", [b"MZ\x90\x00 this is an exe", b"\x00\x01", b""])
def test_non_capture_files_are_rejected_and_not_kept(case, client_for, analyst, settings, data):
    res = upload(client_for(analyst), case["id"], data, filename="evil.pcap")
    assert res.status_code in (400, 415)
    assert Evidence.objects.count() == 0
    quarantine = Path(settings.EVIDENCE_ROOT) / ".quarantine"
    assert not quarantine.exists() or not any(quarantine.iterdir())


def test_size_limit_enforced_on_received_bytes(case, client_for, analyst, settings):
    settings.EVIDENCE_MAX_BYTES = 100
    res = upload(client_for(analyst), case["id"], make_pcap(b"y" * 500))
    assert res.status_code == 413
    assert Evidence.objects.count() == 0


def test_duplicate_in_same_investigation_conflicts(case, client_for, analyst):
    client = client_for(analyst)
    data = make_pcap()
    assert upload(client, case["id"], data).status_code == 201
    res = upload(client, case["id"], data, filename="again.pcap")
    assert res.status_code == 409
    assert res.json()["error"]["code"] == "duplicate_evidence"


def test_filename_is_sanitised(case, client_for, analyst):
    res = upload(client_for(analyst), case["id"], make_pcap(), filename="..%2F..%2Fetc%2Fpasswd")
    assert res.status_code == 201
    assert res.json()["display_name"] == "passwd"


def test_viewer_and_outsider_cannot_upload(case, client_for, analyst, viewer, other_analyst):
    client_for(analyst).post(f"/api/investigations/{case['id']}/members/", {"user": viewer.id}, format="json")
    assert upload(client_for(viewer), case["id"], make_pcap()).status_code == 403
    assert upload(client_for(other_analyst), case["id"], make_pcap()).status_code == 404
    assert upload(client_for(None), case["id"], make_pcap()).status_code == 403


def test_upload_requires_csrf_token(case, client_for, analyst):
    res = upload(client_for(analyst, csrf=True), case["id"], make_pcap())
    assert res.status_code == 403
    assert Evidence.objects.count() == 0


def test_closed_investigation_rejects_evidence(case, client_for, analyst):
    client = client_for(analyst)
    client.post(f"/api/investigations/{case['id']}/transition/", {"to_status": "closed", "reason": "dup"},
                format="json")
    assert upload(client, case["id"], make_pcap()).status_code == 400


def test_verify_detects_tampering(case, client_for, analyst):
    client = client_for(analyst)
    ev_id = upload(client, case["id"], make_pcap()).json()["id"]
    assert client.post(f"/api/evidence/{ev_id}/verify/").status_code == 202
    assert Evidence.objects.get(pk=ev_id).integrity_status == "verified"

    ev = Evidence.objects.get(pk=ev_id)
    os.chmod(ev.absolute_path, 0o640)
    with open(ev.absolute_path, "ab") as fh:
        fh.write(b"tampered")
    client.post(f"/api/evidence/{ev_id}/verify/")
    ev.refresh_from_db()
    assert ev.integrity_status == "mismatch"
    actions = [c["action"] for c in client.get(f"/api/evidence/{ev_id}/custody/").json()]
    assert actions == ["acquired", "verified", "verification_failed"]
    assert AuditEvent.objects.filter(action="evidence.integrity_failed").exists()


def test_download_streams_original_and_is_logged(case, client_for, analyst, viewer):
    client = client_for(analyst)
    data = make_pcap(b"zz")
    ev_id = upload(client, case["id"], data, filename="dl.pcap").json()["id"]
    client.post(f"/api/investigations/{case['id']}/members/", {"user": viewer.id}, format="json")
    res = client_for(viewer).get(f"/api/evidence/{ev_id}/download/")
    assert res.status_code == 200
    assert b"".join(res.streaming_content) == data
    assert 'attachment; filename="dl.pcap"' in res["Content-Disposition"]
    assert res["Content-Type"] == "application/octet-stream"
    assert CustodyEvent.objects.filter(evidence_id=ev_id, action="exported", actor=viewer).exists()


def test_global_list_is_scoped_and_evidence_cannot_be_deleted(case, client_for, analyst, other_analyst,
                                                               admin_user):
    ev_id = upload(client_for(analyst), case["id"], make_pcap()).json()["id"]
    assert client_for(analyst).get("/api/evidence/").json()["count"] == 1
    assert client_for(other_analyst).get("/api/evidence/").json()["count"] == 0
    assert client_for(other_analyst).get(f"/api/evidence/{ev_id}/").status_code == 404
    assert client_for(admin_user).delete(f"/api/evidence/{ev_id}/").status_code == 405


def test_metadata_update_is_custody_logged(case, client_for, analyst, viewer):
    client = client_for(analyst)
    ev_id = upload(client, case["id"], make_pcap()).json()["id"]
    res = client.patch(f"/api/evidence/{ev_id}/", {"description": "Mirror of VLAN 20"}, format="json")
    assert res.status_code == 200 and res.json()["description"] == "Mirror of VLAN 20"
    assert CustodyEvent.objects.filter(evidence_id=ev_id, action="metadata_updated").exists()
    client.post(f"/api/investigations/{case['id']}/members/", {"user": viewer.id}, format="json")
    assert client_for(viewer).patch(f"/api/evidence/{ev_id}/", {"description": "x"}, format="json").status_code == 403


def test_custody_events_are_append_only(case, client_for, analyst):
    upload(client_for(analyst), case["id"], make_pcap())
    event = CustodyEvent.objects.first()
    with pytest.raises(PermissionError):
        event.save()
    with pytest.raises(PermissionError):
        CustodyEvent.objects.all().delete()


# --- notes ---------------------------------------------------------------------------

def test_notes_lifecycle(case, client_for, analyst, other_analyst, viewer):
    client = client_for(analyst)
    base = f"/api/investigations/{case['id']}/notes/"
    ev_id = upload(client, case["id"], make_pcap()).json()["id"]
    res = client.post(base, {"body": "  Beacon every 60s to 203.0.113.7  ", "evidence": ev_id}, format="json")
    assert res.status_code == 201, res.content
    note = res.json()
    assert note["body"] == "Beacon every 60s to 203.0.113.7" and note["evidence_name"] == "capture.pcap"

    res = client.patch(f"{base}{note['id']}/", {"body": "Beacon every 60s (jitter 2%)"}, format="json")
    assert res.status_code == 200 and res.json()["edited"] is True
    event = AuditEvent.objects.get(action="note.updated")
    assert event.details["changes"]["body"]["previous"] == "Beacon every 60s to 203.0.113.7"

    # Another member may pin, but not rewrite someone else's note.
    client.post(f"/api/investigations/{case['id']}/members/", {"user": other_analyst.id}, format="json")
    other = client_for(other_analyst)
    assert other.patch(f"{base}{note['id']}/", {"body": "rewritten"}, format="json").status_code == 403
    assert other.patch(f"{base}{note['id']}/", {"pinned": True}, format="json").json()["pinned"] is True

    client.post(f"/api/investigations/{case['id']}/members/", {"user": viewer.id}, format="json")
    v = client_for(viewer)
    assert len(v.get(base).json()) == 1
    assert v.post(base, {"body": "viewer note"}, format="json").status_code == 403
    assert client.delete(f"{base}{note['id']}/").status_code == 405
