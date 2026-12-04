import pytest
from django.db import connection, transaction
from django.db.utils import DatabaseError

from apps.audit.models import AuditEvent
from apps.audit.services import GENESIS_HASH, record_event, verify_chain

pytestmark = pytest.mark.django_db


def test_events_form_a_hash_chain(analyst):
    first = record_event("test.one", actor=analyst, details={"n": 1})
    second = record_event("test.two", actor=analyst, details={"n": 2})
    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.hash
    result = verify_chain()
    assert result.valid and result.events_checked == 2


def test_hash_survives_database_round_trip(analyst, rf):
    request = rf.get("/", HTTP_X_REAL_IP="2001:0db8:0000:0000:0000:0000:0000:0001", HTTP_USER_AGENT="pytest")
    record_event("test.ip", actor=analyst, request=request, details={"nested": {"b": [1, 2], "a": None}})
    stored = AuditEvent.objects.get()
    assert stored.ip_address == "2001:db8::1"
    assert verify_chain().valid


def test_orm_refuses_update_and_delete(analyst):
    event = record_event("test.immutable", actor=analyst)
    with pytest.raises(PermissionError):
        event.save()
    with pytest.raises(PermissionError):
        event.delete()
    with pytest.raises(PermissionError):
        AuditEvent.objects.all().update(action="x")
    with pytest.raises(PermissionError):
        AuditEvent.objects.all().delete()


def test_database_trigger_blocks_raw_sql(analyst):
    event = record_event("test.trigger", actor=analyst)
    for sql in ("UPDATE audit_auditevent SET action = 'forged' WHERE id = %s",
                "DELETE FROM audit_auditevent WHERE id = %s"):
        with pytest.raises(DatabaseError), transaction.atomic():
            with connection.cursor() as cur:
                cur.execute(sql, [event.id])


def test_verification_detects_tampering(analyst):
    record_event("test.a", actor=analyst)
    victim = record_event("test.b", actor=analyst, details={"amount": 1})
    record_event("test.c", actor=analyst)
    with connection.cursor() as cur:  # simulate an attacker with DDL rights
        cur.execute("SET CONSTRAINTS ALL IMMEDIATE")
        cur.execute("ALTER TABLE audit_auditevent DISABLE TRIGGER audit_event_no_update_delete")
        cur.execute("UPDATE audit_auditevent SET details = '{\"amount\": 1000}' WHERE id = %s", [victim.id])
        cur.execute("ALTER TABLE audit_auditevent ENABLE TRIGGER audit_event_no_update_delete")
    result = verify_chain()
    assert not result.valid
    assert result.first_invalid_id == victim.id
    assert result.events_checked == 1


def test_audit_event_rolls_back_with_failed_transaction(analyst):
    with pytest.raises(RuntimeError), transaction.atomic():
        record_event("test.rolled_back", actor=analyst)
        raise RuntimeError
    assert not AuditEvent.objects.filter(action="test.rolled_back").exists()


def test_verify_endpoint_is_admin_only(client_for, analyst, admin_user):
    assert client_for(analyst).get("/api/audit/verify/").status_code == 403
    res = client_for(admin_user).get("/api/audit/verify/")
    assert res.status_code == 200 and res.json()["valid"] is True
