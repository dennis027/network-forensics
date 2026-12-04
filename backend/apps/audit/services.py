"""Writing and verifying the audit hash chain."""

import hashlib
import ipaddress
import json
from dataclasses import dataclass

from django.db import connection, transaction
from django.utils import timezone

from apps.core.requests import client_ip, user_agent

from .models import AuditEvent

GENESIS_HASH = "0" * 64
# Arbitrary constant key for pg_advisory_xact_lock; serialises chain appends.
_CHAIN_LOCK_KEY = 0x7472_6163_6568  # "traceh"


def _canonical(event: AuditEvent) -> bytes:
    payload = {
        "timestamp": event.timestamp.isoformat(),
        "actor_id": event.actor_id,
        "actor_username": event.actor_username,
        "action": event.action,
        "target_type": event.target_type,
        "target_id": event.target_id,
        "investigation_id": str(event.investigation_id) if event.investigation_id else None,
        "ip_address": event.ip_address,
        "user_agent": event.user_agent,
        "details": event.details,
        "prev_hash": event.prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compute_hash(event: AuditEvent) -> str:
    return hashlib.sha256(_canonical(event)).hexdigest()


def _normalise_ip(value: str | None) -> str | None:
    # Store exactly what PostgreSQL will return, so the hash survives a round trip.
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def record_event(action, *, actor=None, request=None, target=None, investigation=None, details=None) -> AuditEvent:
    """Append one event to the chain. Safe to call inside or outside a transaction.

    When called inside a larger transaction the event commits or rolls back with it,
    so the audit log never records an action that did not happen.
    """
    if actor is not None and not getattr(actor, "is_authenticated", False):
        actor = None
    # Round-trip through JSON so the stored value is exactly what was hashed.
    clean_details = json.loads(json.dumps(details or {}, default=str))

    with transaction.atomic():
        with connection.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", [_CHAIN_LOCK_KEY])
        prev = AuditEvent.objects.order_by("-id").values_list("hash", flat=True).first() or GENESIS_HASH
        event = AuditEvent(
            timestamp=timezone.now(),
            actor=actor,
            actor_username=actor.get_username() if actor else "",
            action=action,
            target_type=target._meta.label_lower if target is not None else "",
            target_id=str(target.pk) if target is not None else "",
            investigation=investigation,
            ip_address=_normalise_ip(client_ip(request)),
            user_agent=user_agent(request),
            details=clean_details,
            prev_hash=prev,
        )
        event.hash = compute_hash(event)
        event.save()
    return event


@dataclass
class ChainVerification:
    valid: bool
    events_checked: int
    first_invalid_id: int | None = None
    reason: str = ""


def verify_chain(batch_size: int = 2000) -> ChainVerification:
    """Recompute every hash in insertion order and check each prev_hash link."""
    expected_prev = GENESIS_HASH
    checked = 0
    for event in AuditEvent.objects.order_by("id").iterator(chunk_size=batch_size):
        if event.prev_hash != expected_prev:
            return ChainVerification(False, checked, event.id, "prev_hash does not match preceding event")
        if compute_hash(event) != event.hash:
            return ChainVerification(False, checked, event.id, "event content does not match its hash")
        expected_prev = event.hash
        checked += 1
    return ChainVerification(True, checked)
