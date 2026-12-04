"""Investigation status workflow.

Kept free of Django imports so the rules are trivially unit-testable and can be
mirrored in the UI (served by GET /api/investigations/workflow/).
"""

OPEN = "open"
INVESTIGATING = "investigating"
ESCALATED = "escalated"
CONTAINED = "contained"
RESOLVED = "resolved"
CLOSED = "closed"

STATUS_CHOICES = [
    (OPEN, "Open"),
    (INVESTIGATING, "Investigating"),
    (ESCALATED, "Escalated"),
    (CONTAINED, "Contained"),
    (RESOLVED, "Resolved"),
    (CLOSED, "Closed"),
]

TRANSITIONS: dict[str, set[str]] = {
    OPEN: {INVESTIGATING, ESCALATED, CLOSED},
    INVESTIGATING: {ESCALATED, CONTAINED, RESOLVED, CLOSED},
    ESCALATED: {INVESTIGATING, CONTAINED},
    CONTAINED: {INVESTIGATING, RESOLVED},
    RESOLVED: {INVESTIGATING, CLOSED},
    CLOSED: {INVESTIGATING},
}

# Transitions that must carry a written justification (they appear in reports).
REASON_REQUIRED: set[tuple[str, str]] = {
    (OPEN, CLOSED),
    (INVESTIGATING, CLOSED),
    (RESOLVED, CLOSED),
    (CLOSED, INVESTIGATING),
    (RESOLVED, INVESTIGATING),
    (OPEN, ESCALATED),
    (INVESTIGATING, ESCALATED),
}

# Reopening a closed case is restricted to leads and administrators.
PRIVILEGED: set[tuple[str, str]] = {(CLOSED, INVESTIGATING)}


class TransitionError(ValueError):
    pass


def allowed_targets(current: str) -> set[str]:
    return TRANSITIONS.get(current, set())


def validate_transition(current: str, target: str, reason: str, *, privileged: bool) -> None:
    if target == current:
        raise TransitionError(f"Investigation is already '{current}'.")
    if target not in allowed_targets(current):
        raise TransitionError(f"Cannot move from '{current}' to '{target}'.")
    if (current, target) in PRIVILEGED and not privileged:
        raise TransitionError("Only a lead analyst or administrator can reopen a closed investigation.")
    if (current, target) in REASON_REQUIRED and not reason.strip():
        raise TransitionError(f"A reason is required to move from '{current}' to '{target}'.")


def as_dict() -> dict:
    return {
        "statuses": [{"value": v, "label": label} for v, label in STATUS_CHOICES],
        "transitions": {k: sorted(v) for k, v in TRANSITIONS.items()},
        "reason_required": [list(t) for t in sorted(REASON_REQUIRED)],
        "privileged": [list(t) for t in sorted(PRIVILEGED)],
    }
