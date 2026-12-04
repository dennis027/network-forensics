import pytest

from apps.investigations import workflow as wf


@pytest.mark.parametrize("current,target", [("open", "investigating"), ("investigating", "contained"),
                                            ("contained", "resolved")])
def test_allowed_transitions(current, target):
    wf.validate_transition(current, target, "", privileged=False)


@pytest.mark.parametrize("current,target", [("open", "resolved"), ("closed", "open"), ("escalated", "closed"),
                                            ("open", "open")])
def test_forbidden_transitions(current, target):
    with pytest.raises(wf.TransitionError):
        wf.validate_transition(current, target, "because", privileged=True)


def test_reason_required_for_closing():
    with pytest.raises(wf.TransitionError, match="reason"):
        wf.validate_transition("resolved", "closed", "  ", privileged=True)
    wf.validate_transition("resolved", "closed", "Remediated and verified", privileged=False)


def test_reopen_requires_privilege():
    with pytest.raises(wf.TransitionError, match="lead"):
        wf.validate_transition("closed", "investigating", "new evidence", privileged=False)
    wf.validate_transition("closed", "investigating", "new evidence", privileged=True)


def test_every_status_has_an_exit_and_targets_are_known():
    statuses = {s for s, _ in wf.STATUS_CHOICES}
    assert set(wf.TRANSITIONS) == statuses
    for targets in wf.TRANSITIONS.values():
        assert targets and targets <= statuses
