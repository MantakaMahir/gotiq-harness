"""Phase 4A gate refusal wording: approval blockers show a working command."""

from __future__ import annotations

import pytest

from gotiq.gates import fix_approval, hypothesis_fingerprint, pick_approval


def _hypothesis(hid: str = "H-1", risk: str = "active") -> dict[str, object]:
    return {
        "id": hid,
        "title": "Order price can go negative",
        "bug_class": "business logic",
        "target": "POST /orders",
        "why": "Quantity is not validated.",
        "impact": "A user pays less than zero.",
        "test_plan": "Create one order with a negative quantity.",
        "risk": risk,
        "status": "open",
    }


def _case(*hypotheses: dict[str, object], approvals: list[dict[str, object]] | None = None):
    return {"hypotheses": list(hypotheses), "approvals": list(approvals or [])}


def _hypothesis_approval(hyp: dict[str, object]) -> dict[str, object]:
    return {
        "scope": hyp["id"],
        "decision": "approved",
        "approved_by": "Owner",
        "hypothesis_fingerprint": hypothesis_fingerprint(hyp),
    }


@pytest.mark.parametrize("risk", ["active", "write"])
def test_pick_approval_blocker_gives_full_command_and_scope(risk: str):
    case = _case(_hypothesis("H-1", risk))
    check = pick_approval(case)
    assert check.id == "pick.approval"
    assert check.ok is False
    assert 'gotiq approve H-1 --by "YOUR NAME" --reason "WHY"' in check.message
    assert "own terminal" in check.message
    assert "typed confirmation" in check.message


def test_pick_approval_blocker_names_every_missing_scope():
    case = _case(_hypothesis("H-1", "active"), _hypothesis("H-2", "write"))
    check = pick_approval(case)
    assert check.ok is False
    assert 'gotiq approve H-1 --by "YOUR NAME" --reason "WHY"' in check.message
    assert 'gotiq approve H-2 --by "YOUR NAME" --reason "WHY"' in check.message
    assert "active-tests" in check.message
    assert "write-tests" in check.message


def test_pick_approval_still_blocks_without_approval_even_if_dropped_does_not():
    case = _case(
        _hypothesis("H-1", "active"),
        {**_hypothesis("H-2", "write"), "status": "dropped"},
    )
    check = pick_approval(case)
    assert check.ok is False
    assert "H-1" in check.message
    assert "H-2" not in check.message


def test_pick_approval_passes_with_approval_for_hypothesis():
    hyp = _hypothesis("H-1", "active")
    check = pick_approval(_case(hyp, approvals=[_hypothesis_approval(hyp)]))
    assert check.id == "pick.approval"
    assert check.ok is True


@pytest.mark.parametrize(
    ("risk", "scope"),
    [("active", "active-tests"), ("active", "write-tests"), ("write", "write-tests")],
)
def test_pick_approval_passes_with_scope_wide_grant(risk: str, scope: str):
    case = _case(
        _hypothesis("H-1", risk),
        approvals=[{"scope": scope, "decision": "approved", "approved_by": "Owner"}],
    )
    check = pick_approval(case)
    assert check.id == "pick.approval"
    assert check.ok is True


def test_fix_approval_blocker_gives_full_command_and_fix_scope():
    case = {"fix": {"proposal": "Escape output", "owner": "dev", "applied": True}, "approvals": []}
    check = fix_approval(case)
    assert check.id == "fix.approval"
    assert check.ok is False
    assert 'gotiq approve fix --by "YOUR NAME" --reason "WHY"' in check.message
    assert "own terminal" in check.message
    assert "typed confirmation" in check.message


def test_fix_approval_still_blocks_for_unapproved_decision():
    case = {
        "fix": {"proposal": "Escape output", "owner": "dev", "applied": True},
        "approvals": [{"scope": "fix", "decision": "pending", "approved_by": "Owner"}],
    }
    check = fix_approval(case)
    assert check.id == "fix.approval"
    assert check.ok is False
    assert 'gotiq approve fix --by "YOUR NAME" --reason "WHY"' in check.message


def test_fix_approval_passes_with_recorded_approval():
    case = {
        "fix": {"proposal": "Escape output", "owner": "dev", "applied": True},
        "approvals": [{"scope": "fix", "decision": "approved", "approved_by": "Owner"}],
    }
    check = fix_approval(case)
    assert check.id == "fix.approval"
    assert check.ok is True


def test_fix_approval_passes_when_fix_is_not_applied():
    case = {"fix": {"proposal": "Escape output", "owner": "dev", "applied": False}}
    check = fix_approval(case)
    assert check.id == "fix.approval"
    assert check.ok is True
