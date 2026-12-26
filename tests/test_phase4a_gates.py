"""Phase 4A gate refusal wording: approval blockers show a working command."""

from __future__ import annotations

import pytest

from kaiken.gates import fix_approval, hypothesis_fingerprint, pick_approval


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
    assert 'kaiken approve H-1 --by "YOUR NAME" --reason "WHY"' in check.message
    assert "own terminal" in check.message
    assert "typed confirmation" in check.message


def test_pick_approval_blocker_names_every_missing_scope():
    case = _case(_hypothesis("H-1", "active"), _hypothesis("H-2", "write"))
    check = pick_approval(case)
    assert check.ok is False
    assert 'kaiken approve H-1 --by "YOUR NAME" --reason "WHY"' in check.message
    assert 'kaiken approve H-2 --by "YOUR NAME" --reason "WHY"' in check.message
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
    assert 'kaiken approve fix --by "YOUR NAME" --reason "WHY"' in check.message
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
    assert 'kaiken approve fix --by "YOUR NAME" --reason "WHY"' in check.message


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


def test_harness_gate_approval_command_includes_path_and_parses(tmp_path):
    import shlex

    from kaiken.cli import build_parser
    from kaiken.service import Harness
    from kaiken.setup import kaiken_command

    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local range")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["Read-only"])
    h.advance()
    h.set_field("map.assets", ["http://127.0.0.1:3000"])
    h.set_field("map.entrypoints", ["POST /orders"])
    h.set_field("map.trust_boundaries", ["client -> API"])
    h.advance()
    h.add_hypothesis(
        title="Negative quantity",
        bug_class="business logic",
        target="POST /orders",
        why="Quantity is not checked.",
        impact="Negative price.",
        test_plan="Send quantity -1.",
        risk="active",
        severity="medium",
    )
    gate = h.gate()
    messages = [blocker.message for blocker in gate.blockers if blocker.id == "pick.approval"]
    assert messages
    message = messages[0]
    command = message.split("`")[1]
    tokens = shlex.split(command)
    prefix = shlex.split(kaiken_command())
    assert tokens[: len(prefix)] == prefix
    parsed = build_parser().parse_args(tokens[len(prefix) :])
    assert parsed.command == "approve"
    assert parsed.scope == "H-1"
    assert parsed.path == str(tmp_path)
    assert parsed.by == "YOUR NAME"
    assert parsed.reason == "WHY"
