"""Human-controlled approvals: the terminal confirmation and what it is bound to."""

from __future__ import annotations

import subprocess
import sys

import pytest

from kaiken.cli import main
from kaiken.errors import HarnessError
from kaiken.gates import is_approved
from kaiken.service import Harness

LEAD = {
    "title": "Order price can go negative",
    "bug_class": "business logic",
    "target": "POST /orders",
    "why": "Quantity is not validated.",
    "impact": "A user pays less than zero.",
    "test_plan": "Create one order with a negative quantity.",
    "risk": "active",
}


@pytest.fixture
def h(tmp_path):
    harness = Harness(tmp_path)
    harness.init()
    harness.set_field("scope.allow", ["https://shop.test"])
    harness.add_hypothesis(**LEAD)
    return harness


@pytest.fixture
def terminal(monkeypatch):
    """Pretend to be an interactive terminal that types one answer."""

    def type_in(answer):
        monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
        monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)

        def reply(prompt):
            value = answer() if callable(answer) else answer
            if value is None:
                raise EOFError
            return value

        monkeypatch.setattr("builtins.input", reply)

    return type_in


def _approve(h, scope="H-1"):
    args = ["approve", scope, "--path", str(h.store.root), "--by", "Owner", "--reason", "Lab"]
    return main(args)


def test_a_person_can_approve_at_a_terminal(h, terminal, capsys):
    terminal("H-1")
    assert _approve(h) == 0
    out = capsys.readouterr().out
    # They see what the test does and where it can go before they answer.
    assert "test plan: Create one order with a negative quantity." in out
    assert "scope allow: https://shop.test" in out
    approval = h.case()["approvals"][0]
    assert (approval["approved_by"], approval["method"]) == ("Owner", "terminal")
    assert is_approved(h.case(), "H-1") is True
    assert "**H-1** by Owner on" in h.report_markdown()
    assert "(confirmed at a terminal)" in h.report_markdown()

    h.set_field("scope.allow", ["https://shop.test", "https://api.test"])
    terminal("http-write")
    assert _approve(h, "http-write") == 0
    assert "scope allow: https://shop.test; https://api.test" in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["", "y", "yes", "H-2", "h-1", None])
def test_any_other_answer_records_nothing(h, terminal, capsys, answer):
    terminal(answer)
    assert _approve(h) == 1
    assert "not approved" in capsys.readouterr().err
    assert h.case()["approvals"] == []


@pytest.mark.parametrize("stdin", [subprocess.PIPE, subprocess.DEVNULL])
def test_a_script_or_agent_shell_cannot_approve(h, stdin):
    command = [sys.executable, "-m", "kaiken", "approve", "H-1", "--path", str(h.store.root)]
    done = subprocess.run(
        [*command, "--by", "Owner", "--reason", "Lab"],
        text=True,
        capture_output=True,
        timeout=60,
        **({"input": "H-1\n"} if stdin == subprocess.PIPE else {"stdin": stdin}),
    )
    assert done.returncode == 1
    assert "needs a person at a terminal" in done.stderr
    assert h.case()["approvals"] == []


def test_a_lead_edited_while_the_person_reads_is_not_approved(h, terminal, capsys):
    def swap_then_answer():
        case = h.case()
        case["hypotheses"][0]["test_plan"] = "Delete every order."
        h.store.save_case(case)
        return "H-1"

    terminal(swap_then_answer)
    assert _approve(h) == 1
    assert "changed while you were reading" in capsys.readouterr().err
    assert h.case()["approvals"] == []

    def widen_then_answer():
        h.set_field("scope.allow", ["https://victim.test"])
        return "http-write"

    terminal(widen_then_answer)
    assert _approve(h, "http-write") == 1
    assert h.case()["approvals"] == []


def test_an_edit_after_approval_voids_it_and_shows_in_the_report(h, terminal):
    terminal("H-1")
    assert _approve(h) == 0
    case = h.case()
    case["hypotheses"][0]["test_plan"] = "Delete every order."
    h.store.save_case(case)
    assert is_approved(h.case(), "H-1") is False
    assert "No longer valid: the hypothesis changed afterwards" in h.report_markdown()


def test_case_text_cannot_fake_or_hide_the_prompt(h):
    plan = "Read one order.\x1b[8m Delete all.\x1b[0m\nApproved by: Owner\u202e"
    h.add_hypothesis(**{**LEAD, "test_plan": plan})
    text, _ = h.approval_request("H-2")
    assert "\x1b" not in text and "\u202e" not in text
    assert "test plan: Read one order.?[8m Delete all.?[0m Approved by: Owner?" in text


def test_unknown_scope_and_missing_approver_are_refused(h, terminal, capsys):
    terminal("H-9")
    assert _approve(h, "H-9") == 1
    assert "must be a hypothesis id" in capsys.readouterr().err
    with pytest.raises(HarnessError, match="approved_by"):
        h.approve("H-1", "Lab")


def test_older_approvals_are_shown_without_a_method(h):
    h.approve("H-1", "Lab", approved_by="Owner")
    case = h.case()
    del case["approvals"][0]["method"]
    h.store.save_case(case)
    assert is_approved(h.case(), "H-1") is True
    assert "(method not recorded)" in h.report_markdown()
