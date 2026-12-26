"""Core harness: stages, gates, reports, CLI and host installs."""

from __future__ import annotations

import json
import sys

import pytest

from kaiken.cli import EXIT_ERROR, EXIT_OK, main
from kaiken.errors import HarnessError
from kaiken.gates import CHECKERS
from kaiken.playbook import load_playbook, stages
from kaiken.service import Harness


def _set_scope(h: Harness, *, allow: list[str] | None = None) -> None:
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps(allow or ["http://127.0.0.1:3000"]))
    h.set_field("scope.budget", '{"max_requests": 40, "max_minutes": 30}')
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))


def _set_map(h: Harness) -> None:
    h.set_field("map.summary", "A small shop app.")
    h.set_field("map.assets", json.dumps(["http://127.0.0.1:3000", "orders database"]))
    h.set_field("map.entrypoints", json.dumps(["GET /orders", "GET /account"]))
    h.set_field("map.trust_boundaries", json.dumps(["browser to API", "API to database"]))


def _add_and_prove(h: Harness) -> None:
    h.add_hypothesis(
        title="Any user can read any order",
        bug_class="broken access control",
        target="GET /account?user_id=",
        why="The handler does not check that the account belongs to the session.",
        impact="A user can read another user's card number.",
        test_plan="Ask for user 3's account while signed in as user 1.",
        risk="read_only",
    )
    h.add_evidence(
        kind="request",
        summary="Session 1 received user 3's card number from /account",
        reference="GET /account?session=1&user_id=3",
        hypothesis_id="H-1",
    )
    h.prove_hypothesis("H-1", "User 1 can read user 3's card by changing user_id.", ["E-1"])


def _set_report(h: Harness, *, severity: str = "high") -> None:
    h.set_field(
        "report",
        json.dumps(
            {
                "title": "Any user can read another user's card",
                "severity": severity,
                "summary": "The account endpoint trusts the user_id query parameter.",
                "steps": [
                    "Sign in as user 1.",
                    "Request /account?user_id=3.",
                    "Observe user 3's card.",
                ],
                "impact": "A customer can read another customer's card number.",
                "fix": "Check that the requested account belongs to the session before returning it.",
                "verification": "Repeat the request and expect 403.",
                "hypothesis_id": "H-1",
                "evidence_ids": ["E-1"],
                "private": True,
            }
        ),
    )


def test_set_field_by_item_id_and_redaction_requires_bool(tmp_path):
    h = Harness(tmp_path)
    h.init()
    h.add_hypothesis(
        title="Read another invoice",
        bug_class="broken access control",
        target="GET /invoices/{id}",
        why="No owner check.",
        impact="Read another customer invoice.",
        test_plan="Request invoice 2 as user 1.",
    )
    h.add_evidence(
        kind="request",
        summary="User 1 got invoice 2",
        reference="GET /invoices/2",
        hypothesis_id="H-1",
    )
    assert h.case()["evidence"][0]["redacted"] is False
    out = h.set_field("evidence.E-1.redacted", "true")
    assert "Gate:" in out
    assert h.case()["evidence"][0]["redacted"] is True
    with pytest.raises(HarnessError, match="Only evidence"):
        h.set_field("evidence.E-1.reference", "GET /invoices/2")
    with pytest.raises(HarnessError, match="Only evidence"):
        h.set_field("evidence", json.dumps([]))
    with pytest.raises(HarnessError, match="no item with id"):
        h.set_field("evidence.E-9.redacted", "true")
    with pytest.raises(HarnessError, match=r"Only evidence\.<id>\.redacted"):
        h.set_field("evidence.redacted", "true")
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field("approvals.A-1.decision", "approved")
    with pytest.raises(HarnessError, match="hypotheses are changed"):
        h.set_field("hypotheses.H-1.risk", "read_only")
    with pytest.raises(HarnessError, match="hypotheses are changed"):
        h.set_field("hypotheses", "null")
    with pytest.raises(HarnessError, match="dedicated commands"):
        h.add_item("hypotheses", '{"title": "fake", "status": "proven"}')
    with pytest.raises(HarnessError, match="redacted must be true or false"):
        h.add_evidence(kind="log", summary="x", redacted="false")  # type: ignore[arg-type]
    with pytest.raises(HarnessError, match="must be true or false"):
        h.set_field("report.private", "yes")
    with pytest.raises(HarnessError, match="must be a JSON object"):
        h.set_field("report", "text")
    with pytest.raises(HarnessError, match="must be a list"):
        h.set_field("scope.allow", '"http://evil.test"')
    with pytest.raises(HarnessError, match="unknown case field"):
        h.set_field("surprise", "x")
    assert len(h.case()["evidence"]) == 1


def test_gate_edge_cases():
    from kaiken.gates import pick_approval, retest_weak_property, scope_budget

    assert scope_budget({"scope": {"budget": {"max_requests": True}}}).ok is False
    assert scope_budget({"scope": {"budget": {"max_requests": 1}}}).ok is True

    case = {"hypotheses": [{"id": "H-1", "risk": "write", "status": "dropped"}], "approvals": []}
    assert pick_approval(case).ok is True
    case["hypotheses"][0]["status"] = "open"
    assert pick_approval(case).ok is False

    weak = retest_weak_property(
        {"retest": {"outcome": "reproduced", "poc_passed": True, "property_passed": True}}
    )
    assert weak.ok is False and weak.level == "warn"
    good = retest_weak_property(
        {"retest": {"outcome": "not_reproduced", "poc_passed": False, "property_passed": True}}
    )
    assert good.ok is True


def test_store_rejects_path_like_ids(tmp_path):
    h = Harness(tmp_path)
    h.init()
    for bad in ("..", ".", "../x", "a/b", ""):
        with pytest.raises(HarnessError, match="invalid"):
            h.store.run_path(bad)
        with pytest.raises(HarnessError, match="invalid"):
            h.store.case_path(bad)


def test_every_playbook_gate_has_a_checker():
    for stage in stages():
        for gate in stage["gates"]:
            assert gate["id"] in CHECKERS, f"{stage['id']} names unknown gate {gate['id']}"
    assert len(load_playbook()["stages"]) == 8


def test_cli_init_status_next_and_scope_gate(tmp_path, capsys):
    assert main(["init", "--path", str(tmp_path), "--name", "Demo", "--mode", "guided"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Created case-" in out
    assert (tmp_path / ".kaiken" / "config.json").is_file()

    assert main(["status", "--path", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Gate: BLOCKED (4 blocker(s))" in out
    assert "Stage 1/8: Scope and rules" in out

    assert main(["next", "--path", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Why it matters:" in out
    assert "Checklist:" in out
    assert "Common mistakes:" in out

    assert main(["mode", "pro", "--path", str(tmp_path)]) == EXIT_OK
    capsys.readouterr()
    assert main(["next", "--path", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Why it matters:" not in out
    assert "Checklist:" in out

    assert main(["check", "--path", str(tmp_path)]) == EXIT_ERROR
    capsys.readouterr()
    assert (
        main(["set", "scope.authorization", "Self-owned lab", "--path", str(tmp_path)]) == EXIT_OK
    )
    assert (
        main(["set", "scope.allow", '["http://127.0.0.1:3000"]', "--path", str(tmp_path)])
        == EXIT_OK
    )
    assert main(["set", "scope.budget", '{"max_requests": 40}', "--path", str(tmp_path)]) == EXIT_OK
    assert (
        main(["set", "scope.rules", '["read-only payloads only"]', "--path", str(tmp_path)])
        == EXIT_OK
    )
    assert main(["check", "--path", str(tmp_path)]) == EXIT_OK
    capsys.readouterr()
    assert main(["advance", "--path", str(tmp_path)]) == EXIT_OK
    assert "Map the system" in capsys.readouterr().out


def test_full_engineer_flow_to_verified_retest(tmp_path, capsys):
    h = Harness(tmp_path)
    case = h.init(name="Shop", track="engineer", mode="guided")
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    h.add_hypothesis(
        title="IDOR on account",
        bug_class="broken access control",
        target="GET /account",
        why="No ownership check.",
        impact="Read another user's card.",
        test_plan="Request another user's account.",
    )
    h.advance()
    h.add_evidence(kind="request", summary="User 1 reads user 3's card", hypothesis_id="H-1")
    h.prove_hypothesis("H-1", "User 1 reads user 3's card by changing user_id.", ["E-1"])
    h.advance()
    _set_report(h, severity="medium")
    blocked = h.gate()
    assert not blocked.passed
    assert any("not marked redacted" in c.message for c in blocked.blockers)
    h.set_field("evidence.E-1.redacted", "true")
    assert h.advance().startswith("Advanced to")
    h.set_field(
        "fix",
        json.dumps(
            {"proposal": "Check ownership before returning the row.", "owner": "backend team"}
        ),
    )
    assert h.advance().startswith("Advanced to Verify")
    h.add_evidence(
        kind="response",
        summary="Repeat request after fix returns 404",
        reference="GET /account?user_id=3 -> 404",
    )
    h.set_field(
        "retest",
        json.dumps(
            {
                "security_property": "A session can read only its own account.",
                "revision": "abc1234",
                "outcome": "not_reproduced",
                "poc_passed": False,
                "property_passed": False,
                "evidence_ids": ["E-1"],
            }
        ),
    )
    blocked = h.gate()
    assert not blocked.passed
    assert any("not_reproduced counts only" in c.message for c in blocked.blockers)
    assert any("fresh evidence" in c.message for c in blocked.blockers)
    h.set_field(
        "retest",
        json.dumps({**h.case()["retest"], "property_passed": True, "evidence_ids": ["E-2"]}),
    )
    assert h.advance().startswith("Advanced to Close")
    h.set_field(
        "retro",
        json.dumps(
            {
                "learned": "Ownership checks belong at the data fetch.",
                "pattern": "Retro-only pattern marker",
            }
        ),
    )
    closed = h.advance()
    assert "Case closed" in closed
    assert "Retest outcome: not_reproduced" in closed
    final = h.case()
    assert final["status"] == "closed"
    assert case["id"] == final["id"]

    report = h.report_markdown()
    assert "# Any user can read another user's card" in report
    assert "IDOR on account" in report
    assert "Outcome: not_reproduced" in report
    assert "Generated by Kaiken" in report
    assert "DRAFT" not in report
    assert "Retro-only pattern marker" not in report

    out_file = tmp_path / "report.md"
    assert main(["export", "--path", str(tmp_path), "--out", str(out_file)]) == EXIT_OK
    assert out_file.read_text(encoding="utf-8") == report


def _prove(h: Harness, hid: str, bug: str, severity: str = "", **prove_kwargs) -> None:
    h.add_hypothesis(
        title=f"Lead {hid}",
        bug_class=bug,
        target=f"GET /{hid}",
        why="Looks exploitable.",
        impact="A real user is harmed.",
        test_plan="Probe it read-only.",
        severity=severity,
    )
    h.add_evidence(
        kind="request",
        summary=f"Probe that proves {hid}",
        reference=f"GET /{hid}",
        hypothesis_id=hid,
        redacted=True,
    )
    eid = h.case()["evidence"][-1]["id"]
    prove_kwargs.setdefault("steps", [f"Probe {hid}."])
    prove_kwargs.setdefault("fix", f"Fix {hid}.")
    prove_kwargs.setdefault("verification", f"Verify {hid}.")
    h.prove_hypothesis(hid, f"{hid} is proven.", [eid], **prove_kwargs)


def test_add_hypothesis_rejects_an_invalid_severity(tmp_path):
    h = Harness(tmp_path)
    h.init()
    _set_scope(h)
    with pytest.raises(HarnessError, match="severity must be one of"):
        h.add_hypothesis(
            title="x",
            bug_class="idor",
            target="GET /x",
            why="y",
            impact="z",
            test_plan="p",
            severity="catastrophic",
        )
    # A valid severity is stored on the hypothesis; omitting it stays valid.
    h.add_hypothesis(
        title="x",
        bug_class="idor",
        target="GET /x",
        why="y",
        impact="z",
        test_plan="p",
        severity="High",
    )
    assert h.case()["hypotheses"][0]["severity"] == "high"
    h.add_hypothesis(
        title="y", bug_class="idor", target="GET /y", why="y", impact="z", test_plan="p"
    )
    assert "severity" not in h.case()["hypotheses"][1]


def test_cli_hypothesis_add_rejects_an_invalid_severity(tmp_path):
    assert main(["init", "--path", str(tmp_path)]) == EXIT_OK
    # argparse rejects an out-of-set choice before the command runs.
    with pytest.raises(SystemExit):
        main(
            [
                "hypothesis",
                "add",
                "--path",
                str(tmp_path),
                "--title",
                "x",
                "--bug-class",
                "idor",
                "--target",
                "GET /x",
                "--why",
                "y",
                "--impact",
                "z",
                "--test-plan",
                "p",
                "--severity",
                "bogus",
            ]
        )


def test_multiple_proven_findings_each_keep_their_own_severity(tmp_path):
    from kaiken.report import findings, findings_json, render_report, sarif_report

    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    _set_scope(h)
    _set_map(h)
    _prove(h, "H-1", "broken access control", severity="low")
    _prove(h, "H-2", "auth bypass", severity="medium")
    _prove(h, "H-3", "info disclosure")  # no severity set
    # The report covers H-1 and raises its effective severity to medium.
    h.set_field(
        "report",
        json.dumps(
            {
                "title": "Three proven issues",
                "severity": "medium",
                "summary": "The app leaks and mis-authorises.",
                "steps": ["Probe H-1.", "Probe H-2.", "Probe H-3."],
                "impact": "Data exposure and account access.",
                "fix": "Add ownership and auth checks and stop leaking config.",
                "verification": "Repeat each probe and expect a block.",
                "hypothesis_id": "H-1",
                "evidence_ids": ["E-1"],
                "private": True,
            }
        ),
    )
    case = h.case()

    found = {item["id"]: item for item in findings(case)}
    assert set(found) == {"H-1", "H-2", "H-3"}
    # The reported finding takes the higher of its own and the report rating.
    assert found["H-1"]["severity"] == "medium"
    assert found["H-1"]["reported"] is True
    assert found["H-2"]["severity"] == "medium"
    assert found["H-2"]["reported"] is False
    assert found["H-3"]["severity"] == "info"

    data = json.loads(findings_json(case))
    sevs = {f["id"]: f["severity"] for f in data["findings"]}
    assert sevs == {"H-1": "medium", "H-2": "medium", "H-3": "info"}

    sarif = json.loads(sarif_report(case))
    results = sarif["runs"][0]["results"]
    levels = {r["properties"]["hypothesis_id"]: r["level"] for r in results}
    assert levels == {"H-1": "warning", "H-2": "warning", "H-3": "note"}

    report = render_report(case)
    assert "## Findings" in report
    # Every proven finding appears as its own section with its real severity.
    assert "### H-1: Lead H-1 (medium)" in report
    assert "### H-2: Lead H-2 (medium)" in report
    assert "### H-3: Lead H-3 (info)" in report
    assert "H-2 is proven." in report
    assert "DRAFT" not in report


def test_single_finding_report_has_no_additional_findings_section(tmp_path):
    from kaiken.report import findings, render_report

    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    _set_scope(h)
    _set_map(h)
    _prove(h, "H-1", "broken access control")
    h.set_field(
        "report",
        json.dumps(
            {
                "title": "One issue",
                "severity": "medium",
                "summary": "s",
                "steps": ["one"],
                "impact": "i",
                "fix": "f",
                "verification": "v",
                "hypothesis_id": "H-1",
                "evidence_ids": ["E-1"],
                "private": True,
            }
        ),
    )
    case = h.case()
    assert len(findings(case)) == 1
    report = render_report(case)
    assert "## Findings" in report and "### H-1: Lead H-1 (medium)" in report
    assert "## Additional proven findings" not in report


def _report_for(h: Harness, hid: str = "H-1", **extra) -> None:
    payload = {
        "title": "An issue",
        "severity": "high",
        "summary": "s",
        "steps": ["one"],
        "impact": "i",
        "fix": "f",
        "verification": "v",
        "hypothesis_id": hid,
        "evidence_ids": ["E-1"],
        "private": True,
    }
    payload.update(extra)
    h.set_field("report", json.dumps(payload))


def test_additional_finding_renders_steps_fix_and_verification_when_set(tmp_path):
    from kaiken.report import findings, render_report

    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    _set_scope(h)
    _prove(h, "H-1", "broken access control", severity="high")
    _prove(
        h,
        "H-2",
        "auth bypass",
        severity="medium",
        steps=["Send GET /H-2.", "Observe the bypass."],
        fix="Enforce the check server-side.",
        verification="Repeat and expect 403.",
    )
    _prove(
        h,
        "H-3",
        "info disclosure",
        severity="low",
        steps=None,
        fix="",
        verification="",
    )  # no triage fields
    _report_for(h, "H-1")
    case = h.case()

    by_id = {item["id"]: item for item in findings(case)}
    assert by_id["H-2"]["steps"] == ["Send GET /H-2.", "Observe the bypass."]
    assert by_id["H-2"]["fix"] == "Enforce the check server-side."
    assert by_id["H-2"]["verification"] == "Repeat and expect 403."
    assert by_id["H-3"]["steps"] == [] and by_id["H-3"]["fix"] == ""

    report = render_report(case)
    start = report.index("### H-2: Lead H-2 (medium)")
    section = report[start : report.index("### H-3", start)]
    assert "- **Steps to reproduce:**" in section
    assert "  1. Send GET /H-2." in section
    assert "- **Fix:** Enforce the check server-side." in section
    assert "- **Verification:** Repeat and expect 403." in section
    # H-3 has no triage fields, so it renders without those labels.
    h3 = report[report.index("### H-3: Lead H-3 (low)") :]
    assert "Steps to reproduce" not in h3
    assert "- **Fix:**" not in h3


def test_report_coverage_renders_only_when_set(tmp_path):
    from kaiken.report import findings_json, render_report

    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    _set_scope(h)
    _prove(h, "H-1", "broken access control", severity="high")
    _report_for(h, "H-1")
    # No coverage: no section, and findings.json carries an empty list.
    report = render_report(h.case())
    assert "## Coverage and limits" not in report
    assert json.loads(findings_json(h.case()))["coverage"] == []

    h.set_field(
        "report.coverage",
        json.dumps(["Tested GET /orders and /account for IDOR", "Skipped the admin UI; no access"]),
    )
    case = h.case()
    report = render_report(case)
    assert "## Coverage and limits" in report
    assert "not a clean bill of health" in report
    assert "- Tested GET /orders and /account for IDOR" in report
    assert "- Skipped the admin UI; no access" in report
    assert json.loads(findings_json(case))["coverage"] == [
        "Tested GET /orders and /account for IDOR",
        "Skipped the admin UI; no access",
    ]


def test_report_coverage_must_be_a_list(tmp_path):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    _set_scope(h)
    with pytest.raises(HarnessError, match=r"report\.coverage must be a list"):
        h.set_field("report.coverage", json.dumps("just a string"))


def test_cli_prove_accepts_optional_steps_fix_and_verification(tmp_path):
    assert main(["init", "--path", str(tmp_path)]) == EXIT_OK
    h = Harness(tmp_path)
    h.add_hypothesis(
        title="Read another invoice",
        bug_class="broken access control",
        target="GET /invoices/{id}",
        why="No owner check.",
        impact="Read another invoice.",
        test_plan="Request invoice 2 as user 1.",
    )
    h.add_evidence(
        kind="request", summary="User 1 got invoice 2", hypothesis_id="H-1", redacted=True
    )
    assert (
        main(
            [
                "prove",
                "--path",
                str(tmp_path),
                "H-1",
                "--proof",
                "User 1 read invoice 2.",
                "--evidence",
                "E-1",
                "--step",
                "Sign in as user 1.",
                "--step",
                "Request /invoices/2.",
                "--fix",
                "Check invoice ownership.",
                "--verification",
                "Repeat and expect 403.",
            ]
        )
        == EXIT_OK
    )
    hyp = Harness(tmp_path).case()["hypotheses"][0]
    assert hyp["status"] == "proven"
    assert hyp["steps"] == ["Sign in as user 1.", "Request /invoices/2."]
    assert hyp["fix"] == "Check invoice ownership."
    assert hyp["verification"] == "Repeat and expect 403."


def test_bounty_track_can_skip_optional_fix_and_retest(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Bounty", track="bounty", mode="pro")
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    h.add_hypothesis(
        title="IDOR",
        bug_class="broken access control",
        target="GET /account",
        why="Missing ownership check.",
        impact="Read other accounts.",
        test_plan="Request another account.",
    )
    h.advance()
    h.add_evidence(kind="request", summary="Read another account", hypothesis_id="H-1")
    h.prove_hypothesis("H-1", "Another account is readable.", "E-1")
    h.advance()
    _set_report(h, severity="medium")
    h.set_field("evidence.E-1.redacted", "true")
    h.advance()
    assert h.case()["stage"] == "fix"
    assert "Skipped" in h.advance(skip="bounty report only")
    assert h.case()["stage"] == "retest"
    assert "Skipped" in h.advance(skip="bounty report only")
    assert h.case()["stage"] == "retro"
    h.set_field("retro", json.dumps({"learned": "Check ownership tests early."}))
    gate = h.gate()
    assert gate.passed
    assert [c.id for c in gate.warnings] == ["retro.pattern"]
    assert "Case closed" in h.advance()
    assert len(h.case()["skipped"]) == 2


def test_engineer_track_cannot_skip_and_harness_fields_stay_locked(tmp_path):
    h = Harness(tmp_path)
    h.init(track="engineer")
    with pytest.raises(HarnessError, match="required"):
        h.advance(skip="no time")
    for field in ("stage", "status", "approvals", "skipped", "usage"):
        with pytest.raises(HarnessError, match="managed by the harness"):
            h.set_field(field, "x")
        with pytest.raises(HarnessError, match="managed by the harness"):
            h.add_item(field, "x")


def test_prove_requires_existing_evidence(tmp_path):
    h = Harness(tmp_path)
    h.init(track="engineer")
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    h.add_hypothesis(
        title="IDOR",
        bug_class="broken access control",
        target="GET /account",
        why="No owner check.",
        impact="Read other accounts.",
        test_plan="Request another account.",
    )
    with pytest.raises(HarnessError, match="missing evidence E-9"):
        h.prove_hypothesis("H-1", "Proof sentence", ["E-9"])
    with pytest.raises(HarnessError, match="no hypothesis"):
        h.add_evidence(kind="log", summary="x", hypothesis_id="H-9")
    assert h.case()["evidence"] == []
    assert h.case()["hypotheses"][0]["status"] == "open"


def test_approval_requires_the_person_who_approved(tmp_path):
    h = Harness(tmp_path)
    h.init()
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    h.add_hypothesis(
        title="Price change",
        bug_class="business logic",
        target="POST /cart",
        why="Negative quantity.",
        impact="Lower total.",
        test_plan="Send -1.",
        risk="write",
    )
    with pytest.raises(HarnessError, match="approved_by"):
        h.approve("H-1", "Lab test")
    assert not h.gate().passed
    h.approve("H-1", "Lab test", approved_by="Mantaka")
    assert h.gate().passed
    assert h.case()["approvals"][0]["approved_by"] == "Mantaka"


def test_generic_add_assigns_unique_auto_ids(tmp_path):
    h = Harness(tmp_path)
    h.init()
    case = h.case()
    from kaiken.store import Store

    Store.add_item(
        case,
        "hypotheses",
        [{"title": "A"}, {"title": "B"}],
    )
    assert [item["id"] for item in case["hypotheses"]] == ["H-1", "H-2"]
    assert all(item["status"] == "open" for item in case["hypotheses"])


def test_hypothesis_review_gates(tmp_path):
    h = Harness(tmp_path)
    h.init(track="engineer")
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    h.add_hypothesis(
        title="Active test",
        bug_class="business logic",
        target="POST /cart",
        why="Negative quantity may reduce total.",
        impact="Price manipulation.",
        test_plan="Send a negative quantity.",
        risk="active",
    )
    blocked = h.gate()
    assert not blocked.passed
    assert any(
        "Active or write tests need recorded approval" in c.message for c in blocked.blockers
    )
    h.approve("H-1", "User approved the active test on the local lab", approved_by="Mantaka")
    assert h.gate().passed
    h.advance()
    h.resolve_hypothesis("H-1", "not_reproduced", "Server rejects negative quantities.")
    # A negative result never passes the prove gate: close the case honestly instead.
    blocked = h.gate()
    assert not blocked.passed
    assert any(
        c.id == "prove.proven" and "No hypothesis is proven" in c.message for c in blocked.blockers
    )
    assert "Case closed" in h.close("The only lead was ruled out on the lab target.")


def test_close_and_new_case(tmp_path):
    h = Harness(tmp_path)
    first = h.init(name="First")
    with pytest.raises(HarnessError, match="reason"):
        h.close("  ")
    assert h.close("No exploitable issue found in scope").startswith("Case closed")
    assert h.case()["status"] == "closed"
    second = h.new_case(title="Second")
    assert second["id"] != first["id"]
    assert h.case()["id"] == second["id"]
    assert h.case()["status"] == "open"


def test_closed_inconclusive_case_renders_honest_outcome_report(tmp_path):
    from kaiken.report import export_content, render_report

    h = Harness(tmp_path)
    h.init(track="engineer")
    _set_scope(h)
    h.add_hypothesis(
        title="Public auth surface",
        bug_class="access control",
        target="GET /login",
        why="The login route may expose state.",
        impact="Account takeover.",
        test_plan="Fetch the login route read-only.",
    )
    h.resolve_hypothesis("H-1", "inconclusive", "Only the SPA shell loaded; no API was reached.")
    h.close(
        "Saw only the SPA shell at / and /login. Registration and password reset were not checked."
    )

    report = render_report(h.case())
    # The honest outcome report, not the empty proof template.
    assert "Closed with no finding proven" in report
    assert "DRAFT: gates not passed" not in report
    assert "## Steps to reproduce" not in report
    # Status, close reason, the resolved hypothesis, coverage and scope all appear.
    assert "**Status:** closed" in report
    assert "Registration and password reset were not checked" in report
    assert "**H-1** [inconclusive] Public auth surface" in report
    assert "Only the SPA shell loaded; no API was reached." in report
    assert "## Coverage" in report
    assert "Self-owned test range" in report
    # No empty "Not recorded." proof sections before the hypotheses block.
    assert "Not recorded." not in report.split("## Hypotheses")[0]
    # Exporting markdown produces the same honest report.
    assert export_content(h.case(), "md") == report


def test_closed_report_shows_requests_turns_time_and_scope():
    from kaiken.report import render_report

    case = {
        "id": "case-x",
        "status": "closed",
        "stage": "prove",
        "track": "bounty",
        "title": "Range scan",
        "close_reason": "Shell only; API not reached.",
        "target": {"name": "app", "kind": "web", "url": "https://app.example"},
        "scope": {
            "allow": ["https://app.example"],
            "deny": ["api.app.example"],
            "authorization": "owner ok",
        },
        "usage": {"http_requests": 2, "turns": 20, "started_at": "2026-12-23T19:03:10+00:00"},
        "closed_at": "2026-12-23T19:03:52+00:00",
        "hypotheses": [
            {"id": "H-1", "status": "inconclusive", "title": "auth", "bug_class": "access-control"},
        ],
        "report": {},
    }
    report = render_report(case)
    assert "- HTTP requests: 2" in report
    assert "- Model turns: 20" in report
    assert "- Time: 42 seconds" in report
    assert "- In scope: https://app.example" in report
    assert "- Out of scope: api.app.example" in report
    assert "- Authorisation: owner ok" in report


def test_install_all_writes_valid_configs_and_keeps_existing_entries(tmp_path, capsys):
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"other": {"command": "x"}}}), encoding="utf-8"
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps({"mcp": {"servers": {"other": {"type": "local", "command": ["y"]}}}}),
        encoding="utf-8",
    )
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text('model = "example"\n', encoding="utf-8")
    assert main(["install", "all", "--path", str(tmp_path)]) == EXIT_OK
    capsys.readouterr()

    claude = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert "other" in claude["mcpServers"]
    expected_command = [sys.executable, "-I", "-m", "kaiken", "mcp", str(tmp_path.resolve())]
    assert claude["mcpServers"]["kaiken"]["command"] == expected_command[0]
    assert claude["mcpServers"]["kaiken"]["args"] == expected_command[1:]

    opencode = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))
    assert "other" in opencode["mcp"]["servers"]
    assert opencode["mcp"]["servers"]["kaiken"]["type"] == "local"
    assert opencode["mcp"]["servers"]["kaiken"]["command"] == expected_command
    # Without this a slow start loses OpenCode's protocol probe and all tools with it.
    assert opencode["mcp"]["servers"]["kaiken"]["protocol"] == "legacy"

    codex = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert 'model = "example"' in codex
    assert "[mcp_servers.kaiken]" in codex
    assert tmp_path.as_posix().replace("/", "\\\\") in codex or str(tmp_path.resolve()) in codex

    for rel in (
        ".claude/skills/kaiken/SKILL.md",
        ".opencode/skills/kaiken/SKILL.md",
        ".agents/skills/kaiken/SKILL.md",
    ):
        assert (tmp_path / rel).read_text(encoding="utf-8").startswith("---\nname: kaiken")

    # Installing again is safe and does not duplicate the Codex table.
    assert main(["install", "codex", "--path", str(tmp_path)]) == EXIT_OK
    codex_again = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert codex_again.count("[mcp_servers.kaiken]") == 1


def test_install_keeps_extra_kaiken_entry_keys_and_skill_frontmatter_is_yaml(tmp_path):
    import yaml

    from kaiken.install import skill_text

    frontmatter = skill_text().split("---", 2)[1]
    parsed = yaml.safe_load(frontmatter)
    assert parsed["name"] == "kaiken"
    assert "harness: scope" in parsed["description"]

    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "kaiken": {"command": "old", "args": [], "env": {"MY_FLAG": "1"}},
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps(
            {"mcp": {"servers": {"kaiken": {"type": "local", "command": ["old"], "env": ["A=1"]}}}}
        ),
        encoding="utf-8",
    )
    assert main(["install", "claude", "opencode", "--path", str(tmp_path)]) == EXIT_OK
    claude = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert "env" not in claude["mcpServers"]["kaiken"]
    assert set(claude["mcpServers"]["kaiken"]) == {"type", "command", "args"}
    assert claude["mcpServers"]["kaiken"]["type"] == "stdio"
    opencode = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))
    assert "env" not in opencode["mcp"]["servers"]["kaiken"]
    assert "-I" in claude["mcpServers"]["kaiken"]["args"]


def test_install_honours_kaiken_bin_override(tmp_path, monkeypatch):
    monkeypatch.setenv("KAIKEN_BIN", r"C:\opt\kaiken\kaiken.exe")
    assert main(["install", "claude", "--path", str(tmp_path)]) == EXIT_OK
    claude = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    server = claude["mcpServers"]["kaiken"]
    assert server["command"] == r"C:\opt\kaiken\kaiken.exe"
    assert server["args"] == ["mcp", str(tmp_path.resolve())]


def test_install_does_not_edit_opencode_jsonc(tmp_path):
    (tmp_path / "opencode.jsonc").write_text("{ // comment\n}\n", encoding="utf-8")
    h = Harness(tmp_path)
    h.init()
    from kaiken.install import install

    lines = install(tmp_path, ["opencode"])
    assert any("opencode.jsonc found" in line for line in lines)
    assert not (tmp_path / "opencode.json").exists()
    assert (tmp_path / ".opencode/skills/kaiken/SKILL.md").is_file()


def test_install_refuses_invalid_config_and_leaves_it_unchanged(tmp_path):
    from kaiken.install import install

    h = Harness(tmp_path)
    h.init()
    bad_json = '{"mcpServers": {broken'
    (tmp_path / ".mcp.json").write_text(bad_json, encoding="utf-8")
    with pytest.raises(HarnessError, match="not valid JSON"):
        install(tmp_path, ["claude"])
    assert (tmp_path / ".mcp.json").read_text(encoding="utf-8") == bad_json
    assert not (tmp_path / ".claude").exists()

    (tmp_path / ".codex").mkdir()
    bad_toml = "model = \n"
    (tmp_path / ".codex" / "config.toml").write_text(bad_toml, encoding="utf-8")
    with pytest.raises(HarnessError, match="not valid TOML"):
        install(tmp_path, ["codex"])
    assert (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8") == bad_toml


def test_install_updates_codex_entry_and_keeps_other_tables(tmp_path):
    import tomllib

    from kaiken.install import install

    h = Harness(tmp_path)
    h.init()
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'model = "example"\n\n[mcp_servers.kaiken]\ncommand = "old"\nargs = ["mcp", "C:\\\\old"]\n\n'
        '[profiles.work]\nmodel = "other"\n',
        encoding="utf-8",
    )
    lines = install(tmp_path, ["codex"])
    assert any("updated kaiken entry" in line for line in lines)
    text = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    parsed = tomllib.loads(text)
    assert parsed["model"] == "example"
    assert parsed["profiles"]["work"]["model"] == "other"
    entry = parsed["mcp_servers"]["kaiken"]
    assert entry["command"] == sys.executable
    assert entry["args"] == ["-I", "-m", "kaiken", "mcp", str(tmp_path.resolve())]
    assert text.count("[mcp_servers.kaiken]") == 1


def test_approval_fingerprint_history_recheck_and_close_guard(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Shop", track="engineer", mode="guided")
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    h.add_hypothesis(
        title="Price can go negative",
        bug_class="business logic",
        target="POST /orders",
        why="Quantity is not checked.",
        impact="Free order.",
        test_plan="Post quantity -1.",
        risk="active",
    )
    h.approve("H-1", "User approved the active test", approved_by="Mantaka")
    assert h.gate().passed

    # An approval without the current hypothesis fingerprint is not valid.
    case = h.case()
    case["approvals"][0].pop("hypothesis_fingerprint")
    h.store.save_case(case)
    assert not h.gate().passed
    h.approve("H-1", "User approved again", approved_by="Mantaka")
    assert h.gate().passed

    h.advance()
    h.add_evidence(kind="request", summary="Total is negative", hypothesis_id="H-1")
    h.prove_hypothesis("H-1", "Negative quantity gives a negative total.", ["E-1"])
    h.advance()
    _set_report(h, severity="medium")
    h.set_field("evidence.E-1.redacted", "true")
    h.advance()
    assert h.case()["stage"] == "fix"

    # Earlier gates are re-checked on every advance.
    h.set_field("report.private", "false")
    with pytest.raises(HarnessError, match="Earlier stage gate no longer passes"):
        h.advance()
    h.set_field("report.private", "true")
    h.set_field(
        "fix",
        json.dumps({"proposal": "Validate quantity.", "owner": "orders team", "applied": True}),
    )
    with pytest.raises(HarnessError, match="Gate blocked"):
        h.advance()
    h.set_field("fix", json.dumps({**h.case()["fix"], "applied": False}))
    assert h.advance().startswith("Advanced to Verify")

    h.add_evidence(kind="response", summary="Retest shows the bug still works")
    h.set_field(
        "retest",
        json.dumps(
            {
                "security_property": "Order total cannot be negative.",
                "revision": "abc1234",
                "outcome": "reproduced",
                "poc_passed": True,
                "property_passed": False,
                "evidence_ids": ["E-2"],
            }
        ),
    )
    assert h.advance().startswith("Advanced to Close")
    h.set_field("retro", json.dumps({"learned": "Validate totals server side."}))
    with pytest.raises(HarnessError, match="cannot close as fixed"):
        h.advance()
    assert h.case()["status"] == "open"
    assert "Case closed" in h.close("Fix did not hold; issue reproduced in retest.")


def test_report_draft_withholds_unredacted_evidence_and_other_leads(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Shop", track="engineer", mode="guided")
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    _add_and_prove(h)
    h.add_hypothesis(
        title="Other unproven lead",
        bug_class="injection",
        target="GET /search",
        why="Maybe SQLi.",
        impact="Maybe data leak.",
        test_plan="Try a quote.",
    )
    h.advance()
    _set_report(h, severity="medium")
    draft = h.report_markdown()
    assert "DRAFT: gates not passed" in draft
    assert "summary withheld until redacted" in draft
    assert "Other unproven lead" not in draft
    assert "Session 1 received user 3" not in draft

    h.set_field("evidence.E-1.redacted", "true")
    final = h.report_markdown()
    assert "DRAFT" not in final
    assert "Session 1 received user 3" in final
    assert "Other unproven lead" not in final


def test_report_gate_rejects_secret_patterns_in_evidence(tmp_path):
    h = Harness(tmp_path)
    h.init()
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    h.add_hypothesis(
        title="Leaked key",
        bug_class="secret exposure",
        target="GET /debug",
        why="Debug page prints env.",
        impact="Cloud access.",
        test_plan="Fetch /debug.",
    )
    with pytest.raises(HarnessError, match="secret"):
        h.add_evidence(
            kind="response",
            summary="Response included AKIAABCDEFGHIJKLMNOP",
            hypothesis_id="H-1",
            redacted=True,
        )
    h.add_evidence(
        kind="response",
        summary="Response included a cloud access key.",
        hypothesis_id="H-1",
        redacted=True,
    )
    # Simulate a case recorded by an older version where evidence was added first.
    case = h.case()
    case["evidence"][0]["summary"] = "Response included AKIAABCDEFGHIJKLMNOP"
    h.store.save_case(case)
    h.prove_hypothesis("H-1", "The debug page leaks an access key.", ["E-1"])
    h.advance()
    h.advance()
    _set_report(h)
    gate = h.gate()
    assert not gate.passed
    assert any("looks like it contains a secret" in c.message for c in gate.blockers)


def test_corrupted_case_files_are_skipped_and_do_not_block_new_case(tmp_path, capsys):
    h = Harness(tmp_path)
    h.init(name="Good")
    cases_dir = tmp_path / ".kaiken" / "cases"
    (cases_dir / "broken.json").write_text("{not json", encoding="utf-8")
    (cases_dir / "binary.json").write_bytes(b"\xff\xfe\x00")
    assert [case["title"] for case in h.list_cases()] == ["Good"]
    created = h.new_case(title="Next")
    assert created["title"] == "Next"
    assert set(h.store.broken_case_files()) == {"broken.json", "binary.json"}
    capsys.readouterr()
    assert main(["cases", "--path", str(tmp_path)]) == EXIT_OK
    captured = capsys.readouterr()
    assert "broken.json" in captured.err and "binary.json" in captured.err


def test_parallel_edits_do_not_lose_updates(tmp_path, monkeypatch):
    import time
    from concurrent.futures import ThreadPoolExecutor

    from kaiken.store import Store

    h = Harness(tmp_path)
    h.init()
    original = Store.save_case

    def slow_save(self, case):
        time.sleep(0.01)
        original(self, case)

    monkeypatch.setattr(Store, "save_case", slow_save)

    def add(index: int) -> str:
        return Harness(tmp_path).add_evidence(kind="log", summary=f"parallel item {index}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(add, range(16)))
    evidence = h.case()["evidence"]
    assert len(evidence) == 16
    assert len({item["id"] for item in evidence}) == 16


def test_lone_surrogates_are_sanitized_before_saving(tmp_path):
    h = Harness(tmp_path)
    h.init()
    h.add_evidence(kind="log", summary="broken \ud800 mark")
    reopened = Harness(tmp_path).case()
    assert len(reopened["evidence"]) == 1
    summary = reopened["evidence"][0]["summary"]
    assert "\ud800" not in summary
    assert "mark" in summary


def test_install_refuses_symlinked_config(tmp_path):
    from kaiken.install import install

    target = tmp_path / "real-config.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / ".mcp.json"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not available for this user")
    h = Harness(tmp_path)
    h.init()
    with pytest.raises(HarnessError, match="symlink"):
        install(tmp_path, ["claude"])
    assert target.read_text(encoding="utf-8") == "{}"


def test_cli_case_json_and_invalid_field_errors(tmp_path, capsys):
    h = Harness(tmp_path)
    h.init(name="Case JSON")
    _set_scope(h)
    capsys.readouterr()
    assert main(["case", "--path", str(tmp_path)]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["title"] == "Case JSON"
    assert data["scope"]["authorization"] == "Self-owned test range"
    assert main(["set", "report.private", "yes", "--path", str(tmp_path)]) == EXIT_ERROR
    assert "must be true or false" in capsys.readouterr().err


def test_cli_cases_new_and_use(tmp_path, capsys):
    first = Harness(tmp_path)
    first_id = first.init(name="One")["id"]
    capsys.readouterr()
    assert (
        main(
            ["new", "--path", str(tmp_path), "--title", "Two", "--track", "bounty", "--mode", "pro"]
        )
        == EXIT_OK
    )
    assert "Created and activated case-" in capsys.readouterr().out
    assert main(["cases", "--path", str(tmp_path)]) == EXIT_OK
    listing = capsys.readouterr().out
    assert "Two" in listing and "*" in listing
    assert main(["use", "--path", str(tmp_path), first_id]) == EXIT_OK
    assert capsys.readouterr().out.startswith("Active case:")
    assert Harness(tmp_path).case()["title"] == "One"


# ---- v0.2 approvals, exports and extra host installers --------------------


def test_scope_wide_approval_grants(tmp_path):
    from kaiken.gates import is_approved, pick_approval

    h = Harness(tmp_path)
    h.init()
    for title, risk in (("Active", "active"), ("Write", "write"), ("Read", "read_only")):
        h.add_hypothesis(
            title=title,
            bug_class="business logic",
            target="POST /cart",
            why="w",
            impact="i",
            test_plan="p",
            risk=risk,
        )
    case = h.case()
    assert not is_approved(case, "H-1")
    assert not is_approved(case, "H-2")
    assert pick_approval(case).ok is False

    h.approve("active-tests", "Scan approved active tests", approved_by="Mantaka")
    case = h.case()
    approval = case["approvals"][-1]
    assert approval["scope"] == "active-tests"
    assert "hypothesis_fingerprint" not in approval
    assert is_approved(case, "H-1") is True
    assert is_approved(case, "H-2") is False
    assert is_approved(case, "H-3") is False
    assert pick_approval(case).ok is False

    h.approve("write-tests", "Scan approved write tests", approved_by="Mantaka")
    case = h.case()
    assert is_approved(case, "H-1") is True
    assert is_approved(case, "H-2") is True
    assert is_approved(case, "H-3") is False
    assert is_approved(case, "write-tests") is False
    assert is_approved(case, "http-write") is False
    assert pick_approval(case).ok is True

    h.approve("http-write", "Write HTTP approved", approved_by="Mantaka")
    assert is_approved(h.case(), "http-write") is True
    with pytest.raises(HarnessError, match="approval scope must be a hypothesis id"):
        h.approve("all-tests", "Not a real scope", approved_by="Mantaka")
    with pytest.raises(HarnessError, match="approved_by"):
        h.approve("active-tests", "No person named")


def test_export_formats_json_csv_sarif(tmp_path, capsys):
    from kaiken import __version__
    from kaiken.report import export_content

    h = Harness(tmp_path)
    h.init(track="engineer")
    _set_scope(h)
    h.advance()
    _set_map(h)
    h.advance()
    _add_and_prove(h)
    h.set_field("evidence.E-1.redacted", "true")
    _set_report(h)
    h.add_hypothesis(
        title="Second lead without report",
        bug_class="information disclosure",
        target="GET /debug",
        why="Debug page may leak environment.",
        impact="Secrets leak.",
        test_plan="Request /debug.",
    )
    h.add_evidence(
        kind="log",
        summary="raw secret summary",
        reference="GET /debug",
        hypothesis_id="H-2",
    )
    h.prove_hypothesis("H-2", "The debug page lists environment values.", ["E-2"])

    json_path = tmp_path / "findings.json"
    assert main(["export", "--path", str(tmp_path), "--out", str(json_path)]) == EXIT_OK
    capsys.readouterr()
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["case_id"] == h.case()["id"]
    assert payload["status"] == "open"
    assert [item["id"] for item in payload["findings"]] == ["H-1", "H-2"]
    first, second = payload["findings"]
    assert first["title"] == "Any user can read any order"
    assert first["severity"] == "high"
    assert first["reported"] is True
    assert first["proof"] == "User 1 can read user 3's card by changing user_id."
    assert first["evidence_ids"] == ["E-1"]
    assert first["evidence"][0]["redacted"] is True
    assert "card number" in first["evidence"][0]["summary"]
    assert second["severity"] == "info"
    assert second["reported"] is False
    assert second["evidence"][0]["redacted"] is False
    assert second["evidence"][0]["summary"] == ""
    assert second["evidence"][0]["reference"] == ""

    sarif_path = tmp_path / "findings.sarif"
    assert main(["export", "--path", str(tmp_path), "--out", str(sarif_path)]) == EXIT_OK
    capsys.readouterr()
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Kaiken"
    assert driver["version"] == __version__
    assert driver["informationUri"] == "https://github.com/GotiqLab/kaiken"
    assert [rule["id"] for rule in driver["rules"]] == [
        "kaiken-broken-access-control",
        "kaiken-information-disclosure",
    ]
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "kaiken-broken-access-control"
    assert results[0]["level"] == "error"
    assert results[0]["message"]["text"].startswith("Any user can read any order")
    assert "changing user_id" in results[0]["message"]["text"]
    assert results[0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == (
        "GET /account?user_id="
    )
    assert results[0]["properties"]["case_id"] == payload["case_id"]
    assert results[0]["properties"]["hypothesis_id"] == "H-1"
    assert results[0]["properties"]["severity"] == "high"
    assert results[0]["properties"]["reported"] is True
    assert results[0]["properties"]["evidence_ids"] == ["E-1"]
    assert results[1]["level"] == "note"
    assert results[1]["properties"]["severity"] == "info"
    assert results[1]["properties"]["reported"] is False

    csv_path = tmp_path / "findings.csv"
    assert main(["export", "--path", str(tmp_path), "--out", str(csv_path)]) == EXIT_OK
    capsys.readouterr()
    import csv

    rows = list(csv.DictReader(csv_path.read_text(encoding="utf-8").splitlines()))
    assert list(rows[0].keys()) == [
        "id",
        "title",
        "severity",
        "status",
        "severity_reason",
        "cwe",
        "cvss",
        "cvss_score",
        "cvss_rating",
        "bug_class",
        "target",
        "file",
        "line",
        "impact",
        "proof",
        "steps",
        "fix",
        "verification",
        "evidence_ids",
        "evidence",
        "reported",
        "retest_outcome",
        "draft",
        "tool_version",
        "schema_version",
        "generated_at",
    ]
    assert rows[0]["id"] == "H-1"
    assert rows[0]["title"] == "Any user can read any order"
    assert rows[0]["severity"] == "high"
    assert rows[0]["status"] == "proven"
    assert rows[0]["bug_class"] == "broken access control"
    assert rows[0]["evidence_ids"] == "E-1"
    assert rows[0]["reported"] == "true"
    assert rows[0]["draft"] == "true"
    assert rows[0]["tool_version"] == __version__
    assert rows[1]["id"] == "H-2"
    assert rows[1]["severity"] == "info"
    assert rows[1]["reported"] == "false"

    override = tmp_path / "out.html"
    assert (
        main(["export", "--path", str(tmp_path), "--out", str(override), "--format", "json"])
        == EXIT_OK
    )
    capsys.readouterr()
    assert json.loads(override.read_text(encoding="utf-8"))["findings"][0]["id"] == "H-1"

    with pytest.raises(HarnessError, match="unknown export format"):
        export_content(h.case(), "xml")
    with pytest.raises(HarnessError, match="unknown export format"):
        h.export(tmp_path / "out.xml", fmt="xml")


def test_install_cursor_gemini_copilot_windsurf_and_universal(tmp_path, capsys):
    from kaiken.install import skill_text

    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other": {"command": "x"},
                    "kaiken": {"command": "old", "args": [], "env": {"KEEP": "1"}},
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".gemini").mkdir()
    (tmp_path / ".gemini" / "settings.json").write_text(
        json.dumps({"theme": "dark", "mcpServers": {"other": {"command": "y"}}}),
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"other": {"command": "x"}}}), encoding="utf-8"
    )
    code = main(
        [
            "install",
            "cursor",
            "gemini",
            "copilot",
            "windsurf",
            "agents",
            "--path",
            str(tmp_path),
        ]
    )
    assert code == EXIT_OK
    out = capsys.readouterr().out
    expected_command = [sys.executable, "-I", "-m", "kaiken", "mcp", str(tmp_path.resolve())]

    cursor = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert "other" in cursor["mcpServers"]
    entry = cursor["mcpServers"]["kaiken"]
    assert entry["command"] == expected_command[0]
    assert entry["args"] == expected_command[1:]
    assert "env" not in entry

    gemini = json.loads((tmp_path / ".gemini" / "settings.json").read_text(encoding="utf-8"))
    assert gemini["theme"] == "dark"
    assert "other" in gemini["mcpServers"]
    assert gemini["mcpServers"]["kaiken"]["command"] == expected_command[0]
    assert gemini["mcpServers"]["kaiken"]["args"] == expected_command[1:]

    copilot = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert "other" in copilot["mcpServers"]
    assert copilot["mcpServers"]["kaiken"]["type"] == "stdio"
    assert copilot["mcpServers"]["kaiken"]["command"] == expected_command[0]
    assert copilot["mcpServers"]["kaiken"]["args"] == expected_command[1:]

    skill_path = tmp_path / ".agents" / "skills" / "kaiken" / "SKILL.md"
    assert skill_path.read_text(encoding="utf-8") == skill_text()
    repo_skill = (
        __import__("pathlib").Path(__file__).resolve().parents[1] / "skills" / "kaiken" / "SKILL.md"
    )
    assert repo_skill.read_text(encoding="utf-8") == skill_text()
    for line in (
        "Cursor: MCP server kaiken written to .cursor/mcp.json",
        "Gemini CLI: MCP server kaiken written to .gemini/settings.json",
        "GitHub Copilot: MCP server kaiken written to .mcp.json (type stdio)",
        "Windsurf: skill only",
        "Universal: skill only",
        "Universal skills (.agents): skill at .agents/skills/kaiken/SKILL.md",
    ):
        assert line in out
    assert "npx skills add GotiqLab/kaiken" in skill_text()


def test_install_windsurf_config_line_names_kaiken_mcp_command(tmp_path):
    from kaiken.install import install

    h = Harness(tmp_path)
    h.init()
    lines = install(tmp_path, ["windsurf"])
    config_lines = [line for line in lines if "kaiken mcp" in line]
    assert len(config_lines) == 1
    note = config_lines[0]
    # The note must tell the user the exact command to point Windsurf at.
    assert note.startswith("Windsurf:")
    assert str(tmp_path.resolve()) in note


def test_github_install_command_pins_to_running_version():
    from kaiken import __version__
    from kaiken.browser import BROWSER_INSTALL_HINT
    from kaiken.install import GITHUB_INSTALL_COMMAND

    # The GitHub install hint installs the same version the user already runs,
    # not whatever is on main.
    assert "@v" in GITHUB_INSTALL_COMMAND
    assert __version__ in GITHUB_INSTALL_COMMAND
    assert f"@v{__version__}" in GITHUB_INSTALL_COMMAND
    # The browser hint embeds the pinned command, so it stays consistent.
    assert GITHUB_INSTALL_COMMAND in BROWSER_INSTALL_HINT
    assert f"@v{__version__}" in BROWSER_INSTALL_HINT


def test_install_new_host_refuses_invalid_json(tmp_path):
    from kaiken.install import install

    (tmp_path / ".cursor").mkdir()
    bad_json = '{"mcpServers": {broken'
    (tmp_path / ".cursor" / "mcp.json").write_text(bad_json, encoding="utf-8")
    with pytest.raises(HarnessError, match="not valid JSON"):
        install(tmp_path, ["cursor"])
    assert (tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8") == bad_json
    assert not (tmp_path / ".agents").exists()
