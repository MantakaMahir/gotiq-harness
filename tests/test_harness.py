"""Core harness: stages, gates, reports, CLI and host installs."""

from __future__ import annotations

import json
import sys

import pytest

from gotiq.cli import EXIT_ERROR, EXIT_OK, main
from gotiq.errors import HarnessError
from gotiq.gates import CHECKERS
from gotiq.playbook import load_playbook, stages
from gotiq.service import Harness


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


def _set_report(h: Harness) -> None:
    h.set_field(
        "report",
        json.dumps(
            {
                "title": "Any user can read another user's card",
                "severity": "high",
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
    from gotiq.gates import pick_approval, retest_weak_property, scope_budget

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
    assert (tmp_path / ".gotiq" / "config.json").is_file()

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
    _set_report(h)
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
    assert "Generated by Gotiq" in report
    assert "DRAFT" not in report
    assert "Retro-only pattern marker" not in report

    out_file = tmp_path / "report.md"
    assert main(["export", "--path", str(tmp_path), "--out", str(out_file)]) == EXIT_OK
    assert out_file.read_text(encoding="utf-8") == report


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
    _set_report(h)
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
    from gotiq.store import Store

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
    expected_command = [sys.executable, "-P", "-m", "gotiq", "mcp", str(tmp_path.resolve())]
    assert claude["mcpServers"]["gotiq"]["command"] == expected_command[0]
    assert claude["mcpServers"]["gotiq"]["args"] == expected_command[1:]

    opencode = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))
    assert "other" in opencode["mcp"]["servers"]
    assert opencode["mcp"]["servers"]["gotiq"]["type"] == "local"
    assert opencode["mcp"]["servers"]["gotiq"]["command"] == expected_command

    codex = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert 'model = "example"' in codex
    assert "[mcp_servers.gotiq]" in codex
    assert tmp_path.as_posix().replace("/", "\\\\") in codex or str(tmp_path.resolve()) in codex

    for rel in (
        ".claude/skills/gotiq/SKILL.md",
        ".opencode/skills/gotiq/SKILL.md",
        ".agents/skills/gotiq/SKILL.md",
    ):
        assert (tmp_path / rel).read_text(encoding="utf-8").startswith("---\nname: gotiq")

    # Installing again is safe and does not duplicate the Codex table.
    assert main(["install", "codex", "--path", str(tmp_path)]) == EXIT_OK
    codex_again = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert codex_again.count("[mcp_servers.gotiq]") == 1


def test_install_keeps_extra_gotiq_entry_keys_and_skill_frontmatter_is_yaml(tmp_path):
    import yaml

    from gotiq.install import skill_text

    frontmatter = skill_text().split("---", 2)[1]
    parsed = yaml.safe_load(frontmatter)
    assert parsed["name"] == "gotiq"
    assert "harness: scope" in parsed["description"]

    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "gotiq": {"command": "old", "args": [], "env": {"MY_FLAG": "1"}},
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps(
            {"mcp": {"servers": {"gotiq": {"type": "local", "command": ["old"], "env": ["A=1"]}}}}
        ),
        encoding="utf-8",
    )
    assert main(["install", "claude", "opencode", "--path", str(tmp_path)]) == EXIT_OK
    claude = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert claude["mcpServers"]["gotiq"]["env"] == {"MY_FLAG": "1"}
    opencode = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))
    assert opencode["mcp"]["servers"]["gotiq"]["env"] == ["A=1"]
    assert "-P" in claude["mcpServers"]["gotiq"]["args"]


def test_install_honours_gotiq_bin_override(tmp_path, monkeypatch):
    monkeypatch.setenv("GOTIQ_BIN", r"C:\opt\gotiq\gotiq.exe")
    assert main(["install", "claude", "--path", str(tmp_path)]) == EXIT_OK
    claude = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    server = claude["mcpServers"]["gotiq"]
    assert server["command"] == r"C:\opt\gotiq\gotiq.exe"
    assert server["args"] == ["mcp", str(tmp_path.resolve())]


def test_install_does_not_edit_opencode_jsonc(tmp_path):
    (tmp_path / "opencode.jsonc").write_text("{ // comment\n}\n", encoding="utf-8")
    h = Harness(tmp_path)
    h.init()
    from gotiq.install import install

    lines = install(tmp_path, ["opencode"])
    assert any("opencode.jsonc found" in line for line in lines)
    assert not (tmp_path / "opencode.json").exists()
    assert (tmp_path / ".opencode/skills/gotiq/SKILL.md").is_file()


def test_install_refuses_invalid_config_and_leaves_it_unchanged(tmp_path):
    from gotiq.install import install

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

    from gotiq.install import install

    h = Harness(tmp_path)
    h.init()
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'model = "example"\n\n[mcp_servers.gotiq]\ncommand = "old"\nargs = ["mcp", "C:\\\\old"]\n\n'
        '[profiles.work]\nmodel = "other"\n',
        encoding="utf-8",
    )
    lines = install(tmp_path, ["codex"])
    assert any("updated gotiq entry" in line for line in lines)
    text = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    parsed = tomllib.loads(text)
    assert parsed["model"] == "example"
    assert parsed["profiles"]["work"]["model"] == "other"
    entry = parsed["mcp_servers"]["gotiq"]
    assert entry["command"] == sys.executable
    assert entry["args"] == ["-P", "-m", "gotiq", "mcp", str(tmp_path.resolve())]
    assert text.count("[mcp_servers.gotiq]") == 1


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
    _set_report(h)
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
    _set_report(h)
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
    h.add_evidence(
        kind="response",
        summary="Response included AKIAABCDEFGHIJKLMNOP",
        hypothesis_id="H-1",
        redacted=True,
    )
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
    cases_dir = tmp_path / ".gotiq" / "cases"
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

    from gotiq.store import Store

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
    from gotiq.install import install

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
