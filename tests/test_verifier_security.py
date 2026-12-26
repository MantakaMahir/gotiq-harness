"""Adversarial checks that Kaiken's core security invariants hold in shipped code.

One focused test per invariant. Everything is offline and deterministic: a
scripted provider stands in for any model, a local HTTP target serves scope
tests, and no Docker, network or live target is used. These reassert the
guarantees the harness makes, independently of the module-level test suites.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from kaiken import doctor
from kaiken.cli import EXIT_OK, build_parser, main
from kaiken.errors import HarnessError
from kaiken.loop import (
    OPEN_EGRESS_WARNING,
    SANDBOX_EGRESS_NOTE,
    SHELL_NETWORK_OFF_NOTE,
    run_loop,
)
from kaiken.providers import ModelTurn, Provider
from kaiken.resume import remaining_minutes
from kaiken.service import Harness
from kaiken.setup import setup_project
from kaiken.tools import _http_replay, _http_request


class _CapturingProvider(Provider):
    """A provider that ends a run in one text turn and records the user prompt."""

    def __init__(self) -> None:
        super().__init__("scripted-test")
        self.users: list[str] = []

    def first_turn(self, *, system, user, tools):
        self.users.append(user)
        return ModelTurn(text="done.")

    def next_turn(self, *, results, tools):
        return ModelTurn(text="done.")


def _scoped_harness(tmp_path, allow, budget=None) -> Harness:
    """An initialized case authorized for `allow` with an HTTP request budget."""
    h = Harness(tmp_path)
    h.init(track="engineer")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps(budget or {"max_requests": 5}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def _help_text(capsys, name: str) -> str:
    with pytest.raises(SystemExit):
        build_parser().parse_args([name, "--help"])
    return " ".join(capsys.readouterr().out.split())  # collapse argparse wrapping


# ---- Invariant 1: HTTP scope and replay cannot bypass scope or budget -------


def test_http_scope_and_replay_cannot_bypass_scope_or_budget(tmp_path, http_server):
    h = _scoped_harness(tmp_path, [f"{http_server.url}/api"], {"max_requests": 1})

    # An in-scope GET works and spends the single-request budget.
    out = _http_request(h, url="/api/orders?id=1")
    assert out.startswith("HTTP 200")
    assert len(http_server.records) == 1

    # Out-of-scope URLs are refused before any request leaves (traversal and other origin).
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="/api/../admin")
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="http://example.com/api/orders")
    assert len(http_server.records) == 1

    # Replaying the recorded request to an out-of-scope URL cannot bypass scope.
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_replay(h, request_id="REQ-1", url="http://example.com/api/orders")
    assert len(http_server.records) == 1

    # Replaying the in-scope request is refused by the spent budget and never dispatches.
    with pytest.raises(HarnessError, match="budget reached"):
        _http_replay(h, request_id="REQ-1")
    assert len(http_server.records) == 1
    assert h.case()["usage"]["http_requests"] == 1


# ---- Invariant 2: reserved fields and approvals are not model-writable -------


def test_model_side_cannot_write_reserved_fields_or_forge_approvals(tmp_path):
    h = Harness(tmp_path)
    h.init()
    before = h.case()

    # The generic set path refuses every reserved root.
    for field in ("approvals", "usage", "status", "stage", "audit", "skipped", "id", "track"):
        with pytest.raises(HarnessError, match="managed by the harness"):
            h.set_field(field, "x")
    # A reserved root blocks any nested path under it too.
    for field in ("usage.http_requests", "approvals.A-1.decision"):
        with pytest.raises(HarnessError, match="managed by the harness"):
            h.set_field(field, "0")
    # The generic add path cannot append to a reserved list.
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.add_item("approvals", json.dumps({"scope": "H-1", "decision": "approved"}))

    # None of the blocked writes changed the reserved state.
    blocked = h.case()
    assert blocked["approvals"] == []
    assert blocked["status"] == before["status"]
    assert blocked["usage"] == before["usage"]

    # Approvals are only recorded through the approval API, and it always names the approver.
    h.approve("http-write", "User approved one write probe", approved_by="Mantaka")
    approvals = h.case()["approvals"]
    assert len(approvals) == 1
    assert approvals[0]["scope"] == "http-write"
    assert approvals[0]["decision"] == "approved"
    assert approvals[0]["approved_by"] == "Mantaka"


# ---- Invariant 3: doctor never prints a provider secret value ---------------


def test_doctor_never_prints_provider_secret_values(tmp_path, monkeypatch):
    # Stay offline: no Docker probe, no image lookup, no Playwright import.
    monkeypatch.setattr(doctor, "docker_available", lambda: (False, "offline"))
    monkeypatch.setattr(doctor, "image_exists", lambda image: False)
    monkeypatch.setattr(doctor, "find_spec", lambda name: None)

    secrets = {
        "ANTHROPIC_API_KEY": "sk-ant-SECRET-value-AAAA1111",
        "OPENAI_API_KEY": "sk-openai-SECRET-value-BBBB2222",
        "KAIKEN_API_KEY": "kaiken-SECRET-value-CCCC3333",
    }
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)

    results = doctor.run_checks(tmp_path)
    provider = next(r for r in results if r.id == "provider")
    assert provider.status == doctor.PASS
    assert "ANTHROPIC_API_KEY" in provider.detail  # the name is reported, not the value

    text = doctor.render_text(results)
    blob = json.dumps(doctor.to_json(results))
    for value in secrets.values():
        assert value not in text
        assert value not in blob
        for result in results:
            assert value not in result.detail
            assert value not in result.fix


# ---- Invariant 4: setup never damages an existing case; dry-run writes nothing


def test_setup_preserves_existing_case_and_host_config(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    first = setup_project(project, host="claude")
    assert first.created_case is True

    # Put real user content in the case so a rewrite would be visible.
    Harness(project).add_hypothesis(
        title="IDOR on account",
        bug_class="broken access control",
        target="GET /account",
        why="No owner check.",
        impact="Read another user's account.",
        test_plan="Swap user_id.",
        risk="read_only",
    )
    case_file = next((project / ".kaiken" / "cases").glob("*.json"))
    case_bytes = case_file.read_bytes()
    mcp_bytes = (project / ".mcp.json").read_bytes()

    # A second setup is idempotent: the case and the host config are byte-for-byte unchanged.
    second = setup_project(project, host="claude")
    assert second.created_case is False
    assert case_file.read_bytes() == case_bytes
    assert (project / ".mcp.json").read_bytes() == mcp_bytes


def test_setup_dry_run_writes_nothing(tmp_path):
    project = tmp_path / "clean"
    project.mkdir()
    (project / ".claude").mkdir()  # a detectable host marker
    result = setup_project(project, host="auto", dry_run=True)
    assert result.dry_run is True
    assert result.created_case is False
    assert not (project / ".kaiken").exists()
    assert not (project / ".mcp.json").exists()
    assert not (project / ".agents").exists()


# ---- Invariant 5: evidence is private and withheld from the report by default


def test_evidence_is_private_and_withheld_until_marked_redacted(tmp_path):
    h = Harness(tmp_path)
    h.init()
    secret = "PAN-4111111111111111"
    msg = h.add_evidence(
        kind="response",
        summary=f"Dumped card {secret}",
        reference="GET /account?user_id=3",
    )
    # The tool confirmation does not echo the evidence content back.
    assert secret not in msg

    case = h.case()
    ev = case["evidence"][0]
    # Evidence is unredacted by default: the owner keeps the full copy, nothing auto-strips it.
    assert ev["redacted"] is False
    assert secret in ev["summary"]
    # It is persisted only in the private .kaiken case file, not surfaced elsewhere.
    case_file = tmp_path / ".kaiken" / "cases" / f"{case['id']}.json"
    assert case_file.is_file()
    assert secret in case_file.read_text(encoding="utf-8")

    # The rendered report withholds an unredacted evidence summary.
    h.set_field("report.evidence_ids", json.dumps([ev["id"]]))
    report = h.report_markdown()
    assert secret not in report
    assert "summary withheld until redacted" in report

    # Only after the owner explicitly marks it redacted (a reviewed copy) is it shown.
    h.set_field(f"evidence.{ev['id']}.redacted", "true")
    assert "summary withheld until redacted" not in h.report_markdown()


# ---- Invariant 6: sandbox egress is scoped unless the operator opens it -----


def test_sandbox_egress_is_scoped_by_default_and_open_only_on_request(tmp_path, monkeypatch):
    managers = []

    class RecordingManager:
        def __init__(self, root, **options):
            managers.append(options)

        def describe(self):
            return {}

        def close(self):
            return None

    monkeypatch.setattr("kaiken.loop.SandboxManager", RecordingManager)
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", ["https://shop.test", "http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["read-only payloads only"])

    closed = _CapturingProvider()
    run_loop(h, closed, "Look around", allow_agents=False, browser_enabled=False)
    assert managers[0]["open_egress"] is False
    assert managers[0]["policy"].endpoints() == []
    assert SHELL_NETWORK_OFF_NOTE in closed.users[0]
    assert SANDBOX_EGRESS_NOTE in closed.users[0]

    h.approve("shell-network", "Lab shell egress", "Owner")
    scoped = _CapturingProvider()
    run_loop(h, scoped, "Look around approved", allow_agents=False, browser_enabled=False)
    assert managers[1]["open_egress"] is False
    assert managers[1]["policy"].endpoints() == [("shop.test", 443), ("127.0.0.1", 3000)]
    assert SHELL_NETWORK_OFF_NOTE not in scoped.users[0]
    assert SANDBOX_EGRESS_NOTE in scoped.users[0]
    assert "scope for sandbox commands: shop.test:443, 127.0.0.1:3000." in scoped.users[0]

    opened = _CapturingProvider()
    run_loop(h, opened, "Again", allow_agents=False, browser_enabled=False, open_egress=True)
    assert managers[2]["open_egress"] is True
    # An open sandbox is never described as scope-limited.
    assert OPEN_EGRESS_WARNING in opened.users[0]
    assert SANDBOX_EGRESS_NOTE not in opened.users[0]


# ---- Invariant 7: a time budget fails closed on resume ----------------------


def test_remaining_minutes_fails_closed_on_resume():
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)

    # A spent budget returns a non-positive number, so the resume caller refuses it.
    spent = {
        "scope": {"budget": {"max_minutes": 30}},
        "usage": {"started_at": (now - timedelta(minutes=90)).isoformat()},
    }
    assert remaining_minutes(spent, now=now) <= 0

    # A missing start time cannot be resumed.
    with pytest.raises(HarnessError, match="start time"):
        remaining_minutes({"scope": {"budget": {"max_minutes": 30}}, "usage": {}}, now=now)

    # A start time in the future cannot be resumed.
    future = {
        "scope": {"budget": {"max_minutes": 30}},
        "usage": {"started_at": (now + timedelta(minutes=5)).isoformat()},
    }
    with pytest.raises(HarnessError, match="future"):
        remaining_minutes(future, now=now)

    # An invalid limit cannot be resumed.
    started = (now - timedelta(minutes=5)).isoformat()
    for bad in (0, -5, float("inf"), float("nan")):
        case = {"scope": {"budget": {"max_minutes": bad}}, "usage": {"started_at": started}}
        with pytest.raises(HarnessError, match="not a positive number"):
            remaining_minutes(case, now=now)


def test_resume_cli_refuses_a_spent_budget_before_touching_a_provider(
    tmp_path, capsys, monkeypatch
):
    project = tmp_path / "proj"
    project.mkdir()
    h = Harness(project)
    h.init()

    resolved: list[int] = []
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider",
        lambda provider=None, model=None: resolved.append(1) or _CapturingProvider(),
    )

    # Seed a resumable run.
    assert main(["run", "--path", str(project), "--no-sandbox", "--no-agents", "seed"]) == EXIT_OK
    resolved.clear()

    # Configure a genuinely spent time budget: 30 minutes, started two hours ago.
    h.set_field("scope.budget", json.dumps({"max_minutes": 30}))
    case = h.store.load_case()
    case.setdefault("usage", {})["started_at"] = (
        datetime.now(UTC) - timedelta(minutes=120)
    ).isoformat(timespec="seconds")
    h.store.save_case(case)
    capsys.readouterr()

    code = main(["run", "--path", str(project), "--resume", "last", "--no-sandbox", "--no-agents"])
    assert code != EXIT_OK
    assert "spent" in capsys.readouterr().err
    assert not resolved  # failed closed before resolving any provider
