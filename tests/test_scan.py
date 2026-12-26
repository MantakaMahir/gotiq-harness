"""Autonomous scan planning, case setup, artifacts, exit codes and CLI."""

from __future__ import annotations

import json
import re

import pytest

from kaiken.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, EXIT_UNFINISHED, EXIT_USAGE, main
from kaiken.errors import HarnessError
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.resume import remaining_minutes
from kaiken.scan import (
    build_scan_plan,
    create_scan_case,
    has_findings,
    plan_task,
    resolve_header_env,
    severity_level,
)
from kaiken.service import Harness


class _VerifyProvider(Provider):
    def __init__(self, base: str) -> None:
        super().__init__("scripted-verify")
        self._turns = [
            ModelTurn(
                tool_calls=[
                    ToolCall(
                        id="v1",
                        name="http_request",
                        arguments={"url": f"{base}/api/orders?id=2"},
                    )
                ]
            ),
            ModelTurn(
                tool_calls=[
                    ToolCall(
                        id="v2",
                        name="http_request",
                        arguments={"url": f"{base}/api/orders?id=1"},
                    )
                ]
            ),
            ModelTurn(
                text=json.dumps(
                    {
                        "facts": {
                            "who_controls_input": "caller controls id",
                            "what_they_could_already_do": "read own order",
                            "what_bug_adds": "read another order",
                            "who_is_hurt": "other customers",
                            "what_must_be_true_first": "a normal account",
                        },
                        "attack": "id 2 returned user-2 order",
                        "control": "id 1 returned user-1 order",
                        "severity": "high",
                        "severity_reason": "A normal user reads another user's order.",
                        "verdict": "reproduced",
                    }
                )
            ),
        ]

    def _next(self) -> ModelTurn:
        return self._turns.pop(0) if self._turns else ModelTurn(text="Done.")

    def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
        return self._next()

    def next_turn(self, *, results: list[ToolResult], tools: list[dict]) -> ModelTurn:
        return self._next()


class ScriptedProvider(Provider):
    def __init__(self, turns: list[ModelTurn | Exception], *, verify_base: str = "") -> None:
        super().__init__("scripted-scan")
        self._turns = list(turns)
        self.verify_base = verify_base
        self.systems: list[str] = []
        self.users: list[str] = []
        self.tool_schemas: list[dict] = []
        self.results: list[list[ToolResult]] = []

    def fork(self) -> Provider:
        if not self.verify_base:
            raise HarnessError("scripted provider has no verify fork")
        return _VerifyProvider(self.verify_base)

    def _next(self) -> ModelTurn:
        if not self._turns:
            return ModelTurn(text="Script finished.")
        item = self._turns.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
        self.systems.append(system)
        self.users.append(user)
        self.tool_schemas = tools
        return self._next()

    def next_turn(self, *, results: list[ToolResult], tools: list[dict]) -> ModelTurn:
        self.results.append(results)
        self.tool_schemas = tools
        return self._next()

    def note(self, *, text: str, tools: list[dict]) -> ModelTurn:
        self.tool_schemas = tools
        return ModelTurn(text="")


def _plan(tmp_path, **overrides):
    args = {
        "targets": ["http://127.0.0.1:9"],
        "authorized_by": "Mantaka",
    }
    args.update(overrides)
    return build_scan_plan(**args)


def _call(tool_name: str, call_id: str, **arguments) -> ToolCall:
    return ToolCall(id=call_id, name=tool_name, arguments=arguments)


def _finding_turns(base: str) -> list[ModelTurn]:
    report = {
        "title": "Any user can read any order",
        "severity": "high",
        "summary": "The order endpoint trusts the id parameter.",
        "steps": ["Sign in as user 1.", "Request order 2."],
        "impact": "A customer can read another customer's order.",
        "fix": "Check that the order belongs to the session.",
        "verification": "Repeat the request and expect 403.",
        "hypothesis_id": "H-1",
        "evidence_ids": ["E-1", "E-2"],
        "private": True,
    }
    return [
        ModelTurn(
            tool_calls=[
                _call("kaiken_set", "m1", field="map.assets", value=json.dumps([base])),
                _call(
                    "kaiken_set",
                    "m2",
                    field="map.entrypoints",
                    value=json.dumps(["GET /api/orders"]),
                ),
                _call(
                    "kaiken_set",
                    "m3",
                    field="map.trust_boundaries",
                    value=json.dumps(["client -> API"]),
                ),
                _call("kaiken_set", "m4", field="map.summary", value="A small orders API."),
                _call("kaiken_advance", "m5"),
            ]
        ),
        ModelTurn(
            tool_calls=[
                _call(
                    "kaiken_add_hypothesis",
                    "c1",
                    title="Any user can read any order",
                    bug_class="broken access control",
                    target="GET /api/orders",
                    why="No owner check.",
                    impact="Read another customer's order.",
                    test_plan="Request order 2 as user 1.",
                    risk="read_only",
                ),
                _call("kaiken_advance", "c1b"),
            ]
        ),
        ModelTurn(
            tool_calls=[
                _call("http_request", "r1", url=f"{base}/api/orders?id=2"),
                _call(
                    "kaiken_add_evidence",
                    "c2",
                    kind="request",
                    summary="User 1 got order 2",
                    reference="GET /api/orders?id=2 -> 200",
                    hypothesis_id="H-1",
                    redacted=True,
                    request_id="REQ-1",
                    role="attack",
                ),
                _call("http_request", "r2", url=f"{base}/api/orders?id=1"),
                _call(
                    "kaiken_add_evidence",
                    "c2b",
                    kind="request",
                    summary="Control: user 1 read their own order 1",
                    reference="GET /api/orders?id=1 -> 200",
                    hypothesis_id="H-1",
                    redacted=True,
                    request_id="REQ-2",
                    role="control",
                ),
                _call(
                    "kaiken_prove",
                    "c3",
                    hypothesis_id="H-1",
                    proof="User 1 can read order 2 by changing the id.",
                    evidence_ids=["E-1", "E-2"],
                    steps=["Request order 2 as user 1.", "Observe the order is returned."],
                    fix="Check the order belongs to the session.",
                    verification="Repeat the request and expect 403.",
                    severity="high",
                    severity_reason="Any user can read another customer's order.",
                ),
                _call("kaiken_advance", "c3b"),
            ]
        ),
        ModelTurn(
            tool_calls=[
                _call("kaiken_set", "c4", field="report", value=json.dumps(report)),
                _call("kaiken_advance", "c5"),
            ]
        ),
        ModelTurn(text="Found one proven issue."),
    ]


def test_build_scan_plan_normalizes_targets_and_merges_options(tmp_path):
    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "# in scope\n\nexample.com\nhttp://localhost:3000/app\n"
        "https://app.test/api/v1?x=1#frag\nhttp://localhost:3000/app\n",
        encoding="utf-8",
    )
    plan = build_scan_plan(
        targets=["127.0.0.1:8080"],
        target_lists=[str(target_file)],
        extra_allow=["https://extra.test/"],
        deny=["*.internal.test"],
        rules=["No denial of service"],
        name="Nightly",
        authorized_by="Mantaka",
        allow_active=True,
        scan_mode="quick",
        max_turns=11,
        max_requests=22,
        max_minutes=33,
        instruction="Focus on auth",
    )
    assert plan.targets == [
        "http://127.0.0.1:8080",
        "https://example.com",
        "http://localhost:3000/app",
        "https://app.test/api/v1?x=1#frag",
    ]
    assert plan.allow == [
        "http://127.0.0.1:8080",
        "https://example.com",
        "http://localhost:3000/app",
        "https://app.test/api/v1",
        "https://extra.test",
    ]
    assert plan.deny == ["*.internal.test"]
    assert "No denial of service" in plan.rules
    assert any("Active tests are approved" in rule for rule in plan.rules)
    assert plan.title == "Nightly"
    assert plan.authorization == "Authorised by Mantaka for an automated security scan"
    assert (plan.scan_mode, plan.max_turns, plan.max_requests, plan.max_minutes) == (
        "quick",
        11,
        22,
        33,
    )
    assert plan.instruction == "Focus on auth"
    assert plan.approach == "hybrid"

    default_plan = _plan(tmp_path)
    assert (default_plan.scan_mode, default_plan.max_turns) == ("standard", 120)
    assert default_plan.approach == "hybrid"
    chain_plan = _plan(tmp_path, approach="chain")
    assert chain_plan.approach == "chain"
    tool_plan = _plan(tmp_path, approach="tool")
    assert tool_plan.approach == "tool"
    assert (default_plan.max_requests, default_plan.max_minutes) == (300, 60)
    assert any("read-only tests" in rule for rule in default_plan.rules)
    assert default_plan.title == "Scan: http://127.0.0.1:9"
    deep_plan = _plan(tmp_path, scan_mode="deep")
    assert (deep_plan.max_turns, deep_plan.max_requests, deep_plan.max_minutes) == (300, 800, 240)
    https_plan = _plan(tmp_path, targets=["app.test:8443"])
    assert https_plan.targets == ["https://app.test:8443"]
    write_plan = _plan(tmp_path, allow_write=True, authorization=" Signed pentest contract ")
    assert any("Write-class HTTP requests" in rule for rule in write_plan.rules)
    assert write_plan.authorization == "Signed pentest contract"


def test_build_scan_plan_validation_errors(tmp_path):
    with pytest.raises(HarnessError, match="at least one --target"):
        build_scan_plan(authorized_by="Mantaka")
    with pytest.raises(HarnessError, match="--authorized-by is required"):
        build_scan_plan(targets=["example.com"])
    with pytest.raises(HarnessError, match="unsupported target scheme"):
        build_scan_plan(targets=["ftp://example.com"], authorized_by="Mantaka")
    with pytest.raises(HarnessError, match="invalid target URL"):
        build_scan_plan(targets=["https://"], authorized_by="Mantaka")
    with pytest.raises(HarnessError, match="scan mode must be one of"):
        build_scan_plan(targets=["example.com"], authorized_by="Mantaka", scan_mode="turbo")
    with pytest.raises(HarnessError, match="approach must be one of"):
        build_scan_plan(targets=["example.com"], authorized_by="Mantaka", approach="turbo")
    with pytest.raises(HarnessError, match="max_turns"):
        build_scan_plan(targets=["example.com"], authorized_by="Mantaka", max_turns=0)
    with pytest.raises(HarnessError, match="max_requests"):
        build_scan_plan(targets=["example.com"], authorized_by="Mantaka", max_requests=10_001)
    with pytest.raises(HarnessError, match="max_minutes"):
        build_scan_plan(targets=["example.com"], authorized_by="Mantaka", max_minutes=1441)
    with pytest.raises(HarnessError, match="workspace_write and sandbox_enabled"):
        build_scan_plan(
            targets=["example.com"],
            authorized_by="Mantaka",
            workspace_write="yes",  # type: ignore[arg-type]
        )
    with pytest.raises(HarnessError, match="could not read target list"):
        build_scan_plan(target_lists=[str(tmp_path / "missing.txt")], authorized_by="Mantaka")
    with pytest.raises(HarnessError, match="too many targets"):
        build_scan_plan(
            targets=[f"https://t{i}.example.test" for i in range(51)], authorized_by="Mantaka"
        )


def test_plan_task_and_finding_thresholds(tmp_path):
    plan = _plan(tmp_path, instruction="Check the admin path", rules=["Stay quiet"])
    task = plan_task(plan)
    assert "Autonomous security scan (standard)." in task
    assert "Targets: http://127.0.0.1:9" in task
    assert "Instruction from the operator: Check the admin path" in task
    assert "Work through the Kaiken stages" in task
    # SPA guidance: fetch same-origin assets, use the browser, try read-only routes,
    # and do not treat a sandbox-off run as unable to inspect the UI or bundle.
    assert "single-page app" in task
    assert "same-origin script and asset URLs" in task
    assert "http_request" in task and "browser" in task
    assert "Disabling the sandbox does not disable this" in task
    # Stop once the report is recorded; fix and retest are optional on a scan.
    assert "Do not stop before the report is recorded" in task
    assert "Once the report is recorded or the case is closed, stop" in task
    assert "Fix and retest are optional stages" in task
    # Read API docs the target links before closing.
    assert "OpenAPI or Swagger" in task
    assert "Do not close a target as empty without reading any docs it advertises" in task
    # Sweep the discovered surface in one compact batch instead of one turn per endpoint.
    assert "call kaiken_surface for the ledger and then surface_sweep" in task
    assert "one compact line per endpoint" in task
    assert "never values" in task
    # Load the matching expert skill packs before probing.
    assert "call load_skill for the packs that fit" in task
    assert "expert-methodology" in task
    assert "Load only a few relevant packs" in task
    assert "Approach: hybrid." in task
    # Approach chooses between compact tool work and model-led chaining.
    tool_task = plan_task(_plan(tmp_path, approach="tool"))
    assert "Approach: tool-first." in tool_task
    assert "surface_sweep, http_diff" in tool_task
    chain_task = plan_task(_plan(tmp_path, approach="chain"))
    assert "Approach: prompt-chaining." in chain_task
    assert "exploit-chaining" in chain_task
    # Multi-finding: enumerate leads, one hypothesis each, prove all, do not stop at the first.
    assert "one hypothesis per distinct plausible issue" in task
    assert "Do not stop after the first finding" in task
    assert "every other proven hypothesis is included automatically" in task
    # Distinct leads: one issue per hypothesis, own evidence, do not bundle or leave unevidenced.
    assert "Keep one distinct issue per hypothesis" in task
    assert "Do not bundle separate endpoints or bug classes" in task
    assert "its own redacted evidence" in task
    assert "Different endpoints that expose different data sets are separate findings" in task
    assert "Do not leave an issue you observed unevidenced or folded into another lead" in task
    # A tested endpoint that returned sensitive data still needs its own hypothesis.
    assert "review every tested endpoint that returned HTTP 2xx" in task
    assert "unrecorded finding, not coverage" in task
    # SSRF: URL/fetch/proxy/webhook/callback/link params are read-only SSRF leads.
    assert "read-only SSRF lead" in task
    assert "single in-scope or loopback target URL" in task
    assert "Never send traffic to an out-of-scope host" in task
    # Triage-ready and coverage guidance.
    assert "steps to reproduce, a fix and a verification" in task
    assert "Record what you covered in report.coverage" in task
    assert "not a clean bill of health" in task
    # Auth probing: vary caller-controlled identities, do not resolve on a missing-credential deny.
    assert "at least two distinct plausible values" in task
    assert "A 401 or 403 from an absent or invalid credential does not rule out the lead" in task
    assert "the privileged or truthy value the docs advertise" in task
    assert "read-only and allowed when authorisation covers access-control testing" in task

    h = Harness(tmp_path)
    h.init()
    h.add_hypothesis(
        title="IDOR",
        bug_class="broken access control",
        target="GET /orders",
        why="No owner check.",
        impact="Read orders.",
        test_plan="Request order 2.",
    )
    h.add_evidence(
        kind="request", summary="Read order 2", reference="GET /orders/2", hypothesis_id="H-1"
    )
    h.prove_hypothesis("H-1", "Order 2 is readable.", ["E-1"])
    case = h.case()
    assert severity_level("HIGH") == 3
    assert severity_level("unknown") == 0
    assert has_findings(case, "info") is True
    assert has_findings(case, "low") is False
    h.set_field(
        "report",
        json.dumps(
            {
                "title": "IDOR",
                "severity": "high",
                "summary": "s",
                "steps": ["a"],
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
    assert has_findings(case, "high") is True
    assert has_findings(case, "critical") is False


def test_resolve_header_env_parses_and_validates(tmp_path):
    env = {"TOK": "Bearer secret-abc", "EMPTY": ""}
    headers, secret_names = resolve_header_env(["Authorization=TOK"], env)
    assert headers == {"Authorization": "Bearer secret-abc"}
    assert secret_names == frozenset({"authorization"})
    # No pairs is valid and resolves to nothing.
    assert resolve_header_env([], env) == ({}, frozenset())
    assert resolve_header_env(None, env) == ({}, frozenset())


def test_resolve_header_env_rejects_bad_input_without_leaking_the_value(tmp_path):
    env = {"TOK": "Bearer super-secret-XYZ", "OTHER": "v"}
    # Malformed pair.
    with pytest.raises(HarnessError, match="HEADER=ENV_VAR"):
        resolve_header_env(["Authorization"], env)
    with pytest.raises(HarnessError, match="HEADER=ENV_VAR"):
        resolve_header_env(["=TOK"], env)
    with pytest.raises(HarnessError, match="HEADER=ENV_VAR"):
        resolve_header_env(["X="], env)
    # Invalid header name.
    with pytest.raises(HarnessError, match="invalid header name"):
        resolve_header_env(["Bad Header=TOK"], env)
    # Forbidden hop-by-hop / framing headers.
    with pytest.raises(HarnessError, match="cannot be set"):
        resolve_header_env(["Host=TOK"], env)
    with pytest.raises(HarnessError, match="cannot be set"):
        resolve_header_env(["Content-Length=TOK"], env)
    with pytest.raises(HarnessError, match="cannot be set"):
        resolve_header_env(["Connection=TOK"], env)
    # Duplicate header (case-insensitive).
    with pytest.raises(HarnessError, match="duplicate header"):
        resolve_header_env(["Authorization=TOK", "authorization=OTHER"], env)
    # Missing and empty env vars.
    with pytest.raises(HarnessError, match="is not set") as missing:
        resolve_header_env(["Authorization=NOPE"], env)
    with pytest.raises(HarnessError, match="is empty") as empty:
        resolve_header_env(["Authorization=OTHER"], {"OTHER": ""})
    # No error message leaks a secret value.
    assert "super-secret-XYZ" not in str(missing.value)
    assert "super-secret-XYZ" not in str(empty.value)


def test_plan_task_names_auth_headers_but_never_their_values(tmp_path):
    plan = _plan(tmp_path, auth_header_names=["Authorization", "X-Api-Key"])
    task = plan_task(plan)
    assert "Authorization, X-Api-Key" in task
    assert "The values are secret" in task
    # Without any header, the plan says nothing about attached auth headers.
    assert "attached authentication header" not in plan_task(_plan(tmp_path))


def _ids():
    counter = iter(range(1, 10000))
    return lambda: f"call-{next(counter)}"


def test_scan_header_env_attaches_header_on_wire_and_never_leaks_it(
    tmp_path, monkeypatch, capsys, http_server
):
    secret = "Bearer scan-secret-token-ABC123"
    monkeypatch.setenv("KAIKEN_TEST_AUTH", secret)
    new_id = _ids()
    in_scope = f"{http_server.url}/api/echo"
    out_of_scope = f"{http_server.url}/other"
    turns = [
        ModelTurn(
            text="Probe in and out of scope.",
            tool_calls=[
                ToolCall(id=new_id(), name="http_request", arguments={"url": in_scope}),
                ToolCall(id=new_id(), name="http_request", arguments={"url": out_of_scope}),
            ],
        ),
        ModelTurn(text="Done."),
    ]
    fake = ScriptedProvider(turns)
    monkeypatch.setattr("kaiken.cli.resolve_provider", lambda provider=None, model=None: fake)

    code = main(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            f"{http_server.url}/api",
            "--authorized-by",
            "Mantaka",
            "--no-sandbox",
            "--no-agents",
            "--header-env",
            "Authorization=KAIKEN_TEST_AUTH",
            "--fail-on",
            "none",
        ]
    )
    out = capsys.readouterr()
    assert code == EXIT_UNFINISHED
    assert "INCOMPLETE" in out.err

    # The header reached the wire on the in-scope request.
    echo = [r for r in http_server.records if r["path"].startswith("/api/echo")]
    assert echo and echo[-1]["headers"]["authorization"] == secret
    # The out-of-scope request was refused and never reached the server.
    assert not any(r["path"].startswith("/other") for r in http_server.records)

    # The secret value never appears in stdout or stderr.
    assert secret not in out.out
    assert secret not in out.err

    # The secret value never lands in any file under .kaiken (case, events, http.jsonl, artifacts).
    leaked = []
    for path in (tmp_path / ".kaiken").rglob("*"):
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if secret in text:
                leaked.append(str(path))
    assert leaked == []
    # The task sent to the model named the header, not its value.
    assert "Authorization" in fake.users[0]
    assert secret not in fake.users[0]


def test_scan_cli_records_approach(tmp_path, monkeypatch, capsys, http_server):
    fake = ScriptedProvider([ModelTurn(text="Done.")])
    monkeypatch.setattr("kaiken.cli.resolve_provider", lambda provider=None, model=None: fake)
    code = main(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            http_server.url,
            "--authorized-by",
            "Mantaka",
            "--approach",
            "chain",
            "--no-sandbox",
            "--no-agents",
            "--fail-on",
            "none",
        ]
    )
    out = capsys.readouterr()
    assert code == EXIT_UNFINISHED
    assert "Approach (chain):" in fake.systems[0]
    assert "Approach: prompt-chaining." in fake.users[0]
    assert "approach=chain" in out.err


def test_create_scan_case_prefills_scope_and_approvals(tmp_path):
    h = Harness(tmp_path)
    plan = _plan(
        tmp_path,
        targets=["https://app.test/login"],
        deny=["https://app.test/admin"],
        rules=["Stay in the login flow"],
    )
    _scoped, case = create_scan_case(h, plan)
    assert (case["track"], case["mode"], case["stage"], case["status"]) == (
        "bounty",
        "pro",
        "scope",
        "open",
    )
    assert case["scope"]["authorization"] == "Authorised by Mantaka for an automated security scan"
    assert case["scope"]["allow"] == ["https://app.test/login"]
    assert case["scope"]["deny"] == ["https://app.test/admin"]
    assert case["scope"]["budget"] == {"max_requests": 300, "max_minutes": 60}
    assert "Stay in the login flow" in case["scope"]["rules"]
    assert case["approvals"] == []
    assert h.case()["id"] == case["id"]

    active_plan = _plan(tmp_path, allow_active=True)
    active_scoped, active_case = create_scan_case(h, active_plan)
    assert active_case["id"] != case["id"]
    assert [a["scope"] for a in active_case["approvals"]] == ["active-tests"]
    approval = active_case["approvals"][0]
    assert approval["approved_by"] == "Mantaka"
    assert approval["decision"] == "approved"
    assert "hypothesis_fingerprint" not in approval
    active_scoped.add_hypothesis(
        title="Active lead",
        bug_class="business logic",
        target="POST /cart",
        why="w",
        impact="i",
        test_plan="p",
        risk="active",
    )
    active_scoped.add_hypothesis(
        title="Write lead",
        bug_class="business logic",
        target="POST /cart",
        why="w",
        impact="i",
        test_plan="p",
        risk="write",
    )
    from kaiken.gates import is_approved

    assert is_approved(active_scoped.case(), "H-1") is True
    assert is_approved(active_scoped.case(), "H-2") is False
    # The old case still exists unchanged.
    first = h.for_case(case["id"]).case()
    assert first["approvals"] == []

    write_plan = _plan(tmp_path, allow_write=True)
    write_scoped, write_case = create_scan_case(h, write_plan)
    assert [a["scope"] for a in write_case["approvals"]] == ["write-tests", "http-write"]
    write_scoped.add_hypothesis(
        title="Write lead",
        bug_class="business logic",
        target="POST /cart",
        why="w",
        impact="i",
        test_plan="p",
        risk="write",
    )
    write_scoped.add_hypothesis(
        title="Active lead",
        bug_class="business logic",
        target="POST /cart",
        why="w",
        impact="i",
        test_plan="p",
        risk="active",
    )
    assert is_approved(write_scoped.case(), "H-1") is True
    assert is_approved(write_scoped.case(), "H-2") is True
    assert is_approved(write_scoped.case(), "http-write") is True


def test_cli_scan_clean_run_writes_scope_and_artifacts(tmp_path, capsys, monkeypatch, http_server):
    fake = ScriptedProvider([ModelTurn(text="No proven issues found.")])
    monkeypatch.setattr("kaiken.cli.resolve_provider", lambda provider=None, model=None: fake)
    code = main(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            http_server.url,
            "--authorized-by",
            "Mantaka",
            "--no-sandbox",
            "--mode",
            "quick",
            "--name",
            "Nightly scan",
            "--allow",
            f"{http_server.url}/api",
            "--deny",
            f"{http_server.url}/admin",
            "--rules",
            "No brute force",
            "--allow-write",
            "--instruction",
            "Check the auth flow",
            "--max-turns",
            "5",
            "--max-requests",
            "7",
            "--max-minutes",
            "3",
        ]
    )
    assert code == EXIT_UNFINISHED
    captured = capsys.readouterr()
    assert "No proven issues found." in captured.out
    assert "[Kaiken scan] case=" in captured.err
    assert "findings=0" in captured.err
    match = re.search(r"\[Kaiken scan\] case=\S+ run=(run-\S+)", captured.err)
    assert match is not None
    run_id = match.group(1)
    assert "artifact: .kaiken/runs/" in captured.err
    assert "transcript: .kaiken/runs/" in captured.err

    h = Harness(tmp_path)
    case = h.case()
    assert case["title"] == "Nightly scan"
    assert (case["track"], case["mode"]) == ("bounty", "pro")
    assert case["scope"]["authorization"] == "Authorised by Mantaka for an automated security scan"
    assert case["scope"]["allow"] == [http_server.url, f"{http_server.url}/api"]
    assert case["scope"]["deny"] == [f"{http_server.url}/admin"]
    assert case["scope"]["budget"] == {"max_requests": 7, "max_minutes": 3}
    assert "No brute force" in case["scope"]["rules"]
    assert [a["scope"] for a in case["approvals"]] == ["write-tests", "http-write"]
    assert case["hypotheses"] == []
    assert case["evidence"] == []

    assert "Autonomous security scan (quick)." in fake.users[0]
    assert "Instruction from the operator: Check the auth flow" in fake.users[0]
    assert "Sandbox shell and Python tools are off for this run (--no-sandbox)." in fake.users[0]
    assert "No brute force" in fake.users[0]
    run_dir = tmp_path / ".kaiken" / "runs" / run_id
    summary = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert summary["task"].startswith("Autonomous security scan (quick).")
    assert summary["status"] == "final"

    report = (run_dir / "artifacts" / "report.md").read_text(encoding="utf-8")
    findings_data = json.loads(
        (run_dir / "artifacts" / "findings.json").read_text(encoding="utf-8")
    )
    sarif = json.loads((run_dir / "artifacts" / "findings.sarif").read_text(encoding="utf-8"))
    coverage = json.loads((run_dir / "artifacts" / "coverage.json").read_text(encoding="utf-8"))
    assert "# " in report
    assert findings_data["case_id"] == case["id"]
    assert findings_data["findings"] == []
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []
    assert coverage["case_id"] == case["id"]
    assert coverage["surface"]["total"] == 0
    assert coverage["hypotheses"]["counts"]["open"] == 0


def test_cli_scan_returns_findings_exit_code_and_writes_exports(
    tmp_path, capsys, monkeypatch, http_server
):
    def run_scan(*extra: str) -> tuple[int, ScriptedProvider]:
        fake = ScriptedProvider(_finding_turns(http_server.url), verify_base=http_server.url)
        monkeypatch.setattr("kaiken.cli.resolve_provider", lambda provider=None, model=None: fake)
        code = main(
            [
                "scan",
                "--path",
                str(tmp_path),
                "--target",
                http_server.url,
                "--authorized-by",
                "Mantaka",
                "--no-sandbox",
                *extra,
            ]
        )
        capsys.readouterr()
        return code, fake

    code, _ = run_scan()
    assert code == EXIT_FINDINGS
    case = Harness(tmp_path).case()
    assert case["hypotheses"][0]["status"] == "proven"

    code, _ = run_scan("--fail-on", "critical")
    assert code == EXIT_OK
    code, _ = run_scan("--fail-on", "none")
    assert code == EXIT_OK
    code, _ = run_scan("--fail-on", "high")
    assert code == EXIT_FINDINGS

    runs_dir = tmp_path / ".kaiken" / "runs"
    run_dirs = sorted(path for path in runs_dir.iterdir() if path.is_dir())
    assert len(run_dirs) == 4
    for run_dir in run_dirs:
        assert (run_dir / "artifacts" / "report.md").is_file()
        findings_data = json.loads(
            (run_dir / "artifacts" / "findings.json").read_text(encoding="utf-8")
        )
        assert len(findings_data["findings"]) == 1
        item = findings_data["findings"][0]
        assert item["id"] == "H-1"
        assert item["severity"] == "high"
        assert item["proof"] == "User 1 can read order 2 by changing the id."
        assert item["evidence_ids"] == ["E-1", "E-2"]
        sarif = json.loads((run_dir / "artifacts" / "findings.sarif").read_text(encoding="utf-8"))
        result = sarif["runs"][0]["results"][0]
        assert sarif["version"] == "2.1.0"
        assert result["ruleId"] == "kaiken-broken-access-control"
        assert result["level"] == "error"
        assert result["properties"]["case_id"] == findings_data["case_id"]
        assert result["properties"]["severity"] == "high"
        assert result["properties"]["hypothesis_id"] == "H-1"


def test_cli_scan_preflight_sandbox_failure_happens_before_case_and_model(
    tmp_path, capsys, monkeypatch, http_server
):
    called: list[str] = []

    def fail_ready(self):
        called.append("ensure_ready")
        raise HarnessError(
            "Docker sandbox is unavailable: daemon down. Start Docker and try again, "
            "or pass --no-sandbox."
        )

    class Provider:
        def first_turn(self, **kwargs):  # pragma: no cover - never reached
            called.append("model")
            raise AssertionError("model must not run when sandbox preflight fails")

    def resolve(provider=None, model=None):
        called.append("provider")
        return Provider()

    monkeypatch.setattr("kaiken.cli.SandboxManager.ensure_ready", fail_ready)
    monkeypatch.setattr("kaiken.cli.resolve_provider", resolve)
    code = main(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            http_server.url,
            "--authorized-by",
            "Mantaka",
        ]
    )
    assert code == EXIT_ERROR
    # The model/provider check and target preflight come first, then Docker.
    assert called == ["provider", "ensure_ready"]
    assert "Docker sandbox is unavailable" in capsys.readouterr().err
    assert not (tmp_path / ".kaiken").exists()


def test_cli_scan_requires_authorized_by_and_target(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--target", "http://127.0.0.1:9"])
    assert exc.value.code == EXIT_USAGE
    capsys.readouterr()
    assert main(["scan", "--authorized-by", "Mantaka"]) == EXIT_USAGE
    assert "at least one --target or --target-list entry is required" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad",
    [
        ["--max-turns", "0"],
        ["--max-minutes", "5000"],
        ["--header-env", "BAD"],
        ["--open-egress"],
        ["--max-cost", "-1"],
        ["--max-cost", "nan"],
    ],
)
def test_cli_scan_bad_values_are_usage_errors(tmp_path, capsys, bad):
    argv = ["scan", "--path", str(tmp_path), "--target", "http://127.0.0.1:9"]
    assert main([*argv, "--authorized-by", "Mantaka", *bad]) == EXIT_USAGE
    assert "error: " in capsys.readouterr().err
    assert not (tmp_path / ".kaiken").exists()


def test_cli_sandbox_status_and_build(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("kaiken.cli.docker_available", lambda: (False, "docker not found"))
    assert main(["sandbox", "status", "--path", str(tmp_path)]) == EXIT_ERROR
    out = capsys.readouterr().out
    assert "Docker: unavailable (docker not found)" in out

    monkeypatch.setattr("kaiken.cli.docker_available", lambda: (True, "Docker 29.8.2"))
    monkeypatch.setattr("kaiken.cli.image_exists", lambda image: True)
    monkeypatch.setattr("kaiken.cli.image_is_outdated", lambda image: False)
    assert main(["sandbox", "status", "--path", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Docker: available (Docker 29.8.2)" in out
    assert "kaiken-sandbox:latest (built)" in out
    assert "Project mount:" in out

    monkeypatch.setattr("kaiken.cli.image_exists", lambda image: False)
    assert main(["sandbox", "status", "--path", str(tmp_path), "--image", "custom:1"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "custom:1 (missing, run `kaiken sandbox build`)" in out

    seen: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "kaiken.cli.build_sandbox_image",
        lambda image, dockerfile="": seen.append((image, dockerfile)) or image,
    )
    monkeypatch.delenv("KAIKEN_SANDBOX_IMAGE", raising=False)
    assert (
        main(["sandbox", "build", "--image", "custom:2", "--dockerfile", "Dockerfile"]) == EXIT_OK
    )
    assert seen == [("custom:2", "Dockerfile")]
    assert "Built sandbox image custom:2" in capsys.readouterr().out

    monkeypatch.setenv("KAIKEN_SANDBOX_IMAGE", "env:tag")
    assert main(["sandbox", "build"]) == EXIT_OK
    assert seen[-1] == ("env:tag", "")


def test_cli_skills_list_show_and_unknown(capsys):
    assert main(["skills", "list"]) == EXIT_OK
    listing = capsys.readouterr().out
    assert "sql-injection" in listing
    assert "access-control-idor" in listing

    assert main(["skills", "show", "sql-injection"]) == EXIT_OK
    shown = capsys.readouterr().out
    assert shown.startswith("---\nname: sql-injection")
    assert "## " in shown

    assert main(["skills", "show", "not-a-skill"]) == EXIT_ERROR
    assert "no skill named 'not-a-skill'" in capsys.readouterr().err


def test_budgeted_scan_case_starts_the_clock_so_early_resume_works(tmp_path):
    # A budgeted scan interrupted before its first HTTP request must still resume:
    # the time budget clock starts at case creation, not on the first request.
    harness = Harness(tmp_path)
    _scoped, case = create_scan_case(harness, _plan(tmp_path, max_minutes=30))
    assert case["scope"]["budget"]["max_minutes"] == 30
    started = case["usage"]["started_at"]
    assert isinstance(started, str) and started.strip()
    left = remaining_minutes(case)  # must not raise "start time missing"
    assert left is not None
    assert 0 < left <= 30
