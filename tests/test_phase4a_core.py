"""Phase 4A core: record_finding, plain text lists, budget dot paths and hints."""

from __future__ import annotations

import json

import pytest

from kaiken import sandbox as sb
from kaiken.errors import HarnessError
from kaiken.gates import prove_evidence
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _http_batch, _http_request, build_tools


def _scoped(tmp_path, allow: list[str], budget: int = 10) -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", allow)
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["read only"])
    return h


def _lead(**overrides):
    fields = {
        "title": "Order of another user is readable",
        "bug_class": "broken access control",
        "target": "GET /api/orders",
        "why": "Owner is not checked.",
        "impact": "Read another user's order.",
        "test_plan": "Request order 2 as user 1.",
    }
    fields.update(overrides)
    return fields


def test_record_finding_one_call_adds_lead_evidence_proof_and_report(tmp_path, http_server):
    h = _scoped(tmp_path, [f"{http_server.url}/api"], budget=10)
    _http_request(h, url="/api/orders?id=1")
    _http_request(h, url="/api/orders?id=2")

    out = h.record_finding(
        **_lead(),
        severity="medium",
        evidence=[
            {
                "kind": "request",
                "summary": "Attack: order 2 returned owner user-2",
                "request_id": "REQ-2",
                "role": "attack",
                "redacted": True,
            },
            {
                "kind": "request",
                "summary": "Control: order 1 returned owner user-1",
                "request_id": "REQ-1",
                "role": "control",
                "redacted": True,
            },
        ],
        proof="User 1 reads order 2 owned by user-2.",
        steps="- Sign in as user 1.\n2. Request /api/orders?id=2.\n",
        fix="Check ownership before returning the order.",
        verification="Repeat the request and expect 403.",
        report={
            "title": "Order of another user is readable",
            "severity": "medium",
            "summary": "Order lookup does not check the owner.",
            "steps": "1. Request /api/orders?id=2\n2. Observe owner user-2",
            "impact": "A user reads another user's order.",
            "fix": "Check ownership before returning the order.",
            "verification": "Repeat the request and expect 403.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1", "E-2"],
            "coverage": "Tested GET /api/orders with ids 1 and 2",
            "private": True,
        },
    )

    case = h.case()
    assert len(case["hypotheses"]) == 1
    hyp = case["hypotheses"][0]
    assert hyp["id"] == "H-1" and hyp["status"] == "proven"
    assert hyp["severity"] == "medium"
    assert hyp["evidence_ids"] == ["E-1", "E-2"]
    assert hyp["steps"] == ["Sign in as user 1.", "Request /api/orders?id=2."]
    assert hyp["fix"] == "Check ownership before returning the order."
    assert hyp["verification"] == "Repeat the request and expect 403."
    assert [item["id"] for item in case["evidence"]] == ["E-1", "E-2"]
    assert all(item["recorded"] is True for item in case["evidence"])
    assert all(item["hypothesis_id"] == "H-1" for item in case["evidence"])
    assert [item["role"] for item in case["evidence"]] == ["attack", "control"]
    report = case["report"]
    assert report["title"] == "Order of another user is readable"
    assert report["steps"] == ["Request /api/orders?id=2", "Observe owner user-2"]
    assert report["evidence_ids"] == ["E-1", "E-2"]
    assert report["coverage"] == ["Tested GET /api/orders with ids 1 and 2"]
    assert report["private"] is True
    assert "Added hypothesis H-1" in out
    assert "Added evidence E-1, E-2" in out
    assert "Marked H-1 as proven" in out
    assert "Gate:" in out


def test_record_finding_defaults_redacted_false_and_links_existing_lead(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    h.add_hypothesis(**_lead(), risk="read_only")

    out = h.record_finding(
        hypothesis_id="H-1",
        evidence=[
            {"kind": "log", "summary": "Debug output exposed a config value."},
            {"kind": "note", "summary": "Typed note.", "redacted": True},
        ],
        proof="The debug route exposes configuration values.",
        evidence_ids="E-2",
        steps="1. Open /debug\n- Read the config",
        fix="Disable the debug route.",
        verification="Expect 404.",
        severity="low",
    )

    case = h.case()
    assert len(case["hypotheses"]) == 1
    assert [item["redacted"] for item in case["evidence"]] == [False, True]
    assert [item["hypothesis_id"] for item in case["evidence"]] == ["H-1", "H-1"]
    hyp = case["hypotheses"][0]
    assert hyp["status"] == "proven"
    assert hyp["evidence_ids"] == ["E-2"]
    assert hyp["steps"] == ["Open /debug", "Read the config"]
    assert "Marked H-1 as proven" in out


def test_record_finding_high_proof_still_needs_recorded_attack_and_control(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    h.record_finding(
        **_lead(severity="high"),
        evidence=[
            {
                "kind": "request",
                "summary": "Attack: read another order.",
                "request_id": "",
                "redacted": True,
            }
        ],
        proof="Read another order.",
        severity_reason="Reads any customer order.",
        fix="Check ownership.",
        verification="Expect 403.",
    )
    gate_check = prove_evidence(h.case())
    assert gate_check.ok is False
    assert "attack" in gate_check.message and "control" in gate_check.message


def test_record_finding_failure_leaves_the_case_unchanged(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    before = h.case()

    with pytest.raises(HarnessError, match="no recorded HTTP request REQ-99"):
        h.record_finding(
            **_lead(),
            evidence=[
                {
                    "kind": "request",
                    "summary": "Cites a request that was never recorded.",
                    "request_id": "REQ-99",
                    "redacted": True,
                }
            ],
            proof="Proof text.",
            report={"summary": "Should not be saved."},
        )
    assert h.case() == before

    with pytest.raises(HarnessError, match="looks like it contains a secret"):
        h.record_finding(
            **_lead(),
            evidence=[
                {
                    "kind": "log",
                    "summary": "Leaked key AKIAIOSFODNN7EXAMPLE",
                    "redacted": True,
                }
            ],
        )
    assert h.case() == before


def test_record_finding_report_merges_and_keeps_reserved_fields_locked(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    h.add_hypothesis(**_lead())
    h.add_evidence(kind="log", summary="Typed note.", hypothesis_id="H-1", redacted=True)
    h.set_field("report", {"title": "Keep me", "private": True})

    h.record_finding(
        hypothesis_id="H-1",
        proof="Proof text.",
        evidence_ids="E-1",
        report={
            "summary": "New summary.",
            "steps": "- step one\n- step two",
            "evidence_ids": "E-1",
            "coverage": "line one\n2. line two",
        },
    )
    report = h.case()["report"]
    assert report["title"] == "Keep me"
    assert report["private"] is True
    assert report["summary"] == "New summary."
    assert report["steps"] == ["step one", "step two"]
    assert report["coverage"] == ["line one", "line two"]

    with pytest.raises(HarnessError, match="managed by the harness"):
        h.record_finding(hypothesis_id="H-1", report={"stage": "closed"})
    with pytest.raises(HarnessError, match="report must be an object"):
        h.record_finding(hypothesis_id="H-1", report="text")  # type: ignore[arg-type]
    with pytest.raises(HarnessError, match=r"report\.private must be true or false"):
        h.record_finding(hypothesis_id="H-1", report={"private": "yes"})
    assert h.case()["stage"] == "scope"
    assert h.case()["report"]["title"] == "Keep me"


def test_record_finding_report_failure_rolls_back_and_closed_case_refuses(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    before = h.case()
    with pytest.raises(HarnessError, match=r"report\.steps must be a list"):
        h.record_finding(
            **_lead(),
            evidence=[{"kind": "log", "summary": "Typed evidence.", "redacted": True}],
            proof="Proof text.",
            report={"steps": json.dumps("not a list")},
        )
    assert h.case() == before

    h.close("Case done.")
    with pytest.raises(HarnessError, match="This case is closed"):
        h.record_finding(**_lead())


def test_record_finding_validates_choices_and_inputs(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    with pytest.raises(HarnessError, match="no hypothesis"):
        h.record_finding(hypothesis_id="H-9", **_lead())
    with pytest.raises(HarnessError, match="no hypothesis"):
        h.record_finding(hypothesis_id="H-9", proof="x")
    with pytest.raises(HarnessError, match="needs hypothesis_id or the lead fields"):
        h.record_finding(proof="Proof without a lead.")
    with pytest.raises(HarnessError, match="nothing to record"):
        h.record_finding()
    with pytest.raises(HarnessError, match="evidence must be a list"):
        h.record_finding(**_lead(), evidence="just text")  # type: ignore[arg-type]
    with pytest.raises(HarnessError, match="unknown evidence field"):
        h.record_finding(**_lead(), evidence=[{"kind": "log", "summary": "x", "bogus": 1}])
    with pytest.raises(HarnessError, match="proof needs at least one evidence id"):
        h.record_finding(**_lead(), proof="Proof without evidence.")
    assert h.case()["hypotheses"] == []
    assert h.case()["evidence"] == []


def test_record_finding_tool_is_wired_and_not_readonly(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    tools = {tool.name: tool for tool in build_tools(h)}
    assert "record_finding" in tools
    assert "record_finding" not in {
        tool.name for tool in build_tools(h, ToolOptions(readonly=True, include_agent_tools=False))
    }
    schema = tools["record_finding"].parameters
    assert schema["properties"]["hypothesis_id"]["type"] == "string"
    assert schema["properties"]["evidence"]["type"] == "array"
    assert schema["properties"]["report"]["type"] == "object"
    assert schema["properties"]["steps"]["type"] == "string"
    assert schema["properties"]["evidence_ids"]["type"] == "string"

    out = tools["record_finding"].handler(
        title="Order of another user is readable",
        bug_class="broken access control",
        target="GET /api/orders",
        why="Owner is not checked.",
        impact="Read another user's order.",
        test_plan="Request order 2 as user 1.",
        evidence=[{"kind": "log", "summary": "Typed evidence.", "redacted": True}],
        proof="Order 2 is readable.",
        steps="1. Request /api/orders?id=2\n- Observe owner",
        fix="Check ownership.",
        verification="Expect 403.",
    )
    assert "Marked H-1 as proven" in out
    assert h.case()["hypotheses"][0]["steps"] == ["Request /api/orders?id=2", "Observe owner"]


def test_prove_steps_and_tool_accept_plain_text_and_json_lists(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    h.add_hypothesis(**_lead())
    h.add_evidence(kind="log", summary="Typed evidence.", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis("H-1", "Proof text.", "E-1", steps="1. One\n- Two")
    assert h.case()["hypotheses"][0]["steps"] == ["One", "Two"]

    h2 = _scoped(tmp_path / "second", ["http://app.test"])
    h2.add_hypothesis(**_lead())
    h2.add_evidence(kind="log", summary="Typed evidence.", hypothesis_id="H-1", redacted=True)
    tools = {tool.name: tool for tool in build_tools(h2)}
    tool = tools["kaiken_prove"]
    assert tool.parameters["properties"]["steps"]["type"] == "string"
    tool.handler(
        hypothesis_id="H-1",
        proof="Proof text.",
        evidence_ids='["E-1"]',
        steps="- Alpha\n2. Beta",
    )
    assert h2.case()["hypotheses"][0]["steps"] == ["Alpha", "Beta"]


def test_set_field_accepts_plain_text_for_report_lists_but_keeps_strict_roots(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    h.set_field("report.steps", "1. First step\n- Second step")
    h.set_field("report.evidence_ids", '["E-1", "E-2"]')
    h.set_field("report.coverage", "Tested /orders\nSkipped admin")
    report = h.case()["report"]
    assert report["steps"] == ["First step", "Second step"]
    assert report["evidence_ids"] == ["E-1", "E-2"]
    assert report["coverage"] == ["Tested /orders", "Skipped admin"]

    with pytest.raises(HarnessError, match=r"report\.coverage must be a list"):
        h.set_field("report.coverage", json.dumps("just a string"))
    with pytest.raises(HarnessError, match="must be a JSON object"):
        h.set_field("report", "text")
    with pytest.raises(HarnessError, match="must be a JSON object"):
        h.set_field("map", "text")


def test_unknown_field_and_list_value_errors_give_next_step(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    with pytest.raises(HarnessError, match="unknown case field") as exc:
        h.set_field("surprise", "x")
    message = str(exc.value)
    for root in ("title", "target", "scope", "map", "report", "fix", "retest", "retro"):
        assert root in message

    with pytest.raises(HarnessError, match="must be a list") as exc:
        h.set_field("scope.allow", "http://app.test")
    message = str(exc.value)
    assert "JSON list" in message
    assert "kaiken add scope.allow" in message

    with pytest.raises(HarnessError, match="must be a list") as exc:
        h.set_field("map.assets", json.dumps("http://app.test"))
    assert "kaiken add map.assets" in str(exc.value)


def test_budget_dot_paths_parse_numbers_and_reject_bad_values(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"], budget=5)
    h.set_field("scope.budget.max_requests", "40")
    h.set_field("scope.budget.max_minutes", "30")
    h.set_field("scope.budget.max_usd", "5.5")
    budget = h.case()["scope"]["budget"]
    assert budget == {"max_requests": 40, "max_minutes": 30, "max_usd": 5.5}
    assert isinstance(budget["max_requests"], int)
    assert isinstance(budget["max_minutes"], int)
    assert isinstance(budget["max_usd"], float)

    for bad in ("abc", "true", "false", "-5", "0", "NaN", "Infinity", "-Infinity", "null", "{}"):
        with pytest.raises(HarnessError, match="positive number"):
            h.set_field("scope.budget.max_requests", bad)
    assert h.case()["scope"]["budget"] == {"max_requests": 40, "max_minutes": 30, "max_usd": 5.5}


def test_refusal_messages_give_a_working_approve_command(tmp_path, http_server):
    h = _scoped(tmp_path, [f"{http_server.url}/api"], budget=5)
    h.add_hypothesis(**_lead(target="GET /api/orders"), risk="active")

    with pytest.raises(HarnessError, match="needs recorded approval") as exc:
        _http_request(h, url="/api/orders", hypothesis_id="H-1")
    text = str(exc.value)
    assert "kaiken approve H-1 --path " in text
    assert '--by "YOUR NAME" --reason "WHY"' in text

    with pytest.raises(HarnessError, match="state-changing here") as exc:
        _http_request(h, url="/api/orders", method="POST", body="x")
    text = str(exc.value)
    assert "kaiken approve http-write --path " in text
    assert '--by "YOUR NAME" --reason "WHY"' in text

    with pytest.raises(HarnessError, match="carries test input") as exc:
        _http_request(h, url="/api/orders?id=1'")
    text = str(exc.value)
    assert "kaiken approve active-tests --path " in text
    assert '--by "YOUR NAME" --reason "WHY"' in text


def test_refusals_say_that_ordinary_reads_need_no_approval(tmp_path, http_server):
    """A live agent took the batch refusal as "all testing needs approval" and gave up."""
    h = _scoped(tmp_path, [f"{http_server.url}/api"], budget=5)
    calls = (
        lambda: _http_batch(h, requests=[{"url": "/api/orders?id=1"}]),
        lambda: _http_request(h, url="/api/orders?id=1'"),
        lambda: _http_request(h, url="/api/checkout"),
    )
    for send in calls:
        with pytest.raises(HarnessError, match="Ordinary reads need no approval"):
            send()
    with pytest.raises(HarnessError) as exc:
        _http_request(h, url="/api/checkout")
    assert "suggests it changes data" in str(exc.value)
    assert "carries test input" not in str(exc.value)
    # What the hint promises is true.
    answer = _http_request(h, url="/api/orders?id=1", headers={"X-User": "bob"}, identity="custom")
    assert "HTTP 200" in answer


def test_sandbox_image_version_is_six_and_note_is_general():
    assert sb.IMAGE_VERSION == "6"
    assert "kaiken sandbox build" in sb.OUTDATED_NOTE
    assert "tools" in sb.OUTDATED_NOTE or "image" in sb.OUTDATED_NOTE


def test_record_finding_reports_proof_gate_refusal_like_prove_hypothesis(tmp_path):
    h = _scoped(tmp_path, ["http://app.test"])
    out = h.record_finding(
        **_lead(severity="high"),
        evidence=[
            {
                "kind": "request",
                "summary": "Attack: read another order.",
                "request_id": "",
                "redacted": True,
            }
        ],
        proof="Read another order.",
        severity_reason="Reads any customer order.",
        fix="Check ownership.",
        verification="Expect 403.",
    )
    assert "Marked H-1 as proven, but the proof is not accepted yet." in out
    assert "attack" in out and "control" in out
    assert "Gate: BLOCKED" in out
