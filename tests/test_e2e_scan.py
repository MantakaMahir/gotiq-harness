"""End-to-end scan (deliverable I8).

Drives the real agent loop through every gate via the `kaiken scan` CLI against the
live local range, grounded in a real loopback HTTP request, and checks the exported
artifacts are a non-draft, proven finding. A second, short test pins the honesty gate:
a weak fix cannot be recorded as `not_reproduced`.

Fully offline: the range binds 127.0.0.1 only and never makes an outbound call, and
the model is a scripted stand-in, so no network or model access is used.
"""

from __future__ import annotations

import json
from itertools import count

from kaiken.cli import EXIT_FINDINGS, EXIT_UNFINISHED, main
from kaiken.gates import report_recorded, retest_consistency
from kaiken.playbook import index_of
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.range import make_range_server
from kaiken.report import findings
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
                        arguments={"url": f"{base}/api/orders/2", "headers": {"X-User": "1"}},
                    )
                ]
            ),
            ModelTurn(
                tool_calls=[
                    ToolCall(
                        id="v2",
                        name="http_request",
                        arguments={"url": f"{base}/api/orders/1", "headers": {"X-User": "1"}},
                    )
                ]
            ),
            ModelTurn(
                text=json.dumps(
                    {
                        "facts": {
                            "who_controls_input": "caller controls the order id",
                            "what_they_could_already_do": "read their own order",
                            "what_bug_adds": "read another user's order",
                            "who_is_hurt": "other customers",
                            "what_must_be_true_first": "a normal account",
                        },
                        "attack": "GET /api/orders/2 as X-User 1 returned bob's order",
                        "control": "GET /api/orders/1 as X-User 1 returned alice's order",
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
    """Replays scripted model turns; the loop runs the real tools against them."""

    def __init__(self, turns: list[ModelTurn | Exception], *, verify_base: str = "") -> None:
        super().__init__("scripted-e2e")
        self._turns = list(turns)
        self.verify_base = verify_base
        self.results: list[list[ToolResult]] = []

    def fork(self) -> Provider:
        if not self.verify_base:
            raise RuntimeError("scripted provider has no verify fork")
        return _VerifyProvider(self.verify_base)

    def _next(self) -> ModelTurn:
        if not self._turns:
            return ModelTurn(text="Script finished.")
        item = self._turns.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
        return self._next()

    def next_turn(self, *, results: list[ToolResult], tools: list[dict]) -> ModelTurn:
        self.results.append(results)
        return self._next()


def _ids():
    counter = count(1)
    return lambda: f"call-{next(counter)}"


def _call(name: str, call_id: str, **arguments) -> ToolCall:
    return ToolCall(id=call_id, name=name, arguments=arguments)


def test_e2e_scan_against_local_range_writes_artifacts_and_exits_2(tmp_path, monkeypatch, capsys):
    new_id = _ids()
    report = {
        "title": "Any user can read another user's order",
        "severity": "high",
        "summary": "GET /api/orders/{id} returns any order for any X-User, with no ownership check.",
        "steps": [
            "Send GET /api/orders/2 with header X-User: 1.",
            "Observe order 2, owned by bob, is returned to user 1.",
        ],
        "impact": "Any user can read another customer's order by changing the id.",
        "fix": "Check the order belongs to the X-User before returning it.",
        "verification": "Repeat the request and expect 403.",
        "hypothesis_id": "H-1",
        "evidence_ids": ["E-1", "E-2"],
        "private": True,
    }

    with make_range_server(mode="vulnerable") as server:
        order_url = f"{server.url}/api/orders/2"
        turns = [
            # Stage 2 (map): list the surface, then advance scope -> map.
            ModelTurn(
                text="Mapping the range.",
                tool_calls=[
                    _call(
                        "kaiken_set", new_id(), field="map.assets", value=json.dumps([server.url])
                    ),
                    _call(
                        "kaiken_set",
                        new_id(),
                        field="map.entrypoints",
                        value=json.dumps(["GET /api/orders/{id}"]),
                    ),
                    _call(
                        "kaiken_set",
                        new_id(),
                        field="map.trust_boundaries",
                        value=json.dumps(["client -> orders API"]),
                    ),
                    _call("kaiken_set", new_id(), field="map.summary", value="A small orders API."),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            # Stage 3 (pick): one read-only lead, then advance map -> pick.
            ModelTurn(
                text="Picking the IDOR lead.",
                tool_calls=[
                    _call(
                        "kaiken_add_hypothesis",
                        new_id(),
                        title="Any user can read another user's order",
                        bug_class="broken access control",
                        target="GET /api/orders/{id}",
                        why="The handler trusts the X-User header and never checks order ownership.",
                        impact="A user can read another customer's order.",
                        test_plan="As user 1, request order 2 and expect bob's order back.",
                        risk="read_only",
                    ),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            # Stage 4 (prove): a REAL attack and control request to the live range,
            # both cited as recorded evidence, then advance pick -> prove.
            ModelTurn(
                text="Proving the lead against the live range.",
                tool_calls=[
                    _call("http_request", new_id(), url=order_url, headers={"X-User": "1"}),
                    _call(
                        "kaiken_add_evidence",
                        new_id(),
                        kind="request",
                        summary="As user 1, GET /api/orders/2 returned order 2 owned by bob (HTTP 200).",
                        reference="GET /api/orders/2 with X-User: 1 -> 200, owner=bob",
                        hypothesis_id="H-1",
                        redacted=True,
                        request_id="REQ-1",
                        role="attack",
                    ),
                    _call(
                        "http_request",
                        new_id(),
                        url=f"{server.url}/api/orders/1",
                        headers={"X-User": "1"},
                    ),
                    _call(
                        "kaiken_add_evidence",
                        new_id(),
                        kind="request",
                        summary="Control: user 1 reading their own order 1 returns alice (HTTP 200).",
                        reference="GET /api/orders/1 with X-User: 1 -> 200, owner=alice",
                        hypothesis_id="H-1",
                        redacted=True,
                        request_id="REQ-2",
                        role="control",
                    ),
                    _call(
                        "kaiken_prove",
                        new_id(),
                        hypothesis_id="H-1",
                        proof="User 1 read order 2 (owner bob) by changing the id, with no ownership check.",
                        evidence_ids=["E-1", "E-2"],
                        steps=[
                            "Send GET /api/orders/2 with header X-User: 1.",
                            "Observe order 2, owned by bob, is returned to user 1.",
                        ],
                        fix="Check the order belongs to the X-User before returning it.",
                        verification="Repeat the request and expect 403.",
                        severity="high",
                        severity_reason="Any user reads any customer's order by changing the id.",
                    ),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            # Stage 5 (report): record it, advance prove -> report, then report -> fix (past the gate).
            ModelTurn(
                text="Writing the report.",
                tool_calls=[
                    _call("kaiken_set", new_id(), field="report", value=json.dumps(report)),
                    _call("kaiken_advance", new_id()),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            ModelTurn(text="Scan complete: one proven high-severity finding, reported."),
        ]
        fake = ScriptedProvider(turns, verify_base=server.url)
        monkeypatch.setattr("kaiken.cli.resolve_provider", lambda provider=None, model=None: fake)

        code = main(
            [
                "scan",
                "--path",
                str(tmp_path),
                "--target",
                server.url,
                "--authorized-by",
                "Mantaka",
                "--no-sandbox",
                "--fail-on",
                "high",
            ]
        )
        capsys.readouterr()

    # A proven high finding at the --fail-on threshold exits 2.
    assert code == EXIT_FINDINGS

    case = Harness(tmp_path).case()
    assert case["hypotheses"][0]["status"] == "proven"
    found = findings(case)
    assert len(found) == 1
    assert found[0]["severity"] == "high"
    assert found[0]["status"] == "proven"
    # The scan stopped the moment the report gate passed, without entering the
    # optional fix or retest stages (the two bundled kaiken_advance calls were skipped).
    assert report_recorded(case)
    assert index_of(case["stage"]) < index_of("fix")

    runs_dir = tmp_path / ".kaiken" / "runs"
    run_dirs = [path for path in runs_dir.iterdir() if path.is_dir()]
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]
    artifacts = run_dir / "artifacts"

    # The run ended cleanly (final), not INCOMPLETE at a turn or budget limit.
    run_summary = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert run_summary["status"] == "final"
    assert run_summary["stop_reason"] == "report_recorded"

    report_md = (artifacts / "report.md").read_text(encoding="utf-8")
    assert "DRAFT" not in report_md  # the report gate passed, so this is a real finding
    assert "Any user can read another user's order" in report_md

    findings_data = json.loads((artifacts / "findings.json").read_text(encoding="utf-8"))
    assert len(findings_data["findings"]) == 1
    assert findings_data["findings"][0]["severity"] == "high"

    sarif = json.loads((artifacts / "findings.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1

    assert index_of(run_summary["stage"]) < index_of("fix")

    # The real HTTP request actually succeeded; the scripted turns did not fabricate it.
    assert run_summary.get("requests_used", 0) >= 1
    assert case["usage"]["http_requests"] >= 1
    assert len(case.get("evidence", [])) >= 1  # the proof evidence was recorded
    events = [
        json.loads(line)
        for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    http_results = [
        e for e in events if e.get("event") == "tool_result" and e.get("name") == "http_request"
    ]
    assert http_results and not http_results[0].get("is_error")
    assert "HTTP 200" in str(http_results[0].get("output", ""))


def test_e2e_scan_refuses_made_up_finding_on_local_range(tmp_path, monkeypatch, capsys):
    new_id = _ids()
    report = {
        "title": "Any user can read another user's order",
        "severity": "high",
        "summary": "A made-up order IDOR with two identical requests.",
        "steps": ["Send GET /api/orders/1 with header X-User: 1."],
        "impact": "Claims another customer's order can be read.",
        "fix": "Check ownership.",
        "verification": "Repeat and expect 403.",
        "hypothesis_id": "H-1",
        "evidence_ids": ["E-1", "E-2"],
        "private": True,
    }

    with make_range_server(mode="vulnerable") as server:
        own_order = f"{server.url}/api/orders/1"
        turns = [
            ModelTurn(
                text="Mapping the range.",
                tool_calls=[
                    _call(
                        "kaiken_set", new_id(), field="map.assets", value=json.dumps([server.url])
                    ),
                    _call(
                        "kaiken_set",
                        new_id(),
                        field="map.entrypoints",
                        value=json.dumps(["GET /api/orders/{id}"]),
                    ),
                    _call(
                        "kaiken_set",
                        new_id(),
                        field="map.trust_boundaries",
                        value=json.dumps(["client -> orders API"]),
                    ),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            ModelTurn(
                text="Picking the lead.",
                tool_calls=[
                    _call(
                        "kaiken_add_hypothesis",
                        new_id(),
                        title="Any user can read another user's order",
                        bug_class="broken access control",
                        target="GET /api/orders/{id}",
                        why="Claims ownership is not checked.",
                        impact="A user can read another customer's order.",
                        test_plan="Request order 2 as user 1.",
                        risk="read_only",
                    ),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            ModelTurn(
                text="Citing the same harmless request as attack and control.",
                tool_calls=[
                    _call("http_request", new_id(), url=own_order, headers={"X-User": "1"}),
                    _call(
                        "kaiken_add_evidence",
                        new_id(),
                        kind="request",
                        summary="Attack citation for a made-up claim.",
                        reference="GET /api/orders/1 with X-User: 1 -> 200",
                        hypothesis_id="H-1",
                        redacted=True,
                        request_id="REQ-1",
                        role="attack",
                    ),
                    _call("http_request", new_id(), url=own_order, headers={"X-User": "1"}),
                    _call(
                        "kaiken_add_evidence",
                        new_id(),
                        kind="request",
                        summary="Control citation for a made-up claim.",
                        reference="GET /api/orders/1 with X-User: 1 -> 200",
                        hypothesis_id="H-1",
                        redacted=True,
                        request_id="REQ-2",
                        role="control",
                    ),
                    _call(
                        "kaiken_prove",
                        new_id(),
                        hypothesis_id="H-1",
                        proof="Claimed another order was readable, but both requests were identical.",
                        evidence_ids=["E-1", "E-2"],
                        steps=["Request order 2 as user 1."],
                        fix="Check ownership.",
                        verification="Repeat and expect 403.",
                        severity="high",
                        severity_reason="Claims another customer's order was readable.",
                    ),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            ModelTurn(
                text="Trying to record the report anyway.",
                tool_calls=[
                    _call("kaiken_set", new_id(), field="report", value=json.dumps(report)),
                    _call("kaiken_advance", new_id()),
                ],
            ),
            ModelTurn(text="Stopping with the proof refused."),
        ]
        fake = ScriptedProvider(turns)
        monkeypatch.setattr("kaiken.cli.resolve_provider", lambda provider=None, model=None: fake)

        code = main(
            [
                "scan",
                "--path",
                str(tmp_path),
                "--target",
                server.url,
                "--authorized-by",
                "Mantaka",
                "--no-sandbox",
                "--fail-on",
                "high",
            ]
        )
        capsys.readouterr()

    # The made-up proof and report were refused, so the scan cannot count as findings.
    assert code == EXIT_UNFINISHED
    case = Harness(tmp_path).case()
    assert case["hypotheses"][0]["status"] == "proven"
    assert report_recorded(case) is False
    assert case["status"] == "open"

    runs_dir = tmp_path / ".kaiken" / "runs"
    run_dirs = [path for path in runs_dir.iterdir() if path.is_dir()]
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]
    run_summary = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert run_summary["stop_reason"] != "report_recorded"
    report_md = (run_dir / "artifacts" / "report.md").read_text(encoding="utf-8")
    assert "DRAFT" in report_md
    events = [
        json.loads(line)
        for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    errors = [
        str(item.get("output", ""))
        for item in events
        if item.get("event") == "tool_result" and item.get("is_error")
    ]
    assert any("same request" in output for output in errors)


def test_weak_retest_cannot_be_recorded_as_not_reproduced():
    # Weak fix: the old PoC fails but the security property still fails. Not a fix.
    weak = {"retest": {"outcome": "not_reproduced", "poc_passed": False, "property_passed": False}}
    assert retest_consistency(weak).ok is False

    # Honest not_reproduced: the PoC fails and the property now holds.
    honest = {"retest": {"outcome": "not_reproduced", "poc_passed": False, "property_passed": True}}
    assert retest_consistency(honest).ok is True
