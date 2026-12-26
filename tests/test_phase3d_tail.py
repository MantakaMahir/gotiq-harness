"""Phase 3d remainder: target checks, map/report guidance and retest not run."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from kaiken.errors import HarnessError
from kaiken.gates import (
    _request_fits_target,
    map_recorded_request,
    pick_recorded_request,
    report_unused_budget,
    retest_consistency,
    retest_fields,
)
from kaiken.report import render_report
from kaiken.service import Harness
from kaiken.tools import _http_request


class _DocsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, status: int, payload: dict[str, object]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/openapi.json":
            self._send(
                200,
                {
                    "openapi": "3.0.3",
                    "paths": {"/ping": {"get": {"summary": "Ping."}}},
                },
            )
        elif self.path == "/ping":
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})


class _DocsServer:
    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _DocsHandler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _DocsServer:
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _scope(h: Harness, url: str, *, budget: int = 30) -> None:
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", [url])
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["test accounts only"])


def _map(h: Harness, url: str) -> None:
    h.set_field("map.assets", [url])
    h.set_field("map.entrypoints", ["GET /ping"])
    h.set_field("map.trust_boundaries", ["client to API"])


def _lead(**overrides: str) -> dict[str, str]:
    values = {
        "title": "A lead",
        "bug_class": "broken access control",
        "target": "GET /api/orders/2",
        "why": "The handler trusts input.",
        "impact": "Read another user's data.",
        "test_plan": "Request the other user's record.",
    }
    values.update(overrides)
    return values


# ---- 3d.10 targets and record_finding ------------------------------------


def test_target_accepts_normal_forms_and_rejects_two_routes(tmp_path):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    for target in (
        "GET /api/orders/2 on http://127.0.0.1:8080",
        "GET /api/orders/2 ON http://127.0.0.1:8080",
        "/api/orders/{id}",
        "POST http://127.0.0.1:8080/api/checkout",
        "src/app.py",
        "src/app.py:12",
    ):
        h.add_hypothesis(**_lead(target=target))
    assert [item["id"] for item in h.case()["hypotheses"]] == [
        "H-1",
        "H-2",
        "H-3",
        "H-4",
        "H-5",
        "H-6",
    ]

    for bad in (
        "GET /orders and /orders/1",
        "GET /orders, /orders/1",
        "GET /orders /orders/1",
        "GET /a|/b",
        "GET orders",
        "GET /orders on not-a-url",
        "http://127.0.0.1:8080/a and http://127.0.0.1:8080/b",
        "GET /orders with X-User header",
    ):
        with pytest.raises(HarnessError) as exc:
            h.add_hypothesis(**_lead(target=bad))
        message = str(exc.value)
        assert "one route" in message
        assert "METHOD /path" in message
        assert "on http://host" in message
    assert len(h.case()["hypotheses"]) == 6


def test_on_form_target_fits_the_named_host_and_path(tmp_path):
    request = {"method": "GET", "url": "http://127.0.0.1:8080/api/orders/2"}
    assert _request_fits_target("GET /api/orders/2 on http://127.0.0.1:8080", request)
    assert _request_fits_target("GET /api/orders/2 ON http://127.0.0.1:8080", request)
    assert _request_fits_target("GET /api/orders/2", request)
    assert not _request_fits_target("GET /api/orders/2 on http://127.0.0.1:9999", request)
    assert not _request_fits_target("GET /api/orders/2 on https://127.0.0.1:8080", request)
    assert not _request_fits_target("GET /api/orders/1 on http://127.0.0.1:8080", request)
    assert not _request_fits_target("POST /api/orders/2 on http://127.0.0.1:8080", request)


def test_record_finding_accepts_existing_finding_with_lead_fields(tmp_path):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    _scope(h, "http://127.0.0.1:8080")
    h.advance()
    _map(h, "http://127.0.0.1:8080")
    h.advance()
    h.add_hypothesis(**_lead())

    out = h.record_finding(
        hypothesis_id="H-1",
        title="Updated title",
        target="GET /api/orders/2 on http://127.0.0.1:8080",
        why="Updated reason.",
    )

    assert "Updated hypothesis H-1" in out
    hypotheses = h.case()["hypotheses"]
    assert len(hypotheses) == 1
    hyp = hypotheses[0]
    assert hyp["title"] == "Updated title"
    assert hyp["target"] == "GET /api/orders/2 on http://127.0.0.1:8080"
    assert hyp["why"] == "Updated reason."
    assert hyp["impact"] == "Read another user's data."
    assert hyp["risk"] == "read_only"

    with pytest.raises(HarnessError, match="one route"):
        h.record_finding(hypothesis_id="H-1", target="GET /a and /b")
    with pytest.raises(HarnessError, match="no hypothesis"):
        h.record_finding(hypothesis_id="H-9", title="New", target="GET /x")


# ---- 3d.7 map guidance, warnings and surface fill -------------------------


def _map_ready_h(tmp_path, *, url: str = "http://127.0.0.1:8080") -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    _scope(h, url)
    h.advance()
    return h


def test_map_warns_when_finished_without_a_recorded_request_and_not_before(tmp_path):
    h = _map_ready_h(tmp_path)
    # While map blockers exist, no extra warning or next example is shown.
    assert "map.recorded_request" not in [c.id for c in h.gate().warnings]
    _map(h, "http://127.0.0.1:8080")
    gate = h.gate()
    assert gate.passed
    warning = [c for c in gate.warnings if c.id == "map.recorded_request"]
    assert warning and warning[0].level == "warn"
    assert "API docs" in warning[0].message and "scripts" in warning[0].message
    # A warning does not block advancing.
    assert "Advanced to Pick the leads" in h.advance()

    with _DocsServer() as docs:
        h2 = Harness(tmp_path / "with-request")
        h2.init(track="bounty", mode="pro")
        _scope(h2, docs.url)
        h2.advance()
        _map(h2, docs.url)
        _http_request(h2, url=f"{docs.url}/ping")
        assert "map.recorded_request" not in [c.id for c in h2.gate().warnings]


def test_pick_warns_when_finished_without_a_recorded_request(tmp_path):
    h = _map_ready_h(tmp_path)
    _map(h, "http://127.0.0.1:8080")
    h.advance()
    h.add_hypothesis(**_lead())
    gate = h.gate()
    assert gate.passed
    assert "pick.recorded_request" in [c.id for c in gate.warnings]
    assert "Advanced to Prove the lead" in h.advance()


def test_failed_connection_is_not_counted_as_a_recorded_request(tmp_path):
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    h = _map_ready_h(tmp_path, url=url)
    h.set_field("map.assets", ["surface unknown"])
    h.set_field("map.entrypoints", ["surface unknown"])
    h.set_field("map.trust_boundaries", ["client to API"])
    out = _http_request(h, url=f"{url}/nope")
    assert "failed" in out.lower()
    case = h.case()
    assert case["map"]["assets"] == ["surface unknown"]
    assert case["map"]["entrypoints"] == ["surface unknown"]
    assert "map.recorded_request" in [c.id for c in h.gate().warnings]


def test_recorded_surface_fills_assets_and_entrypoints(tmp_path):
    with _DocsServer() as docs:
        h = _map_ready_h(tmp_path, url=docs.url)
        h.set_field("map.assets", ["surface unknown"])
        h.set_field("map.entrypoints", ["surface unknown"])
        h.set_field("map.trust_boundaries", ["client to API"])

        _http_request(h, url=f"{docs.url}/openapi.json")

    case = h.case()
    assert case["map"]["assets"] == [docs.url]
    assert "GET /ping" in case["map"]["entrypoints"]
    assert "surface unknown" not in case["map"]["entrypoints"]
    assert h.gate().passed


def test_map_playbook_and_skill_tell_agent_to_read_the_app_first():
    from kaiken.playbook import stage_by_id

    map_stage = stage_by_id("map")
    text = json.dumps(map_stage).lower()
    assert "api docs" in text
    assert "crawl" in text
    assert "scripts" in text
    root = Path(__file__).resolve().parents[1]
    skill = (root / "skills" / "kaiken" / "SKILL.md").read_text(encoding="utf-8").lower()
    assert "api docs" in skill and "scripts" in skill and "crawl" in skill


def test_report_warns_when_most_of_budget_is_left_with_skipped_and_refused():
    case = {
        "id": "case-x",
        "stage": "report",
        "scope": {"budget": {"max_requests": 100}},
        "usage": {"http_requests": 5},
        "surface": {
            "endpoints": [
                {
                    "id": "EP-1",
                    "method": "POST",
                    "path": "/api/checkout",
                    "status": "skipped",
                    "skip_reason": "state-changing method POST; not probed automatically",
                    "url": "http://127.0.0.1:9/api/checkout",
                }
            ]
        },
    }
    check = report_unused_budget(case)
    assert check.id == "report.unused_budget"
    assert check.ok is False and check.level == "warn"
    assert "EP-1" in check.message
    assert "next idea" in check.message.lower()
    assert "close" in check.message.lower()

    used = {**case, "usage": {"http_requests": 90}}
    assert report_unused_budget(used).ok is True


def test_map_and_pick_warning_checkers_ignore_unfinished_stages():
    assert map_recorded_request({"map": {}}).ok is True
    assert pick_recorded_request({"hypotheses": []}).ok is True


# ---- 3d.8 retest not run -------------------------------------------------


def test_retest_not_run_needs_reason_and_no_boolean_answers():
    good = {"retest": {"outcome": "not_run", "reason": "No fix to retest."}}
    assert retest_fields(good).ok is True
    assert retest_consistency(good).ok is True
    spaced = {"retest": {"outcome": "not run", "reason": "No fix to retest."}}
    assert retest_fields(spaced).ok is True

    missing = retest_fields({"retest": {"outcome": "not_run"}})
    assert missing.ok is False and "reason" in missing.message
    for key, value in (("poc_passed", False), ("property_passed", True)):
        bad = {"retest": {"outcome": "not_run", "reason": "No fix.", key: value}}
        check = retest_fields(bad)
        assert check.ok is False
        assert "true or false" in check.message

    for outcome in ("not_run", "not run"):
        case = {"retest": {"outcome": outcome, "reason": "No fix to retest."}}
        report = render_report(
            {
                "id": "case-retest",
                "title": "Retest case",
                "report": {"title": "T", "severity": "low", "summary": "S"},
                **case,
            }
        )
        assert "not run" in report.lower()
        assert "No fix to retest." in report
        assert "Original proof of concept still works: True" not in report
        assert "Security property passed: True" not in report


def test_harness_normalizes_spaced_not_run_and_passes_retest_gate(tmp_path):
    h = Harness(tmp_path)
    h.init(track="engineer", mode="pro")
    h.set_field("retest", {"outcome": "not run", "reason": "No fix to retest."})
    case = h.case()
    assert case["retest"]["outcome"] == "not_run"
    assert retest_fields(case).ok is True and retest_consistency(case).ok is True


def test_not_run_exports_show_not_run_instead_of_raw_flag():
    import csv
    import io

    from kaiken.report import export_content

    case = {
        "id": "case-retest-export",
        "title": "Retest export",
        "status": "open",
        "stage": "report",
        "hypotheses": [
            {
                "id": "H-1",
                "title": "A finding",
                "status": "proven",
                "severity": "low",
                "evidence_ids": [],
                "steps": [],
            }
        ],
        "report": {"title": "T", "severity": "low", "summary": "S", "hypothesis_id": "H-1"},
        "retest": {"outcome": "not_run", "reason": "No fix to retest."},
    }
    data = json.loads(export_content(case, "json"))
    assert data["findings"][0]["retest_outcome"] == "not run"
    rows = list(csv.DictReader(io.StringIO(export_content(case, "csv"))))
    assert rows[0]["retest_outcome"] == "not run"
    assert "not run" in export_content(case, "md").lower()


def test_report_stage_tells_agent_it_can_close_without_a_fix(tmp_path):
    h = Harness(tmp_path)
    h.init(track="engineer", mode="pro")
    _scope(h, "http://127.0.0.1:8080")
    h.advance()
    _map(h, "http://127.0.0.1:8080")
    h.advance()
    h.add_hypothesis(**_lead())
    h.advance()  # pick -> prove
    h.add_evidence(
        kind="request",
        summary="Recorded response",
        reference="GET /api/orders/2",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.prove_hypothesis("H-1", "Proven with a recorded request.", ["E-1"])
    h.set_field(
        "report",
        {
            "title": "A finding",
            "severity": "low",
            "summary": "Summary.",
            "steps": ["Step."],
            "impact": "Impact.",
            "fix": "Fix.",
            "verification": "Check.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    )
    h.advance()  # prove -> report
    assert h.case()["stage"] == "report"
    text = h.next_text()
    assert "no fix to retest" in text.lower()
    assert "kaiken close" in text.lower()
    h.advance()  # report -> fix
    text2 = h.next_text()
    assert "no fix to retest" in text2.lower()
    assert "kaiken close" in text2.lower()


# ---- 3d.7 done-when: scripted run on the range ---------------------------


class _ScriptedProvider:
    pass


def _scripted_provider(turns):
    from kaiken.providers import ModelTurn, Provider

    class ProviderImpl(Provider):
        def __init__(self):
            super().__init__("scripted-tail")
            self._turns = list(turns)
            self.results = []

        def _next(self):
            return self._turns.pop(0) if self._turns else ModelTurn(text="Done.")

        def first_turn(self, *, system, user, tools):
            return self._next()

        def next_turn(self, *, results, tools):
            self.results.append(results)
            return self._next()

    return ProviderImpl()


def test_scripted_range_run_tries_every_endpoint_with_target_heavy_calls(tmp_path):
    from itertools import count

    from kaiken.gates import report_recorded
    from kaiken.loop import run_loop
    from kaiken.providers import ModelTurn, ToolCall
    from kaiken.range import make_range_server
    from kaiken.surface import ledger, untested

    counter = count(1)

    def call(name: str, **arguments):
        return ToolCall(id=f"call-{next(counter)}", name=name, arguments=arguments)

    with make_range_server(mode="vulnerable") as server:
        h = Harness(tmp_path)
        h.init(track="bounty", mode="pro")
        _scope(h, server.url, budget=80)
        report = {
            "title": "Any user can read another user's order",
            "severity": "medium",
            "summary": "GET /api/orders/{id} trusts X-User and returns another user's order.",
            "steps": ["Send GET /api/orders/2 with X-User: 1."],
            "impact": "A user reads another customer's order.",
            "fix": "Check the order owner before returning it.",
            "verification": "Repeat and expect 403.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        }
        turns = [
            ModelTurn(text="Start.", tool_calls=[call("kaiken_advance")]),
            ModelTurn(
                text="Read the API docs and map.",
                tool_calls=[
                    call("http_request", url=f"{server.url}/openapi.json"),
                    call(
                        "kaiken_set",
                        field="map.trust_boundaries",
                        value=json.dumps(["client to API"]),
                    ),
                    call("kaiken_advance"),
                ],
            ),
            ModelTurn(
                text="Pick a lead.",
                tool_calls=[
                    call(
                        "kaiken_add_hypothesis",
                        title="Any user can read another user's order",
                        bug_class="broken access control",
                        target=f"GET /api/orders/2 on {server.url}",
                        why="The handler trusts X-User and never checks ownership.",
                        impact="A user can read another customer's order.",
                        test_plan="As user 1, request order 2.",
                        risk="read_only",
                        severity="medium",
                    ),
                    call("kaiken_advance"),
                ],
            ),
            ModelTurn(
                text="Probe every endpoint and prove the lead.",
                tool_calls=[
                    call("http_request", url=f"{server.url}/api/orders/2", headers={"X-User": "1"}),
                    call("http_request", url=f"{server.url}/api/orders/1", headers={"X-User": "1"}),
                    call("http_request", url=f"{server.url}/admin", headers={"X-Admin": "true"}),
                    call("http_request", url=f"{server.url}/api/debug/config"),
                    call(
                        "http_request",
                        url=f"{server.url}/fetch?url={server.url}/internal/secret",
                    ),
                    call(
                        "kaiken_add_evidence",
                        kind="request",
                        summary="User 1 got order 2 owned by bob.",
                        reference="GET /api/orders/2 with X-User: 1 -> 200",
                        hypothesis_id="H-1",
                        redacted=True,
                    ),
                    call(
                        "kaiken_prove",
                        hypothesis_id="H-1",
                        proof="User 1 reads order 2 owned by bob by changing the id.",
                        evidence_ids=["E-1"],
                        steps=["Send GET /api/orders/2 with X-User: 1."],
                        fix="Check the order owner.",
                        verification="Repeat and expect 403.",
                        severity="medium",
                        severity_reason="Cross-user order data.",
                    ),
                    call("kaiken_advance"),
                ],
            ),
            ModelTurn(
                text="Write the report.",
                tool_calls=[
                    call("kaiken_set", field="report", value=json.dumps(report)),
                    call("http_request", url=f"{server.url}/"),
                ],
            ),
            ModelTurn(text="Done."),
        ]
        provider = _scripted_provider(turns)
        result = run_loop(
            h,
            provider,
            "Scripted range run",
            max_turns=10,
            sandbox_enabled=False,
            browser_enabled=False,
            allow_agents=False,
        )

    assert result.incomplete is False
    case = h.case()
    assert case["map"]["assets"] == [server.url]
    assert "GET /api/orders/{id}" in case["map"]["entrypoints"]
    assert report_recorded(case)
    endpoints = ledger(case)
    assert endpoints
    assert untested(case) == []
    assert all(ep.get("status") in ("tested", "skipped") for ep in endpoints)
    for ep in endpoints:
        if ep.get("status") == "skipped":
            assert ep.get("skip_reason")
        else:
            assert ep.get("method") != "GET" or ep.get("request_ids")

    tool_calls = [tc for turn in turns for tc in getattr(turn, "tool_calls", [])]
    total = len(tool_calls)
    target_tools = {
        "http_request",
        "http_replay",
        "http_diff",
        "js_routes",
        "surface_sweep",
        "batch_probe",
        "verify_sqli",
    }
    touching = sum(1 for tc in tool_calls if tc.name in target_tools)
    assert touching * 3 >= total, (touching, total)
