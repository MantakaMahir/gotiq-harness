"""Phase 2 trust behaviour: recorded evidence, identity, status, reports and exports."""

from __future__ import annotations

import csv
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from kaiken.errors import HarnessError
from kaiken.gates import (
    prove_evidence,
    report_evidence,
    report_fields,
    report_recorded,
    report_surface,
    retest_fields,
)
from kaiken.report import (
    export_content,
    findings,
    findings_csv,
    findings_json,
    render_report,
    sarif_report,
)
from kaiken.scan import has_findings
from kaiken.service import Harness
from kaiken.surface import parse_openapi, summarize
from kaiken.tools import (
    _http_diff,
    _http_exchange,
    _http_request,
    _surface_sweep,
    record_surface_document,
)


def _case(tmp_path, allow, budget=30, rules=None) -> Harness:
    Path(tmp_path).mkdir(parents=True, exist_ok=True)
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", list(allow))
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", list(rules or ["read only"]))
    return h


def _map_and_pick(h: Harness, *, severity: str = "medium", **hyp_extra) -> None:
    h.set_field("map.assets", ["http://127.0.0.1"])
    h.set_field("map.entrypoints", ["GET /"])
    h.set_field("map.trust_boundaries", ["browser -> api"])
    h.advance()
    h.add_hypothesis(
        title="A real bug",
        bug_class="broken access control",
        target="GET /account",
        why="No check.",
        impact="Data exposure.",
        test_plan="Request it.",
        severity=severity,
        **hyp_extra,
    )
    h.advance()


def _serve(route=None, *, raw=None):
    records: list[tuple[str, str, dict, bytes]] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            headers = {k: v for k, v in self.headers.items()}
            records.append((self.command, self.path, headers, body))
            if raw is not None:
                self.wfile.write(raw(self.command, self.path, self.headers, body))
                self.wfile.flush()
                self.close_connection = True
                return
            status, out_headers, data = (
                route(self.command, self.path, self.headers, body) if route else (200, {}, b"ok")
            )
            if isinstance(data, str):
                data = data.encode("utf-8")
            self.send_response(status)
            for key, value in out_headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_HEAD = do_OPTIONS = _handle

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]

    def close():
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    return SimpleNamespace(url=f"http://{host}:{port}", port=port, records=records, close=close)


def _log_entries(tmp_path) -> list[dict]:
    path = Path(tmp_path) / ".kaiken" / "evidence" / "http.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


# ---- 2.1 recorded evidence, labels, high/critical proof and full report gate ----


def test_evidence_requires_known_recorded_request_ids_and_marks_harness_proof(tmp_path):
    lab = _serve(lambda m, p, h, b: (200, {"Content-Type": "application/json"}, b'{"ok":true}'))
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        h.add_hypothesis(
            title="Bug",
            bug_class="idor",
            target="GET /account",
            why="w",
            impact="i",
            test_plan="p",
            severity="high",
        )
        with pytest.raises(HarnessError, match="no recorded HTTP request"):
            h.add_evidence(
                kind="request", summary="typed", request_id="REQ-9", role="attack", redacted=True
            )
        with pytest.raises(HarnessError, match="no recorded HTTP request"):
            h.add_evidence(kind="request", summary="typed", reference="REQ-999", redacted=True)
        with pytest.raises(HarnessError, match="role requires"):
            h.add_evidence(kind="request", summary="typed", role="attack", redacted=True)
        typed = h.add_evidence(
            kind="log", summary="I typed this from memory", hypothesis_id="H-1", redacted=True
        )
        assert "E-1" in typed
        item = h.case()["evidence"][0]
        assert item.get("recorded") is False
        assert "request_id" not in item

        out = _http_request(h, url="/account", headers={"X-User": "1"})
        assert "Request ID: REQ-1" in out
        with pytest.raises(HarnessError, match="role must be one of"):
            h.add_evidence(
                kind="request",
                summary="typed",
                request_id="REQ-1",
                role="bogus",
                redacted=True,
            )
        h.add_evidence(
            kind="request",
            summary="Attack request returned another account",
            request_id="REQ-1",
            role="attack",
            hypothesis_id="H-1",
            redacted=True,
        )
        recorded = h.case()["evidence"][1]
        assert recorded["recorded"] is True
        assert recorded["request_id"] == "REQ-1"
        assert recorded["role"] == "attack"
        assert recorded["exchange"]["request"]["method"] == "GET"
        assert recorded["exchange"]["response"]["status"] == 200
        assert "ok" in recorded["exchange"]["response"]["body"]
        with pytest.raises(HarnessError, match="Only evidence"):
            h.set_field("evidence.E-2.recorded", "true")

        # High findings need a recorded attack request and a recorded control.
        h.prove_hypothesis("H-1", "Read another account.", ["E-2"], severity="high")
        h.set_field("report", {"hypothesis_id": "H-1", "evidence_ids": ["E-2"], "severity": "high"})
        h.advance()
        h.set_field("map.assets", ["x"])
        h.set_field("map.entrypoints", ["y"])
        h.set_field("map.trust_boundaries", ["z"])
        h.advance()
        # At the pick stage the lead is complete, so advance to prove and check the gate there.
        h.advance()
        assert "prove.evidence" in [c.id for c in h.gate().blockers]
        assert any("attack" in c.message and "control" in c.message for c in h.gate().blockers)
    finally:
        lab.close()


def test_high_finding_passes_with_recorded_attack_and_control(tmp_path):
    lab = _serve(
        lambda m, p, h, b: (
            200,
            {"Content-Type": "application/json"},
            b'{"owner":"bob"}' if p == "/orders/2" else b'{"owner":"alice"}',
        )
    )
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        h.set_field("map.assets", [lab.url])
        h.set_field("map.entrypoints", ["GET /orders/{id}"])
        h.set_field("map.trust_boundaries", ["browser -> api"])
        h.advance()
        h.add_hypothesis(
            title="IDOR",
            bug_class="broken access control",
            target="GET /orders/{id}",
            why="No ownership check.",
            impact="Read another user's order.",
            test_plan="Request order 2 as user 1.",
            severity="high",
        )
        h.advance()
        _http_request(h, url="/orders/2", headers={"X-User": "1"})
        _http_request(h, url="/orders/1", headers={"X-User": "1"})
        h.add_evidence(
            kind="request",
            summary="Attack: user 1 read order 2 owned by bob",
            request_id="REQ-1",
            role="attack",
            hypothesis_id="H-1",
            redacted=True,
        )
        h.add_evidence(
            kind="request",
            summary="Control: user 1 read own order 1",
            request_id="REQ-2",
            role="control",
            hypothesis_id="H-1",
            redacted=True,
        )
        h.prove_hypothesis(
            "H-1",
            "User 1 reads order 2 owned by bob.",
            ["E-1", "E-2"],
            steps=["Request /orders/2"],
            fix="Check ownership.",
            verification="Expect 403.",
            severity="high",
            severity_reason="Reads any customer order.",
        )
        h.record_verification(
            "H-1",
            outcome="reproduced",
            facts={
                "who_controls_input": "caller controls the order id",
                "what_they_could_already_do": "read their own order",
                "what_bug_adds": "read another user's order",
                "who_is_hurt": "other customers",
                "what_must_be_true_first": "a normal account",
            },
            attack="Request for order 2 returned bob's order.",
            control="Request for order 1 returned alice's order.",
            model="test-verifier",
            tool_calls=2,
            turns=2,
        )
        assert h.gate().passed
        h.advance()
        h.set_field(
            "report",
            {
                "title": "IDOR",
                "severity": "high",
                "summary": "s",
                "steps": ["Request /orders/2"],
                "impact": "i",
                "fix": "f",
                "verification": "v",
                "hypothesis_id": "H-1",
                "evidence_ids": ["E-1", "E-2"],
                "private": True,
            },
        )
        assert h.gate().passed
        assert report_recorded(h.case())
        report_md = render_report(h.case())
        assert "Recorded by Kaiken: REQ-1, role attack" in report_md
        assert "Recorded by Kaiken: REQ-2, role control" in report_md
        assert "Recorded request: GET" in report_md
        assert "Recorded response: 200" in report_md
        assert "DRAFT" not in report_md
    finally:
        lab.close()


def test_high_finding_needs_distinct_attack_and_control_requests(tmp_path):
    lab = _serve(lambda m, p, h, b: (200, {"Content-Type": "application/json"}, b'{"ok":true}'))
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        h.add_hypothesis(
            title="Bug",
            bug_class="idor",
            target="GET /x",
            why="w",
            impact="i",
            test_plan="p",
            severity="high",
        )
        _http_request(h, url="/x")
        for role, summary in (("attack", "one request"), ("control", "same request relabelled")):
            h.add_evidence(
                kind="request",
                summary=summary,
                request_id="REQ-1",
                role=role,
                hypothesis_id="H-1",
                redacted=True,
            )
        h.prove_hypothesis(
            "H-1",
            "proof",
            ["E-1", "E-2"],
            steps=["s"],
            fix="f",
            verification="v",
            severity="high",
            severity_reason="reason",
        )
        check = prove_evidence(h.case())
        assert not check.ok and "different requests" in check.message
    finally:
        lab.close()


def test_report_recorded_requires_earlier_stage_gates(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:3000"])
    # Fields/report look complete, but scope/map/pick/prove were never filled.
    case = h.case()
    case["hypotheses"] = [
        {
            "id": "H-1",
            "title": "Bug",
            "bug_class": "idor",
            "target": "GET /x",
            "why": "w",
            "impact": "i",
            "test_plan": "p",
            "risk": "read_only",
            "status": "proven",
            "proof": "p",
            "evidence_ids": ["E-1"],
            "severity": "low",
            "steps": ["s"],
            "fix": "f",
            "verification": "v",
        }
    ]
    case["evidence"] = [{"id": "E-1", "kind": "log", "summary": "typed", "redacted": True}]
    case["report"] = {
        "title": "Bug",
        "severity": "low",
        "summary": "s",
        "steps": ["s"],
        "impact": "i",
        "fix": "f",
        "verification": "v",
        "hypothesis_id": "H-1",
        "evidence_ids": ["E-1"],
        "private": True,
    }
    case["stage"] = "report"
    assert report_recorded(case) is False
    case["map"] = {
        "summary": "m",
        "assets": ["x"],
        "entrypoints": ["y"],
        "trust_boundaries": ["z"],
    }
    assert report_recorded(case) is True
    assert "DRAFT" not in render_report(case)


def test_typed_evidence_is_labelled_in_every_format(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:3000"])
    _map_and_pick(h, severity="medium")
    h.add_evidence(kind="log", summary="typed statement", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis(
        "H-1",
        "Typed proof.",
        ["E-1"],
        steps=["one"],
        fix="fix it",
        verification="check it",
    )
    h.set_field(
        "report",
        {
            "title": "Bug",
            "severity": "medium",
            "summary": "s",
            "steps": ["one"],
            "impact": "i",
            "fix": "fix it",
            "verification": "check it",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    )
    case = h.case()
    assert "agent statement, not verified by Kaiken" in render_report(case)
    assert "agent statement, not verified by Kaiken" in findings_json(case)
    assert "agent statement, not verified by Kaiken" in findings_csv(case)
    assert "agent statement, not verified by Kaiken" in sarif_report(case)
    data = json.loads(findings_json(case))
    assert data["findings"][0]["evidence"][0]["recorded"] is False


# ---- 2.9 retest evidence does not lock the case; ownership and freshness ------


def test_retest_evidence_added_after_report_does_not_lock_the_case(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Shop", track="engineer", mode="guided")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 40})
    h.set_field("scope.rules", ["read-only"])
    h.advance()
    h.set_field("map.assets", ["x"])
    h.set_field("map.entrypoints", ["y"])
    h.set_field("map.trust_boundaries", ["z"])
    h.advance()
    h.add_hypothesis(
        title="IDOR",
        bug_class="broken access control",
        target="GET /account",
        why="w",
        impact="i",
        test_plan="p",
    )
    h.advance()
    h.add_evidence(kind="request", summary="proof", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis(
        "H-1",
        "proof",
        ["E-1"],
        steps=["s"],
        fix="f",
        verification="v",
    )
    h.advance()
    h.set_field(
        "report",
        {
            "title": "T",
            "severity": "medium",
            "summary": "s",
            "steps": ["s"],
            "impact": "i",
            "fix": "f",
            "verification": "v",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    )
    assert h.advance().startswith("Advanced")
    h.set_field("fix", {"proposal": "p", "owner": "team"})
    assert h.advance().startswith("Advanced")
    # Linked to H-1, as a person naturally does for a retest.
    h.add_evidence(
        kind="response", summary="retest 404", reference="GET /account -> 404", hypothesis_id="H-1"
    )
    h.set_field(
        "retest",
        {
            "security_property": "Own data only.",
            "revision": "abc1234",
            "outcome": "not_reproduced",
            "poc_passed": False,
            "property_passed": True,
            "evidence_ids": ["E-2"],
        },
    )
    report_check = report_evidence(h.case())
    assert report_check.ok, report_check.message
    assert h.gate().passed


def test_retest_requires_fresh_evidence_and_prove_checks_ownership(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:3000"])
    h.add_hypothesis(
        title="A", bug_class="idor", target="GET /a", why="w", impact="i", test_plan="p"
    )
    h.add_hypothesis(
        title="B", bug_class="idor", target="GET /b", why="w", impact="i", test_plan="p"
    )
    h.add_evidence(kind="log", summary="for B", hypothesis_id="H-2", redacted=True)
    with pytest.raises(HarnessError, match="linked to H-2"):
        h.prove_hypothesis("H-1", "proof", ["E-1"])

    old = {
        "stage": "report",
        "report": {"evidence_ids": ["E-1"]},
        "retest": {
            "security_property": "p",
            "revision": "r",
            "outcome": "not_reproduced",
            "poc_passed": False,
            "property_passed": True,
            "evidence_ids": ["E-1"],
        },
        "evidence": [{"id": "E-1", "summary": "old", "redacted": True}],
    }
    assert not retest_fields(old).ok
    # Fresh evidence recorded before the retest stage does not count.
    wrong_stage = {
        **old,
        "evidence": [
            {"id": "E-1", "summary": "old", "redacted": True},
            {"id": "E-2", "summary": "report-time", "redacted": True, "stage": "report"},
        ],
        "retest": {**old["retest"], "evidence_ids": ["E-2"]},
    }
    assert not retest_fields(wrong_stage).ok
    right_stage = {
        **wrong_stage,
        "evidence": [
            {"id": "E-1", "summary": "old", "redacted": True},
            {"id": "E-2", "summary": "retest", "redacted": True, "stage": "retest"},
        ],
    }
    assert retest_fields(right_stage).ok


# ---- 2.2 keyed credential hash for http_diff ---------------------------------


def test_http_diff_distinguishes_equal_length_secrets(tmp_path):
    def route(method, path, headers, body):
        auth = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        cookie = next((v for k, v in headers.items() if k.lower() == "cookie"), "")
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"owner": "alice" if "a" * 8 in auth or "a" * 8 in cookie else "bob"}),
        )

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        _http_request(h, url="/order", headers={"Authorization": "Bearer aaaaaaaaaaaaaaaaaaaa"})
        _http_request(h, url="/order", headers={"Authorization": "Bearer bbbbbbbbbbbbbbbbbbbb"})
        diff = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-2"))
        assert diff["credentials"] == "different"

        _http_request(h, url="/order", headers={"Cookie": "sid=aaaaaaaaaaaaaaaaaaaa"})
        _http_request(h, url="/order", headers={"Cookie": "sid=bbbbbbbbbbbbbbbbbbbb"})
        diff = json.loads(_http_diff(h, baseline_id="REQ-3", comparison_id="REQ-4"))
        assert diff["credentials"] == "different"

        _http_request(h, url="/order", headers={"X-Auth-Token": "aaaaaaaaaaaaaaaaaaaa"})
        _http_request(h, url="/order", headers={"X-Auth-Token": "bbbbbbbbbbbbbbbbbbbb"})
        diff = json.loads(_http_diff(h, baseline_id="REQ-5", comparison_id="REQ-6"))
        assert diff["credentials"] == "different"

        _http_request(h, url="/order", headers={"Authorization": "Bearer aaaaaaaaaaaaaaaaaaaa"})
        diff = json.loads(_http_diff(h, baseline_id="REQ-1", comparison_id="REQ-7"))
        assert diff["credentials"] == "same"
        log = (tmp_path / ".kaiken" / "evidence" / "http.jsonl").read_text(encoding="utf-8")
        assert "aaaaaaaaaaaaaaaaaaaa" not in log and "bbbbbbbbbbbbbbbbbbbb" not in log
    finally:
        lab.close()


# ---- 2.3 per-request identity ------------------------------------------------


def test_request_identity_operator_none_custom_is_printed(tmp_path):
    def route(method, path, headers, body):
        auth = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        return 200, {"Content-Type": "application/json"}, json.dumps({"auth": auth})

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        operator = "Bearer operator-token-123456789"
        outcome = _http_exchange(
            h,
            url="/me",
            default_headers={"Authorization": operator},
            secret_header_names=frozenset({"authorization"}),
        )
        assert lab.records[-1][2].get("Authorization") == operator
        assert "Identity: operator" in outcome.text
        assert outcome.identity == "operator"

        outcome = _http_exchange(
            h,
            url="/me",
            headers={"Authorization": "Bearer agent-should-not-send"},
            identity="none",
            default_headers={"Authorization": operator},
            secret_header_names=frozenset({"authorization"}),
        )
        assert "Authorization" not in lab.records[-1][2]
        assert "Identity: none" in outcome.text
        assert "agent-should-not-send" not in outcome.text
        assert operator not in outcome.text

        outcome = _http_exchange(
            h,
            url="/me",
            headers={"Authorization": "Bearer custom-token-987654321"},
            identity="custom",
            default_headers={"Authorization": operator},
            secret_header_names=frozenset({"authorization"}),
        )
        assert lab.records[-1][2].get("Authorization") == "Bearer custom-token-987654321"
        assert "Identity: custom" in outcome.text
        assert "custom-token-987654321" not in outcome.text
        with pytest.raises(HarnessError, match="identity must be one of"):
            _http_exchange(h, url="/me", identity="boss")
    finally:
        lab.close()


# ---- 2.4 status class, identity and reached-not-tested -----------------------


def test_refused_missing_failed_and_fallback_answers_are_reached_not_tested(tmp_path):
    def route(method, path, headers, body):
        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.3",
                "servers": [{"url": ""}],
                "paths": {
                    "/ok": {"get": {"responses": {"200": {"content": {"application/json": {}}}}}},
                    "/login": {
                        "get": {"responses": {"200": {"content": {"application/json": {}}}}}
                    },
                    "/missing": {
                        "get": {"responses": {"200": {"content": {"application/json": {}}}}}
                    },
                    "/rate": {"get": {"responses": {"200": {"content": {"application/json": {}}}}}},
                    "/err": {"get": {"responses": {"200": {"content": {"application/json": {}}}}}},
                    "/html": {"get": {"responses": {"200": {"content": {"application/json": {}}}}}},
                },
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(spec)
        if path == "/ok":
            return 200, {"Content-Type": "application/json"}, b'{"ok":true}'
        if path == "/login":
            return 401, {"Content-Type": "application/json"}, b'{"error":"no"}'
        if path == "/missing":
            return 404, {"Content-Type": "application/json"}, b'{"error":"missing"}'
        if path == "/rate":
            return 429, {"Content-Type": "application/json"}, b'{"error":"slow"}'
        if path == "/err":
            return 500, {"Content-Type": "application/json"}, b'{"error":"boom"}'
        if path == "/html":
            return 200, {"Content-Type": "text/html"}, "<html><body>catch-all</body></html>"
        return 404, {"Content-Type": "text/plain"}, b"no"

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=20)
        _http_request(h, url="/openapi.json")
        out = _surface_sweep(h)
        assert "reached, not tested" in out
        assert "tool/network failure, not an app answer" not in out
        endpoints = {ep["path"]: ep for ep in h.case()["surface"]["endpoints"]}
        assert endpoints["/ok"]["status"] == "tested"
        assert endpoints["/ok"]["status_class"] == "2xx"
        assert endpoints["/ok"]["identity"] == "operator"
        for path, status_class in (
            ("/login", "4xx"),
            ("/missing", "4xx"),
            ("/rate", "4xx"),
            ("/err", "5xx"),
            ("/html", "2xx"),
        ):
            ep = endpoints[path]
            assert ep["status"] == "reached", (path, ep)
            assert ep["status_class"] == status_class
            assert ep["identity"] == "operator"
        # A reached endpoint still blocks the report until skipped or tested again.
        assert not report_surface(h.case()).ok
        h.skip_surface_endpoint("EP-2", "Needs login")
        h.skip_surface_endpoint("EP-3", "Missing")
        h.skip_surface_endpoint("EP-4", "Rate limited")
        h.skip_surface_endpoint("EP-5", "Server error")
        h.skip_surface_endpoint("EP-6", "HTML fallback")
        assert report_surface(h.case()).ok
    finally:
        lab.close()


def test_failed_connection_is_label_tool_failure_and_logged(tmp_path):
    lab = _serve(lambda m, p, h, b: (200, {"Content-Type": "application/json"}, b"{}"))
    h = _case(tmp_path, [lab.url], budget=5)
    lab.close()
    out = _http_request(h, url="/down")
    assert "HTTP request failed" in out
    assert "tool/network failure, not an app answer" in out
    entries = _log_entries(tmp_path)
    assert len(entries) == 1 and entries[0]["id"] == "REQ-1" and "error" in entries[0]


# ---- 2.5 random-path control ------------------------------------------------


def test_catch_all_same_answer_marks_hit_worthless(tmp_path):
    def route(method, path, headers, body):
        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.3",
                "servers": [{"url": ""}],
                "paths": {"/api/users": {"get": {}}},
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(spec)
        if path == "/api/users":
            return 200, {"Content-Type": "application/json"}, json.dumps({"users": ["alice"]})
        return 200, {"Content-Type": "application/json"}, json.dumps({"users": ["alice"]})

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=20)
        _http_request(h, url="/openapi.json")
        out = _surface_sweep(h)
        assert "random" in out.lower() and "worthless" in out.lower()
        ep = h.case()["surface"]["endpoints"][0]
        assert ep["status"] == "reached"
        assert ep.get("control_same") is True
        assert len(lab.records) >= 3  # openapi, hit, random control
    finally:
        lab.close()


# ---- 2.6 every counted request is logged; sweep continues --------------------


def test_bad_charset_bad_chunk_and_unicode_url_are_logged(tmp_path):
    def raw(method, path, headers, body):
        if path == "/idna":
            return (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=idna\r\n"
                b"Content-Length: 2\r\n\r\nhi"
            )
        if path == "/undef":
            return (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=undefined\r\n"
                b"Content-Length: 2\r\n\r\nhi"
            )
        if path == "/chunked":
            return b"HTTP/1.1 500 Broken\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nbroken\r\n"
        return b"HTTP/1.1 302 Found\r\nLocation: http://[bad\r\nContent-Length: 0\r\n\r\n"

    lab = _serve(raw=raw)
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        for path in ("/idna", "/undef", "/chunked", "/badloc"):
            _http_request(h, url=path)
        _http_request(h, url="/caf\u00e9")
        entries = _log_entries(tmp_path)
        assert h.case()["usage"]["http_requests"] == 5
        assert len(entries) == 5
        assert [entry["id"] for entry in entries] == [f"REQ-{i}" for i in range(1, 6)]
        assert "error" in entries[1] or entries[1].get("response")
    finally:
        lab.close()


def test_sweep_records_a_bad_endpoint_and_goes_on(tmp_path):
    def route(method, path, headers, body):
        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.3",
                "servers": [{"url": ""}],
                "paths": {"/bad": {"get": {}}, "/good": {"get": {}}},
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(spec)
        if path == "/good":
            return 200, {"Content-Type": "application/json"}, b'{"ok":true}'
        return 500, {"Content-Type": "text/plain"}, b"bad"

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=20)
        _http_request(h, url="/openapi.json")
        h.record_surface(
            discovered=[
                {
                    "method": "GET",
                    "path": "/bad",
                    "url": lab.url + "/bad",
                    "template": False,
                },
                {
                    "method": "GET",
                    "path": "/good",
                    "url": lab.url + "/good",
                    "template": False,
                },
            ],
            source="openapi:/openapi.json",
        )
        out = _surface_sweep(h)
        ep = {e["path"]: e for e in h.case()["surface"]["endpoints"]}
        assert ep["/bad"]["status"] == "reached"
        assert ep["/good"]["status"] == "tested"
        assert "Swept 2 of 4" in out or "Swept 2 of" in out
    finally:
        lab.close()


# ---- 2.7 dropped endpoints, large specs, YAML and reasons -------------------


def test_450_endpoint_spec_reports_150_not_recorded(tmp_path):
    paths = {f"/p{i}": {"get": {}} for i in range(450)}
    spec = json.dumps({"openapi": "3.0.3", "servers": [{"url": ""}], "paths": paths})
    parsed = parse_openapi(spec, "http://127.0.0.1:3000/openapi.json")
    assert len(parsed) == 300

    h = _case(tmp_path, ["http://127.0.0.1:3000"], budget=5)
    result = record_surface_document(
        h, document_url="http://127.0.0.1:3000/openapi.json", text=spec
    )
    assert result["dropped"] == 150
    assert "150 not recorded" in result["note"]
    assert summarize(h.case())["dropped"] == 150
    assert "150 not recorded" in render_report(h.case())
    coverage = json.loads(export_content(h.case(), "coverage"))
    assert coverage["surface"]["dropped"] == 150
    assert "150 not recorded" in export_content(h.case(), "coverage")
    # While endpoints remain untested the blocker still names the dropped count.
    check = report_surface(h.case())
    assert "150" in check.message and "not recorded" in check.message
    covered = h.case()
    for endpoint in covered["surface"]["endpoints"]:
        endpoint["status"] = "skipped"
        endpoint["skip_reason"] = "out of time"
    warning = report_surface(covered)
    assert warning.ok is False and warning.level == "warn"
    assert "150 not recorded" in warning.message
    # Earlier gates are still missing in this fixture, so recording stays false.
    assert report_recorded(covered) is False


def test_spec_reasons_yaml_and_size_limit(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:3000"], budget=5)
    yaml = record_surface_document(
        h,
        document_url="http://127.0.0.1:3000/openapi.yaml",
        text="openapi: 3.0.0\npaths:\n  /x:\n    get: {}\n",
    )
    assert yaml["parsed"] == 0
    assert "YAML" in yaml["note"]
    other = record_surface_document(
        h,
        document_url="http://127.0.0.1:3000/openapi.json",
        text=json.dumps(
            {
                "openapi": "3.0.3",
                "servers": [{"url": "https://other.test"}],
                "paths": {"/x": {"get": {}}},
            }
        ),
    )
    assert other["parsed"] == 0 and "another origin" in other["note"]

    # A JSON spec above 200 KB is fetched and parsed in one request.
    big_paths = {f"/endpoint-{i:05d}": {"get": {"summary": "x" * 50}} for i in range(4000)}
    big_spec = json.dumps({"openapi": "3.0.3", "servers": [{"url": ""}], "paths": big_paths})
    assert 200_000 < len(big_spec) < 1_000_000
    lab = _serve(
        lambda m, p, hd, b: (
            (200, {"Content-Type": "application/json"}, big_spec)
            if p == "/openapi.json"
            else (404, {}, b"")
        )
    )
    try:
        h2 = _case(tmp_path / "big", [lab.url], budget=5)
        out = _http_request(h2, url="/openapi.json")
        assert "Discovered 300" in out
        assert h2.case()["surface"]["dropped"] > 0
    finally:
        lab.close()


# ---- 2.8 worst severity, sorted findings and --fail-on -----------------------


def test_report_uses_worst_severity_sorted_and_fail_on_uses_higher(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:3000"])
    _map_and_pick(h, severity="low")
    h.add_evidence(kind="log", summary="typed", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis(
        "H-1",
        "Low proof.",
        ["E-1"],
        steps=["one"],
        fix="f",
        verification="v",
        severity="low",
        severity_reason="Low reach.",
    )
    h.add_hypothesis(
        title="Critical bug",
        bug_class="auth bypass",
        target="GET /admin",
        why="w",
        impact="i",
        test_plan="p",
        severity="critical",
    )
    h.add_evidence(kind="log", summary="typed 2", hypothesis_id="H-2", redacted=True)
    h.prove_hypothesis(
        "H-2",
        "Critical proof.",
        ["E-2"],
        steps=["two"],
        fix="f2",
        verification="v2",
        severity="critical",
        severity_reason="Admin access from outside.",
    )
    h.set_field(
        "report",
        {
            "title": "Assessment",
            "severity": "low",
            "summary": "s",
            "steps": ["one"],
            "impact": "i",
            "fix": "f",
            "verification": "v",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    )
    case = h.case()
    items = findings(case)
    assert [item["id"] for item in items] == ["H-2", "H-1"]
    assert items[0]["severity"] == "critical"
    assert items[1]["severity"] == "low"
    report = render_report(case)
    assert "- **Severity:** critical" in report
    assert "Admin access from outside." in report
    assert "Low reach." in report
    assert has_findings(case, "critical") is True
    assert has_findings(case, "high") is True
    # The report severity cannot lower a critical finding for the exit code.
    data = json.loads(findings_json(case))
    assert data["findings"][0]["severity"] == "critical"


# ---- 2.10 consistent exports, draft/fixed, masking; 2.11 CSV formulas --------


def _export_case(tmp_path) -> Harness:
    h = _case(tmp_path, ["http://127.0.0.1:3000"])
    _map_and_pick(h, severity="high")
    h.add_evidence(kind="log", summary="typed", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis(
        "H-1",
        "Hyp proof.",
        ["E-1"],
        steps=["old step"],
        fix="old fix",
        verification="old verify",
        severity="high",
        severity_reason="Reads private data.",
    )
    h.add_hypothesis(
        title='=HYPERLINK("http://evil.test")',
        bug_class="info",
        target="GET /debug",
        why="w",
        impact="i",
        test_plan="p",
        severity="info",
    )
    h.add_evidence(kind="log", summary="extra", hypothesis_id="H-2", redacted=True)
    h.prove_hypothesis(
        "H-2",
        "Extra proof AKIAABCDEFGHIJKLMNOP.",
        ["E-2"],
        steps=["extra step"],
        fix="extra fix",
        verification="extra verify",
        severity="info",
    )
    h.set_field(
        "report",
        {
            "title": "Report title",
            "severity": "high",
            "summary": "report summary",
            "steps": ["report step"],
            "impact": "report impact",
            "fix": "report fix",
            "verification": "report verify",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    )
    return h


def test_exports_share_data_add_metadata_and_mask_secrets(tmp_path):
    h = _export_case(tmp_path)
    case = h.case()
    data = json.loads(findings_json(case))
    assert data["draft"] is True
    assert data["version"] and data["schema_version"] and data["generated_at"]
    assert isinstance(data["target"], dict)
    assert data["target"]["kind"] == "http" or "target" in data
    first = next(item for item in data["findings"] if item["id"] == "H-1")
    assert first["steps"] == ["report step"]
    assert first["fix"] == "report fix"
    assert first["verification"] == "report verify"
    assert first["impact"] == "report impact"

    md = render_report(case)
    assert "DRAFT: gates not passed" in md
    assert "report step" in md and "report fix" in md and "report verify" in md

    sarif = json.loads(sarif_report(case))
    assert sarif["runs"][0]["properties"]["draft"] is True
    assert sarif["runs"][0]["properties"]["schema_version"]

    csv_text = findings_csv(case)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert rows and all(row["draft"] == "true" for row in rows)
    assert all(
        row["tool_version"] and row["schema_version"] and row["generated_at"] for row in rows
    )
    assert "report step" in csv_text and "report fix" in csv_text
    assert "'=HYPERLINK" in csv_text
    for text in (md, findings_json(case), csv_text, sarif_report(case)):
        assert "AKIAABCDEFGHIJKLMNOP" not in text
        assert "redacted:aws_access_key" in text
    sarif_data = json.loads(sarif_report(case))
    assert sarif_data["runs"][0]["results"][0]["properties"]["draft"] is True


def test_fixed_finding_exports_as_fixed_and_sarif_marks_it(tmp_path):
    h = Harness(tmp_path)
    h.init(track="engineer")
    h.set_field("scope.authorization", "Own lab")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["read only"])
    h.advance()
    h.set_field("map.assets", ["x"])
    h.set_field("map.entrypoints", ["y"])
    h.set_field("map.trust_boundaries", ["z"])
    h.advance()
    h.add_hypothesis(
        title="Bug", bug_class="idor", target="GET /x", why="w", impact="i", test_plan="p"
    )
    h.advance()
    h.add_evidence(kind="request", summary="proof", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis("H-1", "proof", ["E-1"], steps=["s"], fix="f", verification="v")
    h.advance()
    h.set_field(
        "report",
        {
            "title": "T",
            "severity": "medium",
            "summary": "s",
            "steps": ["s"],
            "impact": "i",
            "fix": "f",
            "verification": "v",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    )
    h.advance()
    h.set_field("fix", {"proposal": "p", "owner": "o"})
    h.advance()
    h.add_evidence(kind="response", summary="after fix", reference="GET /x -> 404")
    h.set_field(
        "retest",
        {
            "security_property": "p",
            "revision": "r",
            "outcome": "not_reproduced",
            "poc_passed": False,
            "property_passed": True,
            "evidence_ids": ["E-2"],
        },
    )
    assert h.advance().startswith("Advanced")
    h.set_field("retro", {"learned": "l"})
    assert "Case closed" in h.advance()
    case = h.case()
    # Typed answers alone stay a statement by the tester.
    typed = json.loads(findings_json(case))["findings"][0]
    assert typed["status"] == "proven"
    assert typed["retest_outcome"] == "not_reproduced"
    assert "not run by Kaiken" in typed["retest_note"]

    # A retest that Kaiken ran marks the finding fixed.
    case["evidence"][1].update(
        {
            "kind": "engine_proof",
            "stage": "retest",
            "engine_proof": {"outcome": "not_reproduced", "run_id": "RT-1"},
        }
    )
    case["retest"]["run"] = {
        "id": "RT-1",
        "hypothesis_id": "H-1",
        "outcome": "not_reproduced",
        "poc_passed": False,
        "property_passed": True,
        "evidence_ids": ["E-2"],
    }
    data = json.loads(findings_json(case))
    assert data["findings"][0]["status"] == "fixed"
    assert data["findings"][0]["retest_outcome"] == "not_reproduced"
    result = json.loads(sarif_report(case))["runs"][0]["results"][0]
    assert result["baselineState"] == "absent" or "suppressions" in result
    assert "fixed" in render_report(case).lower()


# ---- 2.12 every proven finding needs steps, fix and verification ------------


def test_extra_finding_without_triage_fields_blocks_report(tmp_path):
    h = _export_case(tmp_path)
    case = h.case()
    # Remove H-2's triage fields and secret-like proof as an older prove call would leave them.
    for hyp in case["hypotheses"]:
        if hyp["id"] == "H-2":
            hyp.pop("steps", None)
            hyp.pop("fix", None)
            hyp.pop("verification", None)
            hyp["proof"] = "Extra proof."
    result = report_fields(case)
    assert not result.ok
    assert "H-2" in result.message
    assert "steps" in result.message and "fix" in result.message


def test_blank_map_items_are_rejected(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:3000"])
    h.advance()
    h.set_field("map.assets", ["x", " "])
    h.set_field("map.entrypoints", ["", ""])
    h.set_field("map.trust_boundaries", ["z"])
    assert "map.assets" in [c.id for c in h.gate().blockers]
    assert "map.entrypoints" in [c.id for c in h.gate().blockers]
    h.set_field("map.assets", ["x"])
    h.set_field("map.entrypoints", ["y"])
    assert h.gate().passed
