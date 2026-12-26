"""Phase 3b fixes from the review of cf9575c."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from kaiken.coach import case_brief
from kaiken.gates import prove_evidence
from kaiken.mcp_server import build_server
from kaiken.range import make_range_server
from kaiken.report import findings, findings_json, render_report
from kaiken.service import Harness
from kaiken.surface import auto_skip_reason, summarize
from kaiken.tools import _http_request, _surface_sweep, record_surface_document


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


def _case(tmp_path, allow, budget=30) -> Harness:
    Path(tmp_path).mkdir(parents=True, exist_ok=True)
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", list(allow))
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["read only"])
    return h


async def _call(client, name: str, arguments: dict | None = None) -> tuple[bool, str]:
    result = await client.call_tool(name, arguments or {})
    text = "\n".join(getattr(item, "text", "") for item in result.content)
    return bool(result.is_error), text


async def _set_mcp_scope(client, url: str) -> None:
    for field, value in (
        ("scope.authorization", "Self-owned local test range"),
        ("scope.allow", json.dumps([url])),
        ("scope.budget", json.dumps({"max_requests": 20})),
        ("scope.rules", json.dumps(["read only"])),
    ):
        is_error, msg = await _call(client, "kaiken_set", {"field": field, "value": value})
        assert is_error is False, msg


# ---- 3b.1 scope lock survives a new case and a server restart --------------


def test_new_case_copied_scope_stays_locked_after_request_and_restart(tmp_path):
    pytest.importorskip("mcp")
    from mcp import Client

    lab = _serve(lambda m, p, h, b: (200, {}, b"ok"))

    async def scenario() -> None:
        async with Client(build_server(tmp_path, lab_approvals=True)) as client:
            is_error, text = await _call(client, "kaiken_init", {"name": "One"})
            assert is_error is False, text
            await _set_mcp_scope(client, lab.url)
            is_error, text = await _call(client, "kaiken_http_request", {"url": "/x"})
            assert is_error is False, text
            is_error, text = await _call(client, "kaiken_new_case", {"title": "Two"})
            assert is_error is False, text
            second_id = json.loads(text)["case_id"]
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "scope.allow", "value": json.dumps([lab.url, "http://127.0.0.1:9"])},
            )
            assert is_error is True and "fixed" in text

        # A restart with the new case active must keep the copied scope locked.
        async with Client(build_server(tmp_path, lab_approvals=True)) as client:
            _, text = await _call(client, "kaiken_case")
            assert json.loads(text)["id"] == second_id
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "scope.allow", "value": json.dumps([lab.url, "http://127.0.0.1:9"])},
            )
            assert is_error is True and "fixed" in text
            is_error, text = await _call(
                client, "kaiken_add", {"list_field": "scope.deny", "item": "/admin"}
            )
            assert is_error is False, text

    try:
        asyncio.run(scenario())
    finally:
        lab.close()


def test_new_case_copied_scope_stays_locked_without_any_request_and_restart(tmp_path):
    pytest.importorskip("mcp")
    from mcp import Client

    lab = _serve(lambda m, p, h, b: (200, {}, b"ok"))
    try:
        h = _case(tmp_path, [lab.url], budget=20)
        h.set_field("map.assets", [lab.url])
        h.set_field("map.entrypoints", ["GET /x"])
        h.set_field("map.trust_boundaries", ["browser -> api"])
        h.advance()
        assert h.case()["stage"] == "map"

        async def scenario() -> None:
            async with Client(build_server(tmp_path, lab_approvals=True)) as client:
                # A new session pinned to a case past scope starts locked, before any request.
                _, text = await _call(client, "kaiken_case")
                assert json.loads(text)["stage"] == "map"
                is_error, text = await _call(
                    client,
                    "kaiken_set",
                    {"field": "scope.allow", "value": json.dumps([lab.url, "http://127.0.0.1:9"])},
                )
                assert is_error is True and "fixed" in text

                is_error, text = await _call(client, "kaiken_new_case", {"title": "Copied"})
                assert is_error is False, text
                new_id = json.loads(text)["case_id"]
                is_error, text = await _call(
                    client,
                    "kaiken_set",
                    {"field": "scope.allow", "value": json.dumps([lab.url, "http://127.0.0.1:9"])},
                )
                assert is_error is True and "fixed" in text

            async with Client(build_server(tmp_path, lab_approvals=True)) as client:
                _, text = await _call(client, "kaiken_case")
                data = json.loads(text)
                assert data["id"] == new_id and data["stage"] == "scope"
                is_error, text = await _call(
                    client,
                    "kaiken_set",
                    {"field": "scope.authorization", "value": "Changed after restart"},
                )
                assert is_error is True and "fixed" in text
                is_error, text = await _call(
                    client, "kaiken_add", {"list_field": "scope.deny", "item": "/admin"}
                )
                assert is_error is False, text

        asyncio.run(scenario())
    finally:
        lab.close()


def test_new_case_copied_scope_is_locked_even_before_first_request(tmp_path):
    pytest.importorskip("mcp")
    from mcp import Client

    lab = _serve(lambda m, p, h, b: (200, {}, b"ok"))
    try:

        async def scenario() -> None:
            async with Client(build_server(tmp_path, lab_approvals=True)) as client:
                is_error, text = await _call(client, "kaiken_init", {"name": "First"})
                assert is_error is False, text
                # A first case from kaiken_init can still set its scope.
                await _set_mcp_scope(client, lab.url)
                is_error, text = await _call(client, "kaiken_new_case", {"title": "Second"})
                assert is_error is False, text
                is_error, text = await _call(
                    client,
                    "kaiken_set",
                    {"field": "scope.allow", "value": json.dumps([lab.url, "http://127.0.0.1:9"])},
                )
                assert is_error is True and "fixed" in text

            async with Client(build_server(tmp_path, lab_approvals=True)) as client:
                is_error, text = await _call(
                    client,
                    "kaiken_set",
                    {"field": "scope.allow", "value": json.dumps([lab.url, "http://127.0.0.1:9"])},
                )
                assert is_error is True and "fixed" in text

        asyncio.run(scenario())
    finally:
        lab.close()


def test_first_request_scope_lock_survives_restart_without_a_new_case(tmp_path):
    pytest.importorskip("mcp")
    from mcp import Client

    lab = _serve(lambda m, p, h, b: (200, {}, b"ok"))
    try:

        async def scenario() -> None:
            async with Client(build_server(tmp_path, lab_approvals=True)) as client:
                is_error, text = await _call(client, "kaiken_init", {"name": "One"})
                assert is_error is False, text
                await _set_mcp_scope(client, lab.url)
                is_error, text = await _call(client, "kaiken_http_request", {"url": "/x"})
                assert is_error is False, text

            async with Client(build_server(tmp_path, lab_approvals=True)) as client:
                is_error, text = await _call(
                    client,
                    "kaiken_set",
                    {"field": "scope.allow", "value": json.dumps([lab.url, "http://127.0.0.1:9"])},
                )
                assert is_error is True and "fixed" in text
                is_error, text = await _call(
                    client,
                    "kaiken_set",
                    {"field": "scope_locked", "value": "false"},
                )
                assert is_error is True, text
                is_error, text = await _call(
                    client, "kaiken_add", {"list_field": "scope.deny", "item": "/admin"}
                )
                assert is_error is False, text

        asyncio.run(scenario())
    finally:
        lab.close()


# ---- 3b.2 high proof checks requests, target, identity and answers ----------


def _prepare_high(h: Harness, target: str) -> None:
    h.set_field("map.assets", ["http://127.0.0.1"])
    h.set_field("map.entrypoints", ["GET /orders"])
    h.set_field("map.trust_boundaries", ["browser -> api"])
    h.advance()
    h.add_hypothesis(
        title="IDOR",
        bug_class="broken access control",
        target=target,
        why="No ownership check.",
        impact="Read another user's order.",
        test_plan="Request order 2 as user 1.",
        severity="high",
    )
    h.advance()


def _cite_and_prove(h: Harness, attack_id: str, control_id: str) -> None:
    h.add_evidence(
        kind="request",
        summary="Attack request",
        request_id=attack_id,
        role="attack",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.add_evidence(
        kind="request",
        summary="Control request",
        request_id=control_id,
        role="control",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.prove_hypothesis(
        "H-1",
        "User 1 can read another order.",
        ["E-1", "E-2"],
        steps=["Request order 2 as user 1."],
        fix="Check ownership.",
        verification="Expect 403.",
        severity="high",
        severity_reason="Reads another customer's order.",
    )


def _mark_verified(h: Harness) -> None:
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


def _report(h: Harness) -> None:
    _mark_verified(h)
    h.advance()
    h.set_field(
        "report",
        {
            "title": "IDOR",
            "severity": "high",
            "summary": "s",
            "steps": ["Request order 2 as user 1."],
            "impact": "i",
            "fix": "f",
            "verification": "v",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1", "E-2"],
            "private": True,
        },
    )


def test_high_proof_refuses_identical_requests_with_different_ids(tmp_path):
    lab = _serve(lambda m, p, h, b: (200, {"Content-Type": "application/json"}, b'{"owner":"bob"}'))
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        _prepare_high(h, "GET /orders/{id}")
        _http_request(h, url="/orders/2", headers={"X-User": "1"})
        _http_request(h, url="/orders/2", headers={"X-User": "1"})
        _cite_and_prove(h, "REQ-1", "REQ-2")
        check = prove_evidence(h.case())
        assert not check.ok
        assert "same request" in check.message
    finally:
        lab.close()


def test_high_proof_refuses_control_request_outside_the_finding_target(tmp_path):
    def route(method, path, headers, body):
        owner = "bob" if path == "/orders/2" else "other"
        return 200, {"Content-Type": "application/json"}, json.dumps({"owner": owner})

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        _prepare_high(h, "GET /orders/{id}")
        _http_request(h, url="/orders/2", headers={"X-User": "1"})
        _http_request(h, url="/elsewhere", headers={"X-User": "1"})
        _cite_and_prove(h, "REQ-1", "REQ-2")
        check = prove_evidence(h.case())
        assert not check.ok
        assert "does not fit" in check.message
    finally:
        lab.close()


def test_high_proof_refuses_equal_answers_from_different_requests(tmp_path):
    lab = _serve(
        lambda m, p, h, b: (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"ok": True}),
        )
    )
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        _prepare_high(h, "GET /orders/{id}")
        _http_request(h, url="/orders/2", headers={"X-User": "1"})
        _http_request(h, url="/orders/3", headers={"X-User": "1"})
        _cite_and_prove(h, "REQ-1", "REQ-2")
        check = prove_evidence(h.case())
        assert not check.ok
        assert "same answer" in check.message
    finally:
        lab.close()


def test_high_proof_refuses_a_request_without_an_answer(tmp_path):
    lab = _serve(lambda m, p, h, b: (200, {"Content-Type": "application/json"}, b'{"owner":"bob"}'))
    h = _case(tmp_path, [lab.url], budget=10)
    _prepare_high(h, "GET /orders/{id}")
    _http_request(h, url="/orders/2", headers={"X-User": "1"})
    lab.close()
    _http_request(h, url="/orders/1", headers={"X-User": "1"})
    _cite_and_prove(h, "REQ-1", "REQ-2")
    check = prove_evidence(h.case())
    assert not check.ok
    assert "no recorded answer" in check.message


def test_high_proof_compares_identities_with_the_keyed_hash(tmp_path):
    def route(method, path, headers, body):
        auth = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        owner = "alice" if "a" * 8 in auth else "bob"
        return 200, {"Content-Type": "application/json"}, json.dumps({"owner": owner})

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        _prepare_high(h, "GET /order")
        _http_request(h, url="/order", headers={"Authorization": "Bearer aaaaaaaaaaaaaaaaaaaa"})
        _http_request(h, url="/order", headers={"Authorization": "Bearer bbbbbbbbbbbbbbbbbbbb"})
        _cite_and_prove(h, "REQ-1", "REQ-2")
        check = prove_evidence(h.case())
        assert check.ok, check.message
        log = (tmp_path / ".kaiken" / "evidence" / "http.jsonl").read_text(encoding="utf-8")
        assert "aaaaaaaaaaaaaaaaaaaa" not in log and "bbbbbbbbbbbbbbbbbbbb" not in log
        assert "h=" in log
    finally:
        lab.close()


def test_high_proof_passes_with_distinct_fitting_requests_and_answers(tmp_path):
    def route(method, path, headers, body):
        owner = "bob" if path == "/orders/2" else "alice"
        return 200, {"Content-Type": "application/json"}, json.dumps({"owner": owner})

    lab = _serve(route)
    try:
        h = _case(tmp_path, [lab.url], budget=10)
        _prepare_high(h, "GET /orders/{id}")
        _http_request(h, url="/orders/2", headers={"X-User": "1"})
        _http_request(h, url="/orders/1", headers={"X-User": "1"})
        _cite_and_prove(h, "REQ-1", "REQ-2")
        check = prove_evidence(h.case())
        assert check.ok, check.message
        _report(h)
        assert render_report(h.case()).find("DRAFT") == -1
        report_md = render_report(h.case())
        assert "recorded by Kaiken, conclusion by the agent" in report_md
        assert "Recorded by Kaiken: REQ-1, role attack" in report_md
        data = json.loads(findings_json(h.case()))
        statements = [item["statement"] for item in findings(h.case())[0]["evidence"]]
        assert "recorded by Kaiken, conclusion by the agent" in statements
        assert any(
            ev["statement"] == "recorded by Kaiken, conclusion by the agent"
            for ev in data["findings"][0]["evidence"]
        )
    finally:
        lab.close()


def test_real_bug_on_range_still_passes_the_high_proof_rules(tmp_path):
    with make_range_server(mode="vulnerable") as server:
        h = _case(tmp_path, [server.url], budget=10)
        _prepare_high(h, "GET /api/orders/{id}")
        _http_request(h, url="/api/orders/2", headers={"X-User": "1"})
        _http_request(h, url="/api/orders/1", headers={"X-User": "1"})
        _cite_and_prove(h, "REQ-1", "REQ-2")
        check = prove_evidence(h.case())
        assert check.ok, check.message
        _report(h)
        assert "DRAFT" not in render_report(h.case())


# ---- 3b.3 descriptions are judged by their leading verb ---------------------

READ_DESCRIPTIONS = [
    "List orders created by the user",
    "Returns enabled features",
    "Get links",
    "List all users",
    "Retrieve archived items",
    "Get deleted records",
    "Returns configured settings",
    "List subscribed plans",
    "Get available updates",
    "View payment methods",
    "Search published documents",
    "Fetch approved requests",
    "Read queued jobs",
    "Get restored snapshots",
    "List locked accounts",
    "Returns transferred balances",
    "Get merged records",
    "List assigned tasks",
    "Fetch submitted forms",
    "Returns saved preferences",
]

CHANGING_DESCRIPTIONS = [
    "Create an order",
    "Delete a user",
    "Update the profile",
    "Reset the password",
    "Send an email",
    "Cancel the order",
    "Revoke a token",
    "Approve the request",
    "Reject the refund",
    "Upload a file",
    "Import data",
    "Close a ticket",
    "Assign a role",
    "Pay an invoice",
    "Log out the session",
    "Deletes one record",
    "Updates the settings",
    "Removes the item",
]


@pytest.mark.parametrize("description", READ_DESCRIPTIONS)
def test_normal_read_descriptions_are_not_skipped(description):
    endpoint = {"operation_id": "getResource", "summary": description}
    assert auto_skip_reason("/api/items/1", endpoint) == ""


@pytest.mark.parametrize("description", CHANGING_DESCRIPTIONS)
def test_changing_descriptions_are_skipped_by_leading_verb(description):
    endpoint = {"operation_id": "getResource", "summary": description}
    reason = auto_skip_reason("/api/items/1", endpoint)
    assert "state-changing API description" in reason


def test_wide_action_list_still_applies_to_path_segments_and_operation_id():
    assert "state-changing path segment" in auto_skip_reason("/api/orders/1/cancel")
    assert "state-changing API description" in auto_skip_reason(
        "/api/items/1", {"operation_id": "deleteUser", "summary": "Looks harmless"}
    )
    assert "state-changing API description" in auto_skip_reason(
        "/api/items/1", {"operation_id": "getUserCreatedItems", "summary": "Looks harmless"}
    )


def test_fifteen_read_descriptions_are_probed_and_fifteen_changing_skipped(tmp_path):
    lab = _serve(
        lambda m, p, h, b: (200, {"Content-Type": "application/json"}, json.dumps({"ok": True}))
    )
    try:
        h = _case(tmp_path, [lab.url], budget=100)
        read_paths = [f"/api/read-{i}" for i in range(15)]
        changing_paths = [f"/api/change-{i}" for i in range(15)]
        paths: dict[str, dict] = {}
        for index, path in enumerate(read_paths):
            paths[path] = {
                "get": {
                    "operationId": f"getRead{index}",
                    "summary": READ_DESCRIPTIONS[index],
                }
            }
        for index, path in enumerate(changing_paths):
            paths[path] = {
                "get": {
                    "operationId": f"getChange{index}",
                    "summary": CHANGING_DESCRIPTIONS[index],
                }
            }
        spec = {
            "openapi": "3.0.3",
            "servers": [{"url": ""}],
            "paths": paths,
        }
        record_surface_document(h, document_url=lab.url + "/openapi.json", text=json.dumps(spec))
        endpoints = {ep["path"]: ep for ep in h.case()["surface"]["endpoints"]}
        for path in read_paths:
            assert endpoints[path]["status"] == "untested", path
        for path in changing_paths:
            assert endpoints[path]["status"] == "skipped", path
            assert endpoints[path]["skip_reason"], path

        summary = summarize(h.case())
        assert summary["auto_skipped"] == 15
        assert "Skipped automatically (state-changing): 15" in render_report(h.case())
        assert "15 skipped automatically as state-changing" in case_brief(h.case())

        out = _surface_sweep(h, limit=25)
        assert "Swept 15 of 15" in out
        called = {path.split("?", 1)[0] for _method, path, _headers, _body in lab.records}
        assert set(read_paths) <= called
        assert not (set(changing_paths) & called)
    finally:
        lab.close()
