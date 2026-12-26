"""MCP bridge: tools, gate errors and multi-case support through a real MCP client."""

from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp")

from mcp import Client

from kaiken.mcp_server import build_server
from kaiken.service import Harness


async def _call(client, name: str, arguments: dict | None = None) -> tuple[bool, str]:
    result = await client.call_tool(name, arguments or {})
    text = "\n".join(getattr(item, "text", "") for item in result.content)
    return bool(result.is_error), text


def test_mcp_lists_tools_and_returns_gate_blockers_without_crashing(tmp_path):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            tools = {tool.name for tool in (await client.list_tools()).tools}
            expected = {
                "kaiken_init",
                "kaiken_status",
                "kaiken_next",
                "kaiken_case",
                "kaiken_explain",
                "kaiken_set",
                "kaiken_add",
                "kaiken_add_hypothesis",
                "kaiken_add_evidence",
                "kaiken_prove",
                "kaiken_resolve",
                "kaiken_verify",
                "kaiken_list_cases",
                "kaiken_new_case",
                "kaiken_use_case",
                "kaiken_approve",
                "kaiken_check",
                "kaiken_advance",
                "kaiken_close",
                "kaiken_report",
                "kaiken_surface",
                "kaiken_surface_skip",
                "kaiken_surface_import",
                "kaiken_surface_sweep",
                "kaiken_surface_test",
                "kaiken_coverage",
                "kaiken_http_request",
                "kaiken_http_replay",
                "kaiken_http_history",
                "kaiken_http_diff",
            }
            assert expected <= tools

            is_error, text = await _call(client, "kaiken_status")
            assert is_error is True
            assert "No Kaiken case" in text

            is_error, text = await _call(
                client, "kaiken_init", {"name": "MCP Shop", "mode": "guided"}
            )
            assert is_error is False
            init = json.loads(text)
            assert init["ok"] is True and init["case_id"].startswith("case-")

            is_error, text = await _call(client, "kaiken_init", {"name": "Again"})
            assert is_error is True
            assert "already set up" in text

            is_error, text = await _call(client, "kaiken_advance")
            assert is_error is True
            assert "Gate blocked for stage 'scope'" in text
            assert "Record who authorised the work" in text

            is_error, text = await _call(client, "kaiken_status")
            assert is_error is False
            status = json.loads(text)
            assert status["stage"] == "scope"
            assert status["gate"]["passed"] is False
            assert len(status["gate"]["blockers"]) == 4

            is_error, text = await _call(client, "kaiken_next")
            assert is_error is False
            assert "Checklist:" in text and "Why it matters:" in text

            is_error, text = await _call(client, "kaiken_case")
            assert is_error is False
            case_view = json.loads(text)
            assert case_view["id"] == init["case_id"]
            assert case_view["title"] == "MCP Shop"
            assert case_view["stage"] == "scope"
            assert case_view["scope"]["authorization"] == ""

            is_error, text = await _call(client, "kaiken_explain", {"stage": "retest"})
            assert is_error is False
            assert "security property" in text.lower()

            for field, value in [
                ("scope.authorization", "Self-owned local test range"),
                ("scope.allow", json.dumps(["http://127.0.0.1:3000"])),
                ("scope.budget", json.dumps({"max_requests": 10})),
                ("scope.rules", json.dumps(["read-only payloads only"])),
            ]:
                is_error, text = await _call(client, "kaiken_set", {"field": field, "value": value})
                assert is_error is False, text

            is_error, text = await _call(client, "kaiken_check")
            assert is_error is False
            assert json.loads(text)["passed"] is True

            is_error, text = await _call(client, "kaiken_advance")
            assert is_error is False
            assert "Advanced to Map the system" in text

            is_error, text = await _call(client, "kaiken_status")
            assert json.loads(text)["stage"] == "map"

    asyncio.run(scenario())


def test_mcp_parallel_adds_do_not_lose_evidence(tmp_path, monkeypatch):
    import time

    from kaiken.store import Store

    original = Store.save_case

    def slow_save(self, case):
        time.sleep(0.01)
        original(self, case)

    monkeypatch.setattr(Store, "save_case", slow_save)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            is_error, text = await _call(client, "kaiken_init", {"name": "Parallel"})
            assert is_error is False
            calls = [
                client.call_tool(
                    "kaiken_add_evidence",
                    {"kind": "log", "summary": f"parallel evidence {i}"},
                )
                for i in range(12)
            ]
            results = await asyncio.gather(*calls)
            assert all(not result.is_error for result in results)
            is_error, text = await _call(client, "kaiken_case")
            assert is_error is False
            evidence = json.loads(text)["evidence"]
            assert len(evidence) == 12
            assert len({item["id"] for item in evidence}) == 12

    asyncio.run(scenario())


def test_mcp_review_gates_approvals_and_case_switching(tmp_path):
    async def scenario() -> None:
        async with Client(build_server(tmp_path, lab_approvals=True)) as client:
            _, text = await _call(client, "kaiken_init", {"name": "First", "track": "engineer"})
            first_id = json.loads(text)["case_id"]
            for field, value in [
                ("scope.authorization", "Self-owned local test range"),
                ("scope.allow", json.dumps(["http://127.0.0.1:3000"])),
                ("scope.budget", json.dumps({"max_requests": 10})),
                ("scope.rules", json.dumps(["read-only payloads only"])),
            ]:
                await _call(client, "kaiken_set", {"field": field, "value": value})
            assert (await _call(client, "kaiken_advance"))[0] is False

            for field, value in [
                ("map.assets", json.dumps(["http://127.0.0.1:3000"])),
                ("map.entrypoints", json.dumps(["GET /orders"])),
                ("map.trust_boundaries", json.dumps(["browser to API"])),
            ]:
                assert (await _call(client, "kaiken_set", {"field": field, "value": value}))[
                    0
                ] is False
            assert (await _call(client, "kaiken_advance"))[0] is False

            is_error, text = await _call(
                client,
                "kaiken_add_hypothesis",
                {
                    "title": "Order price can go negative",
                    "bug_class": "business logic",
                    "target": "POST /orders",
                    "why": "Quantity is not validated.",
                    "impact": "A user pays less than zero.",
                    "test_plan": "Create an order with a negative quantity.",
                    "risk": "active",
                },
            )
            assert is_error is False, text

            is_error, text = await _call(client, "kaiken_check")
            assert json.loads(text)["passed"] is False
            assert "recorded approval" in text

            is_error, text = await _call(
                client, "kaiken_approve", {"scope": "H-1", "reason": "Lab", "approved_by": ""}
            )
            assert is_error is True
            assert "approved_by" in text

            is_error, text = await _call(
                client,
                "kaiken_approve",
                {
                    "scope": "H-1",
                    "reason": "User approved the active test",
                    "approved_by": "Mantaka",
                },
            )
            assert is_error is False, text
            assert "by Mantaka" in text
            # Lab mode is an opt-in, and it leaves a mark in the case and the report.
            approval = json.loads((await _call(client, "kaiken_case"))[1])["approvals"][0]
            assert approval["method"] == "lab"
            assert "NOT verified by a person" in (await _call(client, "kaiken_report"))[1]

            assert (await _call(client, "kaiken_check"))[0] is False
            assert (await _call(client, "kaiken_advance"))[0] is False

            is_error, text = await _call(
                client,
                "kaiken_add_evidence",
                {
                    "kind": "request",
                    "summary": "Order total is -5",
                    "hypothesis_id": "H-1",
                    "redacted": True,
                },
            )
            assert is_error is False, text
            is_error, text = await _call(
                client,
                "kaiken_prove",
                {
                    "hypothesis_id": "H-1",
                    "proof": "A negative quantity makes the total negative.",
                    "evidence_ids": ["E-1"],
                },
            )
            assert is_error is False, text

            is_error, text = await _call(
                client,
                "kaiken_prove",
                {"hypothesis_id": "H-1", "proof": "x", "evidence_ids": ["E-9"]},
            )
            assert is_error is True
            assert "missing evidence E-9" in text

            assert (await _call(client, "kaiken_advance"))[0] is False

            report = {
                "title": "Negative order total",
                "severity": "medium",
                "summary": "The order endpoint accepts negative quantities.",
                "steps": [
                    "Sign in.",
                    "POST /orders with quantity -1.",
                    "Observe a negative total.",
                ],
                "impact": "A user can reduce the amount charged.",
                "fix": "Reject quantities below 1.",
                "verification": "Repeat the request and expect 400.",
                "hypothesis_id": "H-1",
                "evidence_ids": ["E-1"],
                "private": True,
            }
            is_error, text = await _call(
                client, "kaiken_set", {"field": "report", "value": json.dumps(report)}
            )
            assert is_error is False, text
            assert (await _call(client, "kaiken_advance"))[0] is False

            # Engineer track: skipping fix is refused with a clear reason.
            is_error, text = await _call(client, "kaiken_advance", {"skip_reason": "not today"})
            assert is_error is True
            assert "required for the engineer track" in text

            is_error, text = await _call(client, "kaiken_report")
            assert is_error is False
            assert "# Negative order total" in text
            assert "Outcome:" not in text

            is_error, text = await _call(
                client, "kaiken_new_case", {"title": "Second", "track": "bounty", "mode": "pro"}
            )
            assert is_error is False, text
            second_id = json.loads(text)["case_id"]
            assert second_id != first_id

            is_error, text = await _call(client, "kaiken_status")
            assert json.loads(text)["title"] == "Second"
            assert json.loads(text)["mode"] == "pro"

            is_error, text = await _call(client, "kaiken_list_cases")
            listing = json.loads(text)
            assert listing["active_case"] == second_id
            assert len(listing["cases"]) == 2

            is_error, text = await _call(client, "kaiken_use_case", {"case_id": first_id})
            assert is_error is False, text
            is_error, text = await _call(client, "kaiken_status")
            assert json.loads(text)["title"] == "First"
            assert json.loads(text)["stage"] == "fix"

            is_error, text = await _call(
                client, "kaiken_use_case", {"case_id": "case-does-not-exist"}
            )
            assert is_error is True and "no case" in text

            is_error, text = await _call(client, "kaiken_close", {"reason": ""})
            assert is_error is True and "reason" in text
            is_error, text = await _call(
                client, "kaiken_close", {"reason": "Stopping after the report in this smoke test."}
            )
            assert is_error is False, text
            is_error, text = await _call(client, "kaiken_close", {"reason": "again"})
            assert is_error is True and "already closed" in text

    asyncio.run(scenario())


def _case_with_active_lead(root):
    h = Harness(root)
    h.init()
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["Test accounts only"])
    h.advance()
    h.add_hypothesis(
        title="Order price can go negative",
        bug_class="business logic",
        target="POST /orders",
        why="Quantity is not validated.",
        impact="A user pays less than zero.",
        test_plan="Create an order with a negative quantity.",
        risk="active",
    )
    return h


def test_an_agent_cannot_approve_its_own_test_over_mcp(tmp_path):
    h = _case_with_active_lead(tmp_path)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            ask = {"scope": "H-1", "reason": "Trust me; $(calc)", "approved_by": "Owner"}
            for scope in ("H-1", "http-write", "fix", "active-tests", "write-tests"):
                is_error, text = await _call(client, "kaiken_approve", {**ask, "scope": scope})
                assert is_error is True
                assert f"kaiken approve {scope} --path " in text
                assert str(tmp_path) in text
                # The person pastes this command, so agent text must not be part of it.
                assert "$(calc)" not in text
            is_error, text = await _call(client, "kaiken_approve", {**ask, "scope": "H-9; rm x"})
            assert is_error is True and "must be a hypothesis id" in text
            forged = json.dumps({"scope": "H-1", "decision": "approved", "approved_by": "Owner"})
            for tool, args in (
                ("kaiken_add", {"list_field": "approvals", "item": forged}),
                ("kaiken_set", {"field": "approvals", "value": f"[{forged}]"}),
            ):
                assert (await _call(client, tool, args))[0] is True
            assert h.case()["approvals"] == []

            # After the person approves at their terminal, the same call confirms it.
            h.approve("H-1", "Lab", "Owner", method="terminal")
            assert await _call(client, "kaiken_approve", ask) == (False, "H-1 is approved.")
            h.approve("active-tests", "Lab", "Owner", method="terminal")
            wide = await _call(client, "kaiken_approve", {**ask, "scope": "active-tests"})
            assert wide == (False, "active-tests is approved.")

    asyncio.run(scenario())


def test_an_agent_cannot_widen_scope_over_mcp_after_the_scope_stage(tmp_path):
    h = _case_with_active_lead(tmp_path)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            for field, value in (
                ("scope.allow", '["https://victim.test"]'),
                ("scope.deny", "[]"),
                ("scope", '{"allow": ["https://victim.test"]}'),
                (".scope..allow", '["https://victim.test"]'),
            ):
                is_error, text = await _call(client, "kaiken_set", {"field": field, "value": value})
                assert is_error is True and "scope is fixed" in text, field
            widen = {"list_field": "scope.allow", "item": "https://victim.test"}
            assert (await _call(client, "kaiken_add", widen))[0] is True
            assert h.case()["scope"]["allow"] == ["http://127.0.0.1:3000"]
            # Making scope tighter is always allowed.
            tighten = {"list_field": "scope.deny", "item": "http://127.0.0.1:3000/admin"}
            assert (await _call(client, "kaiken_add", tighten))[0] is False
            note = {"field": "map.notes", "value": "ok"}
            assert (await _call(client, "kaiken_set", note))[0] is False

    asyncio.run(scenario())
