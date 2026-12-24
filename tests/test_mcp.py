"""MCP bridge: tools, gate errors and multi-case support through a real MCP client."""

from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp")

from mcp import Client

from gotiq.mcp_server import build_server


async def _call(client, name: str, arguments: dict | None = None) -> tuple[bool, str]:
    result = await client.call_tool(name, arguments or {})
    text = "\n".join(getattr(item, "text", "") for item in result.content)
    return bool(result.is_error), text


def test_mcp_lists_tools_and_returns_gate_blockers_without_crashing(tmp_path):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            tools = {tool.name for tool in (await client.list_tools()).tools}
            expected = {
                "gotiq_init",
                "gotiq_status",
                "gotiq_next",
                "gotiq_case",
                "gotiq_explain",
                "gotiq_set",
                "gotiq_add",
                "gotiq_add_hypothesis",
                "gotiq_add_evidence",
                "gotiq_prove",
                "gotiq_resolve",
                "gotiq_list_cases",
                "gotiq_new_case",
                "gotiq_use_case",
                "gotiq_approve",
                "gotiq_check",
                "gotiq_advance",
                "gotiq_close",
                "gotiq_report",
                "gotiq_surface",
                "gotiq_surface_skip",
                "gotiq_surface_import",
                "gotiq_surface_sweep",
                "gotiq_surface_test",
                "gotiq_coverage",
                "gotiq_http_request",
                "gotiq_http_replay",
                "gotiq_http_history",
                "gotiq_http_diff",
            }
            assert expected <= tools

            is_error, text = await _call(client, "gotiq_status")
            assert is_error is True
            assert "No Gotiq case" in text

            is_error, text = await _call(
                client, "gotiq_init", {"name": "MCP Shop", "mode": "guided"}
            )
            assert is_error is False
            init = json.loads(text)
            assert init["ok"] is True and init["case_id"].startswith("case-")

            is_error, text = await _call(client, "gotiq_init", {"name": "Again"})
            assert is_error is True
            assert "already set up" in text

            is_error, text = await _call(client, "gotiq_advance")
            assert is_error is True
            assert "Gate blocked for stage 'scope'" in text
            assert "Record who authorised the work" in text

            is_error, text = await _call(client, "gotiq_status")
            assert is_error is False
            status = json.loads(text)
            assert status["stage"] == "scope"
            assert status["gate"]["passed"] is False
            assert len(status["gate"]["blockers"]) == 4

            is_error, text = await _call(client, "gotiq_next")
            assert is_error is False
            assert "Checklist:" in text and "Why it matters:" in text

            is_error, text = await _call(client, "gotiq_case")
            assert is_error is False
            case_view = json.loads(text)
            assert case_view["id"] == init["case_id"]
            assert case_view["title"] == "MCP Shop"
            assert case_view["stage"] == "scope"
            assert case_view["scope"]["authorization"] == ""

            is_error, text = await _call(client, "gotiq_explain", {"stage": "retest"})
            assert is_error is False
            assert "security property" in text.lower()

            for field, value in [
                ("scope.authorization", "Self-owned local test range"),
                ("scope.allow", json.dumps(["http://127.0.0.1:3000"])),
                ("scope.budget", json.dumps({"max_requests": 10})),
                ("scope.rules", json.dumps(["read-only payloads only"])),
            ]:
                is_error, text = await _call(client, "gotiq_set", {"field": field, "value": value})
                assert is_error is False, text

            is_error, text = await _call(client, "gotiq_check")
            assert is_error is False
            assert json.loads(text)["passed"] is True

            is_error, text = await _call(client, "gotiq_advance")
            assert is_error is False
            assert "Advanced to Map the system" in text

            is_error, text = await _call(client, "gotiq_status")
            assert json.loads(text)["stage"] == "map"

    asyncio.run(scenario())


def test_mcp_parallel_adds_do_not_lose_evidence(tmp_path, monkeypatch):
    import time

    from gotiq.store import Store

    original = Store.save_case

    def slow_save(self, case):
        time.sleep(0.01)
        original(self, case)

    monkeypatch.setattr(Store, "save_case", slow_save)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            is_error, text = await _call(client, "gotiq_init", {"name": "Parallel"})
            assert is_error is False
            calls = [
                client.call_tool(
                    "gotiq_add_evidence",
                    {"kind": "log", "summary": f"parallel evidence {i}"},
                )
                for i in range(12)
            ]
            results = await asyncio.gather(*calls)
            assert all(not result.is_error for result in results)
            is_error, text = await _call(client, "gotiq_case")
            assert is_error is False
            evidence = json.loads(text)["evidence"]
            assert len(evidence) == 12
            assert len({item["id"] for item in evidence}) == 12

    asyncio.run(scenario())


def test_mcp_review_gates_approvals_and_case_switching(tmp_path):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            _, text = await _call(client, "gotiq_init", {"name": "First", "track": "engineer"})
            first_id = json.loads(text)["case_id"]
            for field, value in [
                ("scope.authorization", "Self-owned local test range"),
                ("scope.allow", json.dumps(["http://127.0.0.1:3000"])),
                ("scope.budget", json.dumps({"max_requests": 10})),
                ("scope.rules", json.dumps(["read-only payloads only"])),
            ]:
                await _call(client, "gotiq_set", {"field": field, "value": value})
            assert (await _call(client, "gotiq_advance"))[0] is False

            for field, value in [
                ("map.assets", json.dumps(["http://127.0.0.1:3000"])),
                ("map.entrypoints", json.dumps(["GET /orders"])),
                ("map.trust_boundaries", json.dumps(["browser to API"])),
            ]:
                assert (await _call(client, "gotiq_set", {"field": field, "value": value}))[
                    0
                ] is False
            assert (await _call(client, "gotiq_advance"))[0] is False

            is_error, text = await _call(
                client,
                "gotiq_add_hypothesis",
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

            is_error, text = await _call(client, "gotiq_check")
            assert json.loads(text)["passed"] is False
            assert "recorded approval" in text

            is_error, text = await _call(
                client, "gotiq_approve", {"scope": "H-1", "reason": "Lab", "approved_by": ""}
            )
            assert is_error is True
            assert "approved_by" in text

            is_error, text = await _call(
                client,
                "gotiq_approve",
                {
                    "scope": "H-1",
                    "reason": "User approved the active test",
                    "approved_by": "Mantaka",
                },
            )
            assert is_error is False, text
            assert "by Mantaka" in text

            assert (await _call(client, "gotiq_check"))[0] is False
            assert (await _call(client, "gotiq_advance"))[0] is False

            is_error, text = await _call(
                client,
                "gotiq_add_evidence",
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
                "gotiq_prove",
                {
                    "hypothesis_id": "H-1",
                    "proof": "A negative quantity makes the total negative.",
                    "evidence_ids": ["E-1"],
                },
            )
            assert is_error is False, text

            is_error, text = await _call(
                client,
                "gotiq_prove",
                {"hypothesis_id": "H-1", "proof": "x", "evidence_ids": ["E-9"]},
            )
            assert is_error is True
            assert "missing evidence E-9" in text

            assert (await _call(client, "gotiq_advance"))[0] is False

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
                client, "gotiq_set", {"field": "report", "value": json.dumps(report)}
            )
            assert is_error is False, text
            assert (await _call(client, "gotiq_advance"))[0] is False

            # Engineer track: skipping fix is refused with a clear reason.
            is_error, text = await _call(client, "gotiq_advance", {"skip_reason": "not today"})
            assert is_error is True
            assert "required for the engineer track" in text

            is_error, text = await _call(client, "gotiq_report")
            assert is_error is False
            assert "# Negative order total" in text
            assert "Outcome:" not in text

            is_error, text = await _call(
                client, "gotiq_new_case", {"title": "Second", "track": "bounty", "mode": "pro"}
            )
            assert is_error is False, text
            second_id = json.loads(text)["case_id"]
            assert second_id != first_id

            is_error, text = await _call(client, "gotiq_status")
            assert json.loads(text)["title"] == "Second"
            assert json.loads(text)["mode"] == "pro"

            is_error, text = await _call(client, "gotiq_list_cases")
            listing = json.loads(text)
            assert listing["active_case"] == second_id
            assert len(listing["cases"]) == 2

            is_error, text = await _call(client, "gotiq_use_case", {"case_id": first_id})
            assert is_error is False, text
            is_error, text = await _call(client, "gotiq_status")
            assert json.loads(text)["title"] == "First"
            assert json.loads(text)["stage"] == "fix"

            is_error, text = await _call(
                client, "gotiq_use_case", {"case_id": "case-does-not-exist"}
            )
            assert is_error is True and "no case" in text

            is_error, text = await _call(client, "gotiq_close", {"reason": ""})
            assert is_error is True and "reason" in text
            is_error, text = await _call(
                client, "gotiq_close", {"reason": "Stopping after the report in this smoke test."}
            )
            assert is_error is False, text
            is_error, text = await _call(client, "gotiq_close", {"reason": "again"})
            assert is_error is True and "already closed" in text

    asyncio.run(scenario())
