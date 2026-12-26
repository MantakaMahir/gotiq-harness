"""Coverage report, CLI surface/export commands and MCP coverage tools."""

from __future__ import annotations

import asyncio
import json

import pytest

from kaiken import __version__
from kaiken.cli import EXIT_OK, main
from kaiken.coverage import coverage_report, export_coverage
from kaiken.report import export_content
from kaiken.service import Harness


def _endpoint(ep_id: str, status: str, **extra) -> dict:
    return {
        "id": ep_id,
        "method": "GET",
        "path": f"/api/{ep_id}",
        "url": f"http://lab.test/api/{ep_id}",
        "template": False,
        "status": status,
        "request_ids": [],
        "skip_reason": "",
        "source": "openapi:/openapi.json",
        **extra,
    }


def _base_case(**overrides) -> dict:
    case = {
        "id": "case-1",
        "title": "Coverage test",
        "status": "open",
        "stage": "report",
        "track": "bounty",
        "mode": "pro",
        "scope": {
            "authorization": "Local lab",
            "allow": ["http://127.0.0.1:3000"],
            "budget": {"max_requests": 10},
            "rules": ["read-only"],
        },
        "map": {
            "assets": ["http://127.0.0.1:3000"],
            "entrypoints": ["GET /users/v1/_debug"],
            "trust_boundaries": ["browser -> API"],
        },
        "hypotheses": [
            {
                "id": "H-1",
                "title": "Debug leak",
                "bug_class": "information-disclosure",
                "status": "proven",
                "severity": "medium",
                "target": "GET /users/v1/_debug",
                "why": "Debug route is public.",
                "impact": "Credentials leak.",
                "test_plan": "Request the debug route.",
                "risk": "read_only",
                "proof": "GET /users/v1/_debug returned plaintext credentials.",
                "evidence_ids": ["E-1"],
            }
        ],
        "evidence": [
            {"id": "E-1", "kind": "request", "summary": "debug response", "redacted": True},
            {"id": "E-2", "kind": "note", "summary": "working note", "redacted": False},
        ],
        "report": {
            "title": "Debug endpoint leaks credentials",
            "severity": "medium",
            "summary": "A debug endpoint returns plaintext credentials.",
            "steps": ["GET /users/v1/_debug and read the response."],
            "impact": "An unauthenticated caller reads user passwords.",
            "fix": "Remove or protect the debug route.",
            "verification": "GET the route again and expect 404 or 401.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
            "coverage": ["Tested /users/v1/_debug", "Skipped /createdb: state-changing"],
        },
        "usage": {"http_requests": 7, "turns": 4},
        "surface": {
            "endpoints": [
                _endpoint("EP-1", "tested", request_ids=["REQ-3"]),
                _endpoint("EP-2", "skipped", skip_reason="state-changing path segment 'createdb'"),
                _endpoint("EP-3", "untested", path="/users/v1/_debug"),
            ]
        },
    }
    case.update(overrides)
    return case


def test_coverage_report_counts_and_incomplete_surface():
    report = coverage_report(_base_case())
    assert report["version"] == __version__
    assert report["case_id"] == "case-1"
    assert report["status"] == "open"
    assert report["complete"] is False
    assert report["report_recorded"] is False
    assert report["surface"]["total"] == 3
    assert report["surface"]["tested"] == 1
    assert report["surface"]["skipped"] == 1
    assert report["surface"]["untested"] == 1
    assert report["hypotheses"]["counts"] == {
        "open": 0,
        "proven": 1,
        "not_reproduced": 0,
        "inconclusive": 0,
        "dropped": 0,
    }
    entry = report["hypotheses"]["entries"][0]
    assert entry["id"] == "H-1" and entry["has_proof"] is True
    assert entry["evidence_ids"] == ["E-1"]
    assert report["evidence"] == {"total": 2, "redacted": 1}
    assert report["report_coverage"] == [
        "Tested /users/v1/_debug",
        "Skipped /createdb: state-changing",
    ]
    assert report["usage"] == {"http_requests": 7, "turns": 4}


def test_coverage_complete_when_surface_covered_and_report_recorded():
    case = _base_case()
    case["surface"]["endpoints"][2] = _endpoint(
        "EP-3", "tested", request_ids=["REQ-4"], path="/users/v1/_debug"
    )
    report = coverage_report(case)
    assert report["report_recorded"] is True
    assert report["complete"] is True

    # An open lead keeps the case incomplete even when the report is recorded.
    with_open = _base_case()
    with_open["surface"]["endpoints"][2]["status"] = "tested"
    with_open["hypotheses"].append(
        {
            "id": "H-2",
            "title": "Open lead",
            "bug_class": "idor",
            "target": "GET /orders",
            "why": "Maybe missing checks.",
            "impact": "Possible data leak.",
            "test_plan": "Send a request.",
            "risk": "read_only",
            "status": "open",
            "evidence_ids": [],
        }
    )
    report = coverage_report(with_open)
    assert report["report_recorded"] is True
    assert report["hypotheses"]["counts"]["open"] == 1
    assert report["complete"] is False


def test_coverage_handles_closed_old_and_sparse_cases():
    closed = _base_case(status="closed", close_reason="Stopped after report.")
    closed["surface"]["endpoints"] = []
    report = coverage_report(closed)
    assert report["closed"] is True
    assert report["complete"] is True

    old = {
        "id": "case-old",
        "status": "open",
        "hypotheses": [
            {"id": "H-1", "status": "not_reproduced"},
            "not a dict",
            {"id": "H-2"},
        ],
        "evidence": ["not a dict", {"id": "E-1", "redacted": True}],
        "report": {"coverage": "not a list"},
    }
    report = coverage_report(old)
    assert report["surface"]["total"] == 0
    assert report["surface"]["endpoints"] == []
    assert report["hypotheses"]["counts"]["not_reproduced"] == 1
    assert report["hypotheses"]["counts"]["open"] == 1
    assert report["evidence"] == {"total": 1, "redacted": 1}
    assert report["report_coverage"] == []
    assert report["usage"] == {"http_requests": 0, "turns": 0}
    assert report["complete"] is False


def test_export_coverage_is_json_and_wired_into_export_content():
    case = _base_case()
    text = export_coverage(case)
    assert text.endswith("\n")
    parsed = json.loads(text)
    assert parsed["surface"]["total"] == 3
    again = json.loads(export_content(case, "coverage"))
    # The two exports can fall in different seconds.
    assert again.pop("generated_at") >= parsed.pop("generated_at")
    assert again == parsed
    with pytest.raises(Exception, match="coverage"):
        export_content(case, "nope")


def test_cli_surface_command_and_coverage_export(tmp_path, capsys):
    project = tmp_path / "proj"
    project.mkdir()
    harness = Harness(project)
    harness.init(track="bounty", mode="pro")
    harness.set_field("scope.authorization", "Self-owned local test range")
    harness.set_field("scope.allow", json.dumps(["http://127.0.0.1:9"]))
    harness.set_field("scope.budget", json.dumps({"max_requests": 10}))
    harness.set_field("scope.rules", json.dumps(["read-only only"]))
    discovered = [
        {
            "method": "GET",
            "path": "/users/v1/_debug",
            "url": "http://127.0.0.1:9/users/v1/_debug",
            "template": False,
        },
        {
            "method": "GET",
            "path": "/createdb",
            "url": "http://127.0.0.1:9/createdb",
            "template": False,
        },
    ]
    harness.record_surface(discovered=discovered, source="openapi:/openapi.json")

    assert main(["surface", "--path", str(project)]) == EXIT_OK
    out = capsys.readouterr().out
    assert (
        "API surface: 2 endpoint(s), 0 tested, 0 reached, 0 not reached, 1 skipped, 1 untested."
        in out
    )
    assert "EP-1" in out and "GET /users/v1/_debug" in out
    assert "reason=state-changing path segment 'createdb'" in out

    assert main(["surface", "--path", str(project), "--json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["total"] == 2 and data["untested"] == 1

    target = tmp_path / "coverage.json"
    assert (
        main(["export", "--path", str(project), "--out", str(target), "--format", "coverage"])
        == EXIT_OK
    )
    assert "Wrote" in capsys.readouterr().out
    exported = json.loads(target.read_text(encoding="utf-8"))
    assert exported["surface"]["total"] == 2
    assert exported["surface"]["untested"] == 1


def test_cli_surface_skip_records_reason_and_validates(tmp_path, capsys):
    project = tmp_path / "proj"
    project.mkdir()
    harness = Harness(project)
    harness.init(track="bounty", mode="pro")
    harness.set_field("scope.authorization", "Self-owned local test range")
    harness.set_field("scope.allow", json.dumps(["http://127.0.0.1:9"]))
    harness.set_field("scope.budget", json.dumps({"max_requests": 10}))
    harness.set_field("scope.rules", json.dumps(["read-only only"]))
    harness.record_surface(
        discovered=[
            {
                "method": "GET",
                "path": "/sends-email",
                "url": "http://127.0.0.1:9/sends-email",
                "template": False,
            }
        ],
        source="openapi:/openapi.json",
    )

    assert main(["surface", "--path", str(project), "--skip", "EP-1", "--reason", ""]) == 1
    err = capsys.readouterr().err
    assert "reason is required" in err

    assert (
        main(["surface", "--path", str(project), "--skip", "EP-1", "--reason", "Sends\nemail"])
        == EXIT_OK
    )
    out = capsys.readouterr().out
    assert "Skipped EP-1." in out
    assert "EP-1" in out and "reason=Sends email" in out
    assert harness.case()["surface"]["endpoints"][0]["status"] == "skipped"

    assert main(["surface", "--path", str(project), "--skip", "EP-1", "--reason", "again"]) == 1
    assert "already skipped" in capsys.readouterr().err


def test_mcp_surface_coverage_and_skip_tools(tmp_path):
    pytest.importorskip("mcp")
    from mcp import Client

    from kaiken.mcp_server import build_server

    async def call(client, name, arguments=None):
        result = await client.call_tool(name, arguments or {})
        text = "\n".join(getattr(item, "text", "") for item in result.content)
        return bool(result.is_error), text

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            tools = {tool.name for tool in (await client.list_tools()).tools}
            assert {"kaiken_surface", "kaiken_surface_skip", "kaiken_coverage"} <= tools
            assert (await call(client, "kaiken_surface"))[0] is True  # no case yet
            assert (await call(client, "kaiken_init", {"name": "Coverage Bridge"}))[0] is False

            is_error, text = await call(client, "kaiken_surface")
            assert is_error is False
            assert json.loads(text)["total"] == 0

            is_error, text = await call(client, "kaiken_coverage")
            assert is_error is False
            data = json.loads(text)
            assert data["surface"]["total"] == 0
            assert data["complete"] is False

            is_error, text = await call(
                client,
                "kaiken_surface_skip",
                {"endpoint_id": "EP-404", "reason": "no such endpoint"},
            )
            assert is_error is True
            assert "no endpoint" in text

    asyncio.run(scenario())


def test_coverage_lists_configured_and_used_identities():
    case = _base_case()
    case["scope"]["identities"] = [
        {"name": "alice", "role": "owner"},
        {"name": "bob", "role": "other"},
    ]
    case["surface"]["endpoints"][0]["identity"] = "alice"
    report = coverage_report(case)
    assert report["identities"]["configured"] == [
        {"name": "alice", "role": "owner"},
        {"name": "bob", "role": "other"},
    ]
    assert report["identities"]["used"] == ["alice"]
