"""Agent asks for more scope (C-36): request record, person answer, coach and tools."""

from __future__ import annotations

import json

import pytest

from kaiken.cli import main
from kaiken.coach import case_brief, render_next, render_status
from kaiken.errors import HarnessError
from kaiken.loop import _open_work_lines
from kaiken.service import Harness
from kaiken.tools import ToolOptions, build_tools


def _ready(tmp_path, *, stage: str = "scope") -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only only"]))
    if stage != "scope":
        h.lock_scope()
        case = h.case()
        case["stage"] = stage
        h.store.save_case(case)
    return h


@pytest.fixture
def terminal(monkeypatch):
    def type_in(answer):
        monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
        monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)

        def reply(prompt):
            value = answer() if callable(answer) else answer
            if value is None:
                raise EOFError
            return value

        monkeypatch.setattr("builtins.input", reply)

    return type_in


def test_scope_requests_reserved_and_validated(tmp_path):
    h = _ready(tmp_path)
    assert h.case()["scope_requests"] == []
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field("scope_requests", "[]")
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.add_item("scope_requests", {"target": "http://127.0.0.1:4000"})
    with pytest.raises(HarnessError, match=r"scope\.allow"):
        h.request_scope("127.0.0.1:4000", "found a link")
    with pytest.raises(HarnessError, match="reason"):
        h.request_scope("http://127.0.0.1:4000", "   ")
    with pytest.raises(HarnessError, match="secret"):
        h.request_scope("http://127.0.0.1:4000", "key sk-1234567890abcdefghijklmnop")
    out = h.request_scope("http://127.0.0.1:4000", "admin API linked from the app")
    assert "SR-1" in out
    entry = h.case()["scope_requests"][0]
    assert entry["id"] == "SR-1"
    assert entry["target"] == "http://127.0.0.1:4000"
    assert entry["reason"] == "admin API linked from the app"
    assert entry["status"] == "pending"
    assert entry["requested_at"]


def test_request_works_after_scope_lock_and_agent_cannot_answer(tmp_path):
    h = _ready(tmp_path, stage="map")
    assert "SR-1" in h.request_scope("http://127.0.0.1:4000/api", "linked from map")
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(readonly=False))}
    assert "request_scope" in tools
    assert "answer_scope_request" not in tools
    assert "scope_answer" not in tools
    out = tools["request_scope"].handler(
        target="http://127.0.0.1:5000/api", reason="linked from map"
    )
    assert "SR-2" in out
    assert "cannot approve" in out
    case = h.case()
    assert [item["id"] for item in case["scope_requests"]] == ["SR-1", "SR-2"]
    # scope.allow was not changed by the agent's request.
    assert case["scope"]["allow"] == ["http://127.0.0.1:3000"]


def test_person_answer_approves_adds_scope_and_denies(tmp_path):
    h = _ready(tmp_path, stage="map")
    h.request_scope("http://127.0.0.1:4000/api", "linked from map")
    h.request_scope("http://127.0.0.1:4001", "guessed host")
    with pytest.raises(HarnessError, match="decided_by"):
        h.answer_scope_request("SR-1", decision="approve", approved_by="", reason="ok")
    with pytest.raises(HarnessError, match="pending"):
        h.answer_scope_request("SR-99", decision="approve", approved_by="Owner", reason="ok")
    with pytest.raises(HarnessError, match="approve or deny"):
        h.answer_scope_request("SR-1", decision="maybe", approved_by="Owner", reason="ok")
    text = h.answer_scope_request(
        "SR-1", decision="approve", approved_by="Owner", reason="owned staging API"
    )
    assert "SR-1" in text and "approved" in text
    case = h.case()
    assert case["scope"]["allow"] == ["http://127.0.0.1:3000", "http://127.0.0.1:4000/api"]
    approved = case["scope_requests"][0]
    assert approved["status"] == "approved"
    assert approved["decided_by"] == "Owner"
    assert approved["decision_reason"] == "owned staging API"
    assert approved["answered_at"]
    with pytest.raises(HarnessError, match="already answered"):
        h.answer_scope_request("SR-1", decision="deny", approved_by="Owner", reason="no")
    # Deny needs a reason and does not widen scope.
    with pytest.raises(HarnessError, match="reason"):
        h.answer_scope_request("SR-2", decision="deny", approved_by="Owner", reason="")
    out = h.answer_scope_request(
        "SR-2", decision="deny", approved_by="Owner", reason="not owned by us"
    )
    assert "SR-2" in out and "denied" in out
    case = h.case()
    assert case["scope"]["allow"] == ["http://127.0.0.1:3000", "http://127.0.0.1:4000/api"]
    denied = case["scope_requests"][1]
    assert denied["status"] == "denied"
    assert denied["decision_reason"] == "not owned by us"


def test_status_next_brief_and_loop_mention_scope_requests(tmp_path):
    h = _ready(tmp_path, stage="map")
    h.request_scope("http://127.0.0.1:4000/api", "linked from map")
    case = h.case()
    gate = h.gate(case)
    status = render_status(case, gate, h.store)
    assert "Scope requests" in status
    assert "SR-1" in status and "pending" in status and "http://127.0.0.1:4000/api" in status
    nxt = render_next(case, gate, h.store)
    assert "SR-1" in nxt
    assert "answer-scope" in nxt
    assert "http://127.0.0.1:4000/api" in nxt
    brief = case_brief(case)
    assert "Scope request SR-1 pending" in brief
    assert any("SR-1" in line for line in _open_work_lines(h, case))
    # A person answers: next steps note the answer so the plan wakes up.
    h.answer_scope_request("SR-1", decision="approve", approved_by="Owner", reason="owned")
    case = h.case()
    gate = h.gate(case)
    status = render_status(case, gate, h.store)
    assert "SR-1" in status and "approved" in status
    nxt = render_next(case, gate, h.store)
    assert "SR-1" in nxt and "approved" in nxt
    assert "http://127.0.0.1:4000/api" in nxt
    brief = case_brief(case)
    assert "Scope request SR-1 approved" in brief


def test_request_scope_mcp_tool_exists_and_cannot_answer(tmp_path):
    import asyncio

    from mcp import Client

    from kaiken.mcp_server import build_server

    async def list_names():
        async with Client(build_server(tmp_path)) as client:
            return {tool.name for tool in (await client.list_tools()).tools}

    names = asyncio.run(list_names())
    assert "kaiken_request_scope" in names
    assert "kaiken_answer_scope_request" not in names
    assert not any("answer_scope" in name for name in names)


def test_cli_request_and_answer_scope(tmp_path, terminal, capsys):
    h = _ready(tmp_path, stage="map")
    code = main(
        [
            "request-scope",
            "http://127.0.0.1:4000/api",
            "--reason",
            "linked from map",
            "--path",
            str(tmp_path),
        ]
    )
    assert code == 0
    assert "SR-1" in capsys.readouterr().out
    # Without a terminal a person's answer is refused.
    assert (
        main(
            [
                "answer-scope",
                "SR-1",
                "--decision",
                "approve",
                "--by",
                "Owner",
                "--reason",
                "owned staging",
                "--path",
                str(tmp_path),
            ]
        )
        == 1
    )
    assert "person at a terminal" in capsys.readouterr().err
    assert h.case()["scope_requests"][0]["status"] == "pending"
    # A wrong typed answer cancels.
    terminal("yes")
    assert (
        main(
            [
                "answer-scope",
                "SR-1",
                "--decision",
                "approve",
                "--by",
                "Owner",
                "--reason",
                "owned staging",
                "--path",
                str(tmp_path),
            ]
        )
        == 1
    )
    assert "Nothing was recorded" in capsys.readouterr().err
    assert h.case()["scope_requests"][0]["status"] == "pending"
    terminal("approve SR-1")
    assert (
        main(
            [
                "answer-scope",
                "SR-1",
                "--decision",
                "approve",
                "--by",
                "Owner",
                "--reason",
                "owned staging",
                "--path",
                str(tmp_path),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "approved" in out
    case = h.case()
    assert case["scope_requests"][0]["status"] == "approved"
    assert "http://127.0.0.1:4000/api" in case["scope"]["allow"]


def test_request_for_a_denied_target_is_refused(tmp_path):
    h = _ready(tmp_path)
    denies = ["http://127.0.0.1:4000/admin", "secret.test", "no load tests please"]
    h.set_field("scope.deny", json.dumps(denies))
    for target in (
        "http://127.0.0.1:4000/admin",
        "http://127.0.0.1:4000/Admin/users",
        "https://secret.test/api",
    ):
        with pytest.raises(HarnessError, match=r"scope\.deny"):
            h.request_scope(target, "linked from the app")
    assert h.case()["scope_requests"] == []
    # A deny rule for one path does not block the rest of the origin.
    assert "SR-1" in h.request_scope("http://127.0.0.1:4000", "linked from the app")
    assert "SR-2" in h.request_scope("http://127.0.0.1:4000/administrators", "linked too")


def test_approval_cannot_add_a_target_that_scope_deny_covers(tmp_path):
    h = _ready(tmp_path)
    h.request_scope("http://127.0.0.1:4000/admin", "linked from the app")
    h.request_scope("http://127.0.0.1:4000", "linked from the app")
    h.set_field("scope.deny", json.dumps(["http://127.0.0.1:4000/admin"]))
    text, _digest = h.scope_request_request("SR-1")
    assert "Current scope deny: http://127.0.0.1:4000/admin" in text
    with pytest.raises(HarnessError, match=r"scope\.deny"):
        h.answer_scope_request("SR-1", decision="approve", approved_by="Owner", reason="ok")
    case = h.case()
    assert case["scope"]["allow"] == ["http://127.0.0.1:3000"]
    assert case["scope_requests"][0]["status"] == "pending"
    # A person can still deny it, and can approve the origin the rule only partly covers.
    assert "denied" in h.answer_scope_request(
        "SR-1", decision="deny", approved_by="Owner", reason="kept out on purpose"
    )
    assert "approved" in h.answer_scope_request(
        "SR-2", decision="approve", approved_by="Owner", reason="owned"
    )
    assert h.case()["scope"]["allow"] == ["http://127.0.0.1:3000", "http://127.0.0.1:4000"]
