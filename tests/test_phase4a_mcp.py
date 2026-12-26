"""Phase 4A MCP toolbox: browser, callback listener, sandbox, skill packs, record_finding."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest

pytest.importorskip("mcp")

from mcp import Client

from kaiken import browser as browser_module
from kaiken import oob as oob_module
from kaiken import sandbox as sandbox_module
from kaiken import skills as skills_module
from kaiken.cli import _cmd_mcp, build_parser
from kaiken.errors import HarnessError
from kaiken.gates import prove_evidence
from kaiken.mcp_server import INSTRUCTIONS, build_server
from kaiken.scope import ScopePolicy, ShellNetworkPolicy
from kaiken.service import Harness

# Ignore any system proxy: loopback tests must stay local.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

EXISTING_TOOLS = {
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
    "kaiken_http_request",
    "kaiken_http_replay",
    "kaiken_http_history",
    "kaiken_http_diff",
    "kaiken_surface",
    "kaiken_surface_import",
    "kaiken_surface_sweep",
    "kaiken_js_routes",
    "kaiken_surface_skip",
    "kaiken_surface_test",
    "kaiken_coverage",
}
NEW_TOOLS = {
    "kaiken_browser",
    "kaiken_oob",
    "kaiken_sandbox",
    "kaiken_skill",
    "kaiken_record_finding",
    "kaiken_http_body",
    "kaiken_http_batch",
    "kaiken_websocket",
    "kaiken_http_cookies",
    "kaiken_crawl",
    "kaiken_traffic_checks",
    "kaiken_proof_script",
    "kaiken_retest",
    "kaiken_import_har",
    "kaiken_http_login",
    "kaiken_access_matrix",
    "kaiken_checker",
    "kaiken_canary",
    "kaiken_ai_check",
    "kaiken_record_created",
    "kaiken_body_fields",
    "kaiken_request_scope",
    "kaiken_source_routes",
}


async def _call(client, name: str, arguments: dict | None = None) -> tuple[bool, str]:
    result = await client.call_tool(name, arguments or {})
    text = "\n".join(getattr(item, "text", "") for item in result.content)
    return bool(result.is_error), text


async def _init(client, name: str = "MCP toolbox") -> str:
    is_error, text = await _call(client, "kaiken_init", {"name": name})
    assert is_error is False, text
    return json.loads(text)["case_id"]


async def _set_scope(
    client,
    allow: list[str],
    *,
    budget: int = 10,
    minutes: int | None = None,
    rules: list[str] | None = None,
) -> None:
    budget_value: dict[str, int] = {"max_requests": budget}
    if minutes is not None:
        budget_value["max_minutes"] = minutes
    fields = [
        ("scope.authorization", "Self-owned local lab"),
        ("scope.allow", json.dumps(allow)),
        ("scope.budget", json.dumps(budget_value)),
        ("scope.rules", json.dumps(rules or ["read-only payloads only"])),
    ]
    for field, value in fields:
        is_error, text = await _call(client, "kaiken_set", {"field": field, "value": value})
        assert is_error is False, text


async def _tools(server) -> list:
    listed = await server.list_tools()
    return getattr(listed, "tools", listed)


class _FakeBrowserSession:
    created: ClassVar[list[_FakeBrowserSession]] = []

    def __init__(self, artifacts_dir, policy):
        self.artifacts_dir = Path(artifacts_dir)
        self.policy = policy
        self.calls: list[tuple[str, dict]] = []
        self.closed = False
        self.blocked: list[str] = []
        _FakeBrowserSession.created.append(self)

    def act(self, action, **kwargs):
        self.calls.append((action, kwargs))
        if action == "goto" and not self.policy.allows_url(kwargs.get("url", "")):
            raise HarnessError(
                f"refused: {kwargs.get('url', '')} is outside recorded scope or denied"
            )
        return f"acted {action}"

    def close(self):
        self.closed = True


def test_mcp_browser_action_uses_manager_and_live_scope_policy(tmp_path, monkeypatch):
    _FakeBrowserSession.created = []
    monkeypatch.setattr(browser_module, "BrowserSession", _FakeBrowserSession)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            await _set_scope(client, ["http://127.0.0.1:3000"])

            is_error, text = await _call(
                client,
                "kaiken_browser",
                {"action": "goto", "url": "http://127.0.0.1:3000/login", "timeout": 500},
            )
            assert is_error is False, text
            assert text == "acted goto"

            assert len(_FakeBrowserSession.created) == 1
            session = _FakeBrowserSession.created[0]
            assert session.calls == [
                (
                    "goto",
                    {
                        "url": "http://127.0.0.1:3000/login",
                        "selector": "",
                        "text": "",
                        "script": "",
                        "timeout": 500,
                    },
                )
            ]
            assert isinstance(session.policy, ScopePolicy)
            assert session.artifacts_dir == tmp_path / ".kaiken"
            assert session.policy.allows_url("http://127.0.0.1:3000/login") is True
            assert session.policy.allows_url("http://evil.test/") is False
            assert session.policy.allows_method("GET") is True
            assert session.policy.allows_method("POST") is False

            # A recorded approval is picked up live by the same policy object.
            h = Harness(tmp_path)
            h.approve("http-write", "Lab write check", "Owner", method="terminal")
            session.policy._loaded_at = float("-inf")
            assert session.policy.allows_method("POST") is True

            # A browser target action locks scope like HTTP tools.
            assert Harness(tmp_path).case()["scope_locked"] is True
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "scope.allow", "value": '["http://evil.test"]'},
            )
            assert is_error is True and "scope is fixed" in text

            is_error, text = await _call(client, "kaiken_browser", {"action": "fly"})
            assert is_error is True

    asyncio.run(scenario())


def test_mcp_browser_refuses_out_of_scope_closed_case_and_time_budget(tmp_path, monkeypatch):
    # Real BrowserManager, BrowserSession and ScopePolicy. These refusals happen
    # before Playwright is imported or started.
    monkeypatch.setattr(ScopePolicy, "REFRESH_SECONDS", 0)

    async def out_of_scope_and_closed() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            await _set_scope(client, ["http://127.0.0.1:3000"])
            is_error, text = await _call(
                client, "kaiken_browser", {"action": "goto", "url": "http://evil.test/"}
            )
            assert is_error is True and "outside recorded scope" in text

            is_error, text = await _call(
                client, "kaiken_browser", {"action": "goto", "url": "ftp://127.0.0.1:3000/"}
            )
            assert is_error is True and "http(s) url" in text

            Harness(tmp_path).close("Case done.")
            is_error, text = await _call(client, "kaiken_browser", {"action": "snapshot"})
            assert is_error is True and "case is closed" in text
            is_error, text = await _call(
                client,
                "kaiken_browser",
                {"action": "goto", "url": "http://127.0.0.1:3000/login"},
            )
            assert is_error is True and "case is closed" in text

    asyncio.run(out_of_scope_and_closed())

    budget_dir = tmp_path / "budget"
    budget_dir.mkdir()

    async def time_budget() -> None:
        async with Client(build_server(budget_dir)) as client:
            await _init(client)
            await _set_scope(client, ["http://127.0.0.1:3000"], minutes=1)
            h = Harness(budget_dir)
            case = h.case()
            case.setdefault("usage", {})["started_at"] = "2000-01-01T00:00:00Z"
            h.store.save_case(case)
            is_error, text = await _call(
                client,
                "kaiken_browser",
                {"action": "goto", "url": "http://127.0.0.1:3000/login"},
            )
            assert is_error is True and "time budget reached" in text

    asyncio.run(time_budget())


def test_mcp_network_call_before_scope_setup_does_not_lock_scope(tmp_path):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            is_error, _text = await _call(client, "kaiken_http_request", {"url": "/x"})
            assert is_error is True
            assert Harness(tmp_path).case().get("scope_locked") is not True
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "scope.authorization", "value": "Self-owned local lab"},
            )
            assert is_error is False, text
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "scope.allow", "value": '["http://127.0.0.1:3000"]'},
            )
            assert is_error is False, text
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "scope.rules", "value": '["read-only payloads only"]'},
            )
            assert is_error is False, text
            is_error, text = await _call(client, "kaiken_http_request", {"url": "/x"})
            assert is_error is True and "scope.budget.max_requests" in text
            assert Harness(tmp_path).case().get("scope_locked") is not True
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "scope.budget", "value": '{"max_requests": 10}'},
            )
            assert is_error is False, text
            is_error, _text = await _call(
                client, "kaiken_http_request", {"url": "http://evil.test/"}
            )
            assert is_error is True
            assert Harness(tmp_path).case().get("scope_locked") is True

    asyncio.run(scenario())


def test_mcp_browser_reports_missing_playwright(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            is_error, text = await _call(client, "kaiken_browser", {"action": "snapshot"})
            assert is_error is True
            assert "Browser tool needs Playwright" in text
            assert "playwright install chromium" in text

    asyncio.run(scenario())


def test_mcp_browser_closes_on_case_switch_and_server_close(tmp_path, monkeypatch):
    _FakeBrowserSession.created = []
    monkeypatch.setattr(browser_module, "BrowserSession", _FakeBrowserSession)
    server = build_server(tmp_path)

    async def scenario() -> None:
        async with Client(server) as client:
            await _init(client, "First")
            await _set_scope(client, ["http://127.0.0.1:3000"])
            is_error, text = await _call(client, "kaiken_browser", {"action": "snapshot"})
            assert is_error is False, text
            first = _FakeBrowserSession.created[0]
            assert first.closed is False

            is_error, text = await _call(client, "kaiken_new_case", {"title": "Second"})
            assert is_error is False, text
            assert first.closed is True

            is_error, text = await _call(client, "kaiken_browser", {"action": "snapshot"})
            assert is_error is False, text
            assert len(_FakeBrowserSession.created) == 2
            second = _FakeBrowserSession.created[1]
            assert second.policy is not first.policy
            assert Harness(tmp_path).case()["title"] == "Second"
        # Leaving the client runs the server lifespan cleanup.
        assert second.closed is True
        assert first.closed is True

    asyncio.run(scenario())
    server.cleanup()
    server.cleanup()


def test_mcp_oob_loopback_start_new_url_poll_stop(tmp_path):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            is_error, text = await _call(client, "kaiken_oob", {"action": "start"})
            assert is_error is False, text
            started = json.loads(text)
            assert started["running"] is True
            assert started["bind_host"] == "127.0.0.1"
            assert started["port"] > 0
            assert started["base_url"] == f"http://127.0.0.1:{started['port']}"

            is_error, text = await _call(client, "kaiken_oob", {"action": "start"})
            assert is_error is True and "already running" in text

            is_error, text = await _call(
                client, "kaiken_oob", {"action": "new_url", "label": "blind-ssrf"}
            )
            assert is_error is False, text
            issued = json.loads(text)
            assert issued["url"].startswith(started["base_url"] + "/oob/")
            token = issued["token"]
            assert issued["stats"]["issued"] == 1

            with _OPENER.open(issued["url"] + "?probe=1", timeout=5) as response:
                assert response.status == 200

            is_error, text = await _call(client, "kaiken_oob", {"action": "poll", "since_id": 0})
            assert is_error is False, text
            polled = json.loads(text)
            assert len(polled["callbacks"]) == 1
            callback = polled["callbacks"][0]
            assert callback["token"] == token
            assert callback["method"] == "GET"
            assert callback["query"] == "probe=1"
            assert polled["next_since"] == 1

            is_error, text = await _call(client, "kaiken_oob", {"action": "poll", "since_id": 1})
            assert is_error is False and json.loads(text)["callbacks"] == []
            is_error, text = await _call(client, "kaiken_oob", {"action": "poll", "token": "nope"})
            assert is_error is False and json.loads(text)["callbacks"] == []

            is_error, text = await _call(client, "kaiken_oob", {"action": "stop"})
            assert is_error is False
            assert json.loads(text)["running"] is False
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", started["port"]), timeout=1).close()

            # Callbacks stay readable after stop.
            is_error, text = await _call(client, "kaiken_oob", {"action": "poll", "since_id": 0})
            assert is_error is False and len(json.loads(text)["callbacks"]) == 1
            is_error, text = await _call(client, "kaiken_oob", {"action": "new_url"})
            assert is_error is True and "not running" in text

    asyncio.run(scenario())


def _wait_port_released(port: int) -> None:
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                pass
        except OSError:
            return
        time.sleep(0.05)
    pytest.fail(f"port {port} still accepts connections after cleanup")


def test_mcp_oob_listener_stops_when_client_closes(tmp_path):
    port_holder: dict[str, int] = {}

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            is_error, text = await _call(client, "kaiken_oob", {"action": "start"})
            assert is_error is False, text
            port_holder["port"] = json.loads(text)["port"]
        _wait_port_released(port_holder["port"])

    asyncio.run(scenario())


def test_mcp_cleanup_hook_stops_running_listener_directly(tmp_path):
    server = build_server(tmp_path)

    async def scenario() -> None:
        async with Client(server) as client:
            is_error, text = await _call(client, "kaiken_oob", {"action": "start"})
            assert is_error is False, text
            port = json.loads(text)["port"]
            server.cleanup()
            server.cleanup()
            _wait_port_released(port)

    asyncio.run(scenario())


def test_mcp_oob_non_loopback_needs_server_flag(tmp_path, monkeypatch):
    async def refused() -> None:
        async with Client(build_server(tmp_path)) as client:
            is_error, text = await _call(
                client,
                "kaiken_oob",
                {
                    "action": "start",
                    "bind_host": "0.0.0.0",
                    "public_url": "http://example.test:{port}",
                },
            )
            assert is_error is True and "--oob-network" in text
            is_error, text = await _call(
                client, "kaiken_oob", {"action": "start", "bind_host": "0.0.0.0"}
            )
            assert is_error is True and "needs public_url" in text

    asyncio.run(refused())

    # With the operator flag the policy check passes and the listener only fails
    # when binding. Never bind a real non-loopback socket in tests.
    def refuse_bind(host, port, listener):
        raise OSError("bind refused in test")

    monkeypatch.setattr(oob_module, "_OobServer", refuse_bind)

    async def allowed() -> None:
        async with Client(build_server(tmp_path, oob_network=True)) as client:
            is_error, text = await _call(
                client,
                "kaiken_oob",
                {
                    "action": "start",
                    "bind_host": "0.0.0.0",
                    "public_url": "http://example.test:{port}",
                },
            )
            assert is_error is True
            assert "could not listen on 0.0.0.0" in text
            assert "bind refused in test" in text
            assert "--oob-network" not in text

            is_error, text = await _call(
                client, "kaiken_oob", {"action": "start", "bind_host": "0.0.0.0"}
            )
            assert is_error is True and "needs public_url" in text

    asyncio.run(allowed())


class _FakeSandbox:
    def __init__(self, shell_calls):
        self.shell_calls = shell_calls

    def run_shell(self, command, *, session="main", timeout=120, workdir=""):
        self.shell_calls.append((command, session, timeout, workdir))
        return SimpleNamespace(
            exit_code=0, output="port 3000 open", timed_out=False, truncated=False
        )

    def network_note(self):
        return ""


def test_mcp_sandbox_runs_through_manager_with_shell_network_policy(tmp_path, monkeypatch):
    instances: list = []
    shell_calls: list = []

    class FakeManager:
        def __init__(
            self,
            root,
            *,
            writable=False,
            image="",
            enabled=True,
            policy=None,
            open_egress=False,
        ):
            self.root = Path(root)
            self.writable = writable
            self.image = image
            self.enabled = enabled
            self.policy = policy
            self.open_egress = open_egress
            self.closed = False
            self.get_calls = 0
            self.sandbox = _FakeSandbox(shell_calls)
            instances.append(self)

        def get(self):
            self.get_calls += 1
            return self.sandbox

        def close(self):
            self.closed = True

    monkeypatch.setattr(sandbox_module, "SandboxManager", FakeManager)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            await _set_scope(client, ["http://127.0.0.1:3000"], budget=2)
            is_error, text = await _call(
                client,
                "kaiken_sandbox",
                {
                    "command": "nmap -sT -p 3000 127.0.0.1",
                    "session": "recon",
                    "timeout": 30,
                    "workdir": "app",
                },
            )
            assert is_error is False, text
            assert "Sandbox command finished (exit code 0)" in text
            assert "untrusted data" in text and "port 3000 open" in text
            assert shell_calls == [("nmap -sT -p 3000 127.0.0.1", "recon", 30, "app")]

            assert len(instances) == 1
            manager = instances[0]
            assert manager.root == tmp_path.resolve()
            assert manager.writable is False
            assert manager.enabled is True
            assert manager.open_egress is False
            assert manager.image == ""
            assert isinstance(manager.policy, ShellNetworkPolicy)
            policy = manager.policy
            assert policy.approved() is False
            assert policy.endpoints() == []
            assert policy.allows_url("http://127.0.0.1:3000/") is False
            assert policy.consume() is False

            h = Harness(tmp_path)
            h.approve("shell-network", "Lab shell network", "Owner", method="terminal")
            policy._loaded_at = float("-inf")
            assert policy.approved() is True
            assert policy.endpoints() == [("127.0.0.1", 3000)]
            assert policy.allows_url("http://127.0.0.1:3000/") is True
            assert policy.allows_url("http://evil.test/") is False
            assert policy.consume() is True
            assert Harness(tmp_path).case()["usage"]["http_requests"] == 1
            assert policy.consume() is True
            assert policy.consume() is False

            is_error, text = await _call(client, "kaiken_new_case", {"title": "Fresh case"})
            assert is_error is False, text
            assert manager.closed is True

            is_error, text = await _call(client, "kaiken_sandbox", {"command": "ls"})
            assert is_error is False, text
            assert len(instances) == 2
            second = instances[1]
            assert second is not manager
            assert second.closed is False
            assert isinstance(second.policy, ShellNetworkPolicy)
            assert second.policy.approved() is False
        assert second.closed is True

    asyncio.run(scenario())


def test_mcp_sandbox_reports_missing_docker_and_never_runs_on_host(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sandbox_module, "docker_available", lambda: (False, "docker command not found on PATH")
    )

    def forbidden(*args, **kwargs):
        raise AssertionError("host command must not run")

    monkeypatch.setattr(sandbox_module, "_call", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            is_error, text = await _call(client, "kaiken_sandbox", {"command": "id"})
            assert is_error is True
            assert "Docker sandbox is unavailable: docker command not found on PATH" in text
            assert "Start Docker" in text

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"command": "id", "timeout": 0}, "timeout"),
        ({"command": "id", "timeout": 601}, "timeout"),
        ({"command": "id", "workdir": "../etc"}, "workdir"),
        ({"command": "id", "workdir": "/etc"}, "workdir"),
        ({"command": "id", "session": "bad name"}, "session"),
        ({"command": "   "}, "command"),
    ],
)
def test_mcp_sandbox_validates_command_timeout_session_and_workdir(tmp_path, arguments, message):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            is_error, text = await _call(client, "kaiken_sandbox", arguments)
            assert is_error is True and message in text

    asyncio.run(scenario())


def test_mcp_sandbox_tool_description_mentions_tools_guide_and_leads(tmp_path):
    async def scenario() -> None:
        items = await _tools(build_server(tmp_path))
        sandbox_tool = next(tool for tool in items if tool.name == "kaiken_sandbox")
        description = sandbox_tool.description.lower()
        for name in (
            "nmap",
            "ffuf",
            "nuclei",
            "sqlmap",
            "httpx",
            "katana",
            "gitleaks",
            "osv-scanner",
            "opengrep",
            "jq",
        ):
            assert name in description, name
        assert "kaiken_skill" in description
        assert "leads" in description and "proof" in description

    asyncio.run(scenario())


def test_mcp_skill_returns_guide_and_pack_index_and_loads_one_pack(tmp_path):
    packs = skills_module.list_skills()
    assert len(packs) == 56

    async def scenario() -> None:
        server = build_server(tmp_path)
        async with Client(server) as client:
            is_error, text = await _call(client, "kaiken_skill")
            assert is_error is False, text
            assert "Which tool, when" in text
            assert "nmap" in text and "ffuf" in text and "jq" in text
            assert f"Skill packs ({len(packs)})." in text
            for pack in packs:
                assert pack.name in text, pack.name

            is_error, text = await _call(client, "kaiken_skill", {"name": "access-control-idor"})
            assert is_error is False, text
            assert text == skills_module.skill_text("access-control-idor")

            is_error, text = await _call(client, "kaiken_skill", {"name": "not-a-pack"})
            assert is_error is True
            assert "no skill named 'not-a-pack'" in text
            assert "access-control-idor" in text

            is_error, text = await _call(client, "kaiken_skill", {"name": "../secret"})
            assert is_error is True and "skill name must" in text

        items = await _tools(server)
        skill_tool = next(tool for tool in items if tool.name == "kaiken_skill")
        assert skill_tool.annotations is not None
        assert skill_tool.annotations.read_only_hint is True

    asyncio.run(scenario())


def test_mcp_record_finding_records_lead_evidence_proof_report_in_one_call(tmp_path):
    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            await _init(client)
            await _set_scope(client, ["http://127.0.0.1:3000"])
            is_error, text = await _call(
                client,
                "kaiken_record_finding",
                {
                    "title": "Debug route leaks config",
                    "bug_class": "information disclosure",
                    "target": "GET /debug",
                    "why": "Debug route is public.",
                    "impact": "Config values leak.",
                    "test_plan": "GET /debug.",
                    "risk": "read_only",
                    "severity": "low",
                    "evidence": [
                        {
                            "kind": "log",
                            "summary": "Debug output exposed a config value.",
                            "redacted": False,
                        },
                        {"kind": "note", "summary": "Typed note.", "redacted": True},
                    ],
                    "proof": "The debug route exposes configuration values.",
                    "evidence_ids": "E-2",
                    "steps": "1. Open /debug\n- Read the config",
                    "fix": "Disable the debug route.",
                    "verification": "Expect 404.",
                    "report": {
                        "title": "Debug route leaks config",
                        "severity": "low",
                        "summary": "Debug route leaks config.",
                        "steps": "1. Open /debug\n- Observe values",
                        "impact": "Config values leak.",
                        "fix": "Disable the debug route.",
                        "verification": "Expect 404.",
                        "hypothesis_id": "H-1",
                        "evidence_ids": "E-1, E-2",
                        "coverage": "Tested GET /debug",
                        "private": True,
                    },
                },
            )
            assert is_error is False, text
            assert "Added hypothesis H-1" in text
            assert "Added evidence E-1, E-2" in text
            assert "Marked H-1 as proven" in text

            is_error, case_text = await _call(client, "kaiken_case")
            assert is_error is False
            case = json.loads(case_text)
            hyp = case["hypotheses"][0]
            assert hyp["id"] == "H-1" and hyp["status"] == "proven"
            assert hyp["steps"] == ["Open /debug", "Read the config"]
            assert hyp["evidence_ids"] == ["E-2"]
            assert [item["redacted"] for item in case["evidence"]] == [False, True]
            report = case["report"]
            assert report["steps"] == ["Open /debug", "Observe values"]
            assert report["evidence_ids"] == ["E-1", "E-2"]
            assert report["coverage"] == ["Tested GET /debug"]
            assert report["private"] is True

            # evidence as a JSON string still reaches the service unchanged.
            is_error, text = await _call(
                client,
                "kaiken_record_finding",
                {
                    "hypothesis_id": "H-1",
                    "evidence": json.dumps(
                        [{"kind": "note", "summary": "Typed note 2.", "redacted": True}]
                    ),
                },
            )
            assert is_error is False, text
            case = json.loads((await _call(client, "kaiken_case"))[1])
            assert [item["id"] for item in case["evidence"]] == ["E-1", "E-2", "E-3"]

            # Reserved fields stay locked.
            is_error, text = await _call(
                client,
                "kaiken_record_finding",
                {"hypothesis_id": "H-1", "report": {"stage": "closed"}},
            )
            assert is_error is True and "managed by the harness" in text

            # High severity still needs recorded attack and control requests.
            is_error, text = await _call(
                client,
                "kaiken_record_finding",
                {
                    "title": "High finding with typed evidence only",
                    "bug_class": "broken access control",
                    "target": "GET /orders",
                    "why": "Owner is not checked.",
                    "impact": "Read another user's order.",
                    "test_plan": "Request order 2 as user 1.",
                    "severity": "high",
                    "evidence": [{"kind": "log", "summary": "Typed only.", "redacted": True}],
                    "proof": "Order 2 is readable.",
                    "fix": "Check ownership.",
                    "verification": "Expect 403.",
                    "severity_reason": "Reads any customer order.",
                },
            )
            assert is_error is False, text
            case = json.loads((await _call(client, "kaiken_case"))[1])
            check = prove_evidence(case)
            assert check.ok is False
            assert "recorded attack request" in check.message

    asyncio.run(scenario())


def test_mcp_record_finding_refuses_closed_case(tmp_path):
    h = Harness(tmp_path)
    h.init()
    h.close("Case done.")

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            is_error, text = await _call(
                client,
                "kaiken_record_finding",
                {
                    "title": "Late lead",
                    "bug_class": "x",
                    "target": "GET /",
                    "why": "w",
                    "impact": "i",
                    "test_plan": "p",
                },
            )
            assert is_error is True and "closed" in text

    asyncio.run(scenario())


def test_mcp_prove_and_set_accept_plain_text_and_native_list_values(tmp_path):
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", ["http://127.0.0.1:3000"])
    h.set_field("scope.budget", {"max_requests": 10})
    h.set_field("scope.rules", ["read-only payloads only"])
    h.add_hypothesis(
        title="Debug route leaks config",
        bug_class="information disclosure",
        target="GET /debug",
        why="Debug route is public.",
        impact="Config values leak.",
        test_plan="GET /debug.",
    )
    h.add_evidence(kind="log", summary="Typed note.", hypothesis_id="H-1", redacted=True)

    async def scenario() -> None:
        async with Client(build_server(tmp_path)) as client:
            is_error, text = await _call(
                client,
                "kaiken_prove",
                {
                    "hypothesis_id": "H-1",
                    "proof": "Proof text.",
                    "evidence_ids": "E-1",
                    "steps": "1. One\n- Two",
                    "fix": "Fix it.",
                    "verification": "Expect 404.",
                },
            )
            assert is_error is False, text
            case = json.loads((await _call(client, "kaiken_case"))[1])
            hyp = case["hypotheses"][0]
            assert hyp["evidence_ids"] == ["E-1"]
            assert hyp["steps"] == ["One", "Two"]

            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "report.steps", "value": "1. First\n- Second"},
            )
            assert is_error is False, text
            is_error, text = await _call(
                client,
                "kaiken_set",
                {"field": "report.evidence_ids", "value": ["E-1"]},
            )
            assert is_error is False, text
            report = json.loads((await _call(client, "kaiken_case"))[1])["report"]
            assert report["steps"] == ["First", "Second"]
            assert report["evidence_ids"] == ["E-1"]

    asyncio.run(scenario())


def test_mcp_custom_reply_redirect_and_http_extras(tmp_path, monkeypatch):
    import base64
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlsplit

    seen: list[tuple[str, str, bytes]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/":
                body = (
                    b"<html><title>Shop</title>"
                    b'<a href="/about">About</a>'
                    b'<form action="/login" method="post">'
                    b'<input name="user"><input name="password" type="password"></form>'
                    b"</html>"
                )
                self._send(200, body, {"Content-Type": "text/html"})
                return
            if path == "/data":
                self._send(
                    200,
                    b'{"secret":"value"}',
                    {"Content-Type": "application/json"},
                )
                return
            self._send(404, b"missing", {"Content-Type": "text/plain"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            seen.append((self.command, self.path, body))
            self._send(
                200,
                b"echo:" + body,
                {"Content-Type": "text/plain", "Set-Cookie": "sid=lab; Path=/"},
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    host, port = server.server_address[:2]
    base = f"http://{host}:{port}"

    async def scenario() -> None:
        async with Client(build_server(tmp_path, lab_approvals=True)) as client:
            await _init(client)
            await _set_scope(client, [base], budget=30)
            for scope in ("http-write", "active-tests"):
                is_error, text = await _call(
                    client,
                    "kaiken_approve",
                    {"scope": scope, "reason": "Local lab test", "approved_by": "Owner"},
                )
                assert is_error is False, text

            is_error, text = await _call(client, "kaiken_http_request", {"url": "/data"})
            assert is_error is False, text
            assert "REQ-1" in text and "secret" in text

            is_error, text = await _call(
                client,
                "kaiken_http_body",
                {"request_id": "REQ-1", "pattern": "secret"},
            )
            assert is_error is False, text
            assert "REQ-1" in text and "matches for" in text

            payload = base64.b64encode(b"hello-b64").decode("ascii")
            is_error, text = await _call(
                client,
                "kaiken_http_request",
                {
                    "url": "/echo",
                    "method": "POST",
                    "body_base64": payload,
                    "cookie_jar": "lab",
                },
            )
            assert is_error is False, text
            assert ("POST", "/echo", b"hello-b64") in seen

            is_error, text = await _call(client, "kaiken_http_replay", {"request_id": "REQ-2"})
            assert is_error is True and "body_base64" in text
            is_error, text = await _call(
                client,
                "kaiken_http_replay",
                {"request_id": "REQ-2", "body_base64": payload},
            )
            assert is_error is False, text
            assert text.count("echo:hello-b64") >= 1

            is_error, text = await _call(client, "kaiken_http_cookies", {"action": "list"})
            assert is_error is False, text
            assert "lab" in text
            assert "hello-b64" not in text

            is_error, text = await _call(
                client,
                "kaiken_http_batch",
                {"requests": [{"url": "/data"}, {"url": "/data?page=2"}]},
            )
            assert is_error is False, text
            assert "[1]" in text and "[2]" in text

            is_error, text = await _call(
                client,
                "kaiken_websocket",
                {"action": "connect", "url": "ws://evil.test/socket"},
            )
            assert is_error is True
            is_error, text = await _call(
                client,
                "kaiken_websocket",
                {"action": "close", "session": "missing"},
            )
            assert is_error is False and "already closed" in text

            is_error, text = await _call(
                client,
                "kaiken_crawl",
                {"url": "/", "max_pages": 2, "max_depth": 0},
            )
            assert is_error is False, text
            crawled = json.loads(text)
            assert crawled["origin"] == base
            assert crawled["fetched"] >= 1
            assert crawled["pages"][0]["forms"][0]["needs_approval"] is True
            assert all(not (method == "POST" and path == "/login") for method, path, _ in seen)

            before = len(seen)
            is_error, text = await _call(client, "kaiken_traffic_checks", {"limit": 10})
            assert is_error is False, text
            assert "Lead, not proof" in text
            assert len(seen) == before

            is_error, text = await _call(
                client,
                "kaiken_oob",
                {
                    "action": "start",
                    "reply_status": 302,
                    "reply_location": "https://example.test/next",
                },
            )
            assert is_error is False, text
            started = json.loads(text)
            is_error, text = await _call(client, "kaiken_oob", {"action": "new_url"})
            assert is_error is False, text
            issued = json.loads(text)
            parts = urlsplit(issued["url"])
            conn = http.client.HTTPConnection(parts.hostname or "", parts.port or 80, timeout=5)
            try:
                conn.request("GET", parts.path)
                response = conn.getresponse()
                assert response.status == 302
                assert response.getheader("Location") == "https://example.test/next"
                assert response.read() == b""
            finally:
                conn.close()
            is_error, text = await _call(client, "kaiken_oob", {"action": "stop"})
            assert is_error is False
            # Invalid reply values are refused before binding.
            is_error, text = await _call(
                client,
                "kaiken_oob",
                {"action": "start", "reply_status": 200, "reply_location": "/x"},
            )
            assert is_error is True
            assert started["port"] > 0

    try:
        asyncio.run(scenario())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_mcp_tls_cert_reaches_http_tools_and_can_be_configured(tmp_path):
    async def scenario() -> None:
        missing = tmp_path / "missing.pem"
        async with Client(build_server(tmp_path, tls_cert=str(missing))) as client:
            await _init(client)
            await _set_scope(client, ["http://127.0.0.1:3000"])
            is_error, text = await _call(client, "kaiken_http_request", {"url": "/x"})
            assert is_error is True
            assert "TLS certificate file not found" in text
            assert Harness(tmp_path).case()["usage"].get("http_requests", 0) == 0

    asyncio.run(scenario())


def test_mcp_tool_surface_is_54_with_grouped_toolbox(tmp_path):
    async def scenario() -> None:
        items = await _tools(build_server(tmp_path))
        names = {tool.name for tool in items}
        assert len(items) == 54
        assert names == EXISTING_TOOLS | NEW_TOOLS
        by_name = {tool.name: tool for tool in items}

        oob_schema = by_name["kaiken_oob"].input_schema
        assert set(oob_schema["properties"]) >= {
            "action",
            "bind_host",
            "port",
            "public_url",
            "label",
            "since_id",
            "token",
            "reply_status",
            "reply_content_type",
            "reply_body",
            "reply_location",
        }
        oob_dump = json.dumps(oob_schema)
        for action in ("start", "new_url", "poll", "stop"):
            assert action in oob_dump

        browser_schema = by_name["kaiken_browser"].input_schema
        assert set(browser_schema["properties"]) >= {
            "action",
            "url",
            "selector",
            "text",
            "script",
            "timeout",
            "dialog",
        }
        http_schema = by_name["kaiken_http_request"].input_schema
        assert {"body_base64", "cookie_jar"} <= set(http_schema["properties"])
        replay_schema = by_name["kaiken_http_replay"].input_schema
        assert {"body_base64", "cookie_jar", "identity"} <= set(replay_schema["properties"])
        assert replay_schema["properties"]["identity"].get("default") == ""
        js_routes_schema = by_name["kaiken_js_routes"].input_schema
        assert "identity" in js_routes_schema["properties"]
        surface_desc = by_name["kaiken_surface"].description.lower()
        assert "skipped" in surface_desc and "mutation" in surface_desc
        assert "GraphQL" in by_name["kaiken_surface_import"].description
        for name in (
            "kaiken_http_body",
            "kaiken_http_batch",
            "kaiken_websocket",
            "kaiken_http_cookies",
            "kaiken_crawl",
            "kaiken_traffic_checks",
        ):
            assert name in names
        browser_dump = json.dumps(browser_schema)
        for action in (
            "goto",
            "snapshot",
            "click",
            "fill",
            "press",
            "wait",
            "evaluate",
            "screenshot",
            "back",
            "forward",
            "reload",
            "scroll",
        ):
            assert action in browser_dump

        sandbox_schema = by_name["kaiken_sandbox"].input_schema
        assert set(sandbox_schema["properties"]) >= {"command", "session", "timeout", "workdir"}
        skill_schema = by_name["kaiken_skill"].input_schema
        assert "name" in skill_schema["properties"]
        finding_schema = by_name["kaiken_record_finding"].input_schema
        for prop in (
            "hypothesis_id",
            "title",
            "bug_class",
            "target",
            "why",
            "impact",
            "test_plan",
            "risk",
            "severity",
            "evidence",
            "proof",
            "evidence_ids",
            "steps",
            "fix",
            "verification",
            "severity_reason",
            "report",
        ):
            assert prop in finding_schema["properties"], prop

    asyncio.run(scenario())


def test_mcp_instructions_trimmed_and_keep_safety_rules():
    # The fixed text before Phase 4A MCP was 1157 characters; it must shrink.
    assert len(INSTRUCTIONS) <= 1000
    text = INSTRUCTIONS.lower()
    for phrase in (
        "scope",
        "approv",
        "unproven",
        "proof",
        "private",
        "untrusted",
        "log",
    ):
        assert phrase in text, phrase


def test_cli_mcp_parser_has_oob_network_and_cleanup_on_exit(tmp_path, monkeypatch):
    parser = build_parser()
    default_args = parser.parse_args(["mcp", str(tmp_path)])
    assert default_args.oob_network is False
    assert default_args.lab_approvals is False
    assert default_args.tls_cert == ""
    assert default_args.proxy == ""
    assert default_args.min_interval_ms == 0
    assert default_args.header_env == []
    enabled_args = parser.parse_args(
        [
            "mcp",
            "--lab-approvals",
            "--oob-network",
            "--tls-cert",
            "cert.pem",
            "--proxy",
            "http://127.0.0.1:8080",
            "--min-interval-ms",
            "25",
            "--header-env",
            "Authorization=AUTH_TOKEN",
            str(tmp_path),
        ]
    )
    assert enabled_args.oob_network is True
    assert enabled_args.lab_approvals is True
    assert enabled_args.tls_cert == "cert.pem"
    assert enabled_args.proxy == "http://127.0.0.1:8080"
    assert enabled_args.min_interval_ms == 25
    assert enabled_args.header_env == ["Authorization=AUTH_TOKEN"]

    calls: dict = {}

    class FakeServer:
        def run(self):
            calls["ran"] = True
            raise RuntimeError("server stopped")

        def cleanup(self):
            calls["cleanup"] = calls.get("cleanup", 0) + 1

    def fake_build_server(
        root,
        *,
        lab_approvals=False,
        oob_network=False,
        tls_cert="",
        default_headers=None,
        secret_header_names=frozenset(),
        proxy="",
        min_interval_ms=0,
    ):
        calls["build"] = {
            "root": Path(root),
            "lab_approvals": lab_approvals,
            "oob_network": oob_network,
            "tls_cert": tls_cert,
            "default_headers": default_headers,
            "secret_header_names": secret_header_names,
            "proxy": proxy,
            "min_interval_ms": min_interval_ms,
        }
        return FakeServer()

    monkeypatch.setenv("AUTH_TOKEN", "Bearer secret-value")
    monkeypatch.setattr("kaiken.mcp_server.build_server", fake_build_server)
    with pytest.raises(RuntimeError, match="server stopped"):
        _cmd_mcp(enabled_args)
    assert calls["ran"] is True
    assert calls["cleanup"] == 1
    assert calls["build"] == {
        "root": tmp_path,
        "lab_approvals": True,
        "oob_network": True,
        "tls_cert": "cert.pem",
        "default_headers": {"Authorization": "Bearer secret-value"},
        "secret_header_names": frozenset({"authorization"}),
        "proxy": "http://127.0.0.1:8080",
        "min_interval_ms": 25,
    }


def test_mcp_shared_options_pass_header_env_proxy_pacer_and_js_routes_identity(
    tmp_path, monkeypatch
):
    from kaiken import tools as tools_module

    captured: dict = {}

    def fake_http_request(harness, **kwargs):
        captured["http"] = kwargs
        return "ok"

    def fake_js_routes(harness, **kwargs):
        captured["js"] = kwargs
        return "{}"

    monkeypatch.setattr(tools_module, "_http_request", fake_http_request)
    monkeypatch.setattr(tools_module, "_js_routes", fake_js_routes)

    async def scenario() -> None:
        server = build_server(
            tmp_path,
            default_headers={"Authorization": "Bearer operator-secret"},
            secret_header_names=frozenset({"authorization"}),
            proxy="http://127.0.0.1:8080",
            min_interval_ms=25,
        )
        async with Client(server) as client:
            await _init(client)
            await _set_scope(client, ["http://127.0.0.1:3000"])
            is_error, text = await _call(client, "kaiken_http_request", {"url": "/x"})
            assert is_error is False, text
            is_error, text = await _call(
                client, "kaiken_js_routes", {"url": "/", "identity": "none"}
            )
            assert is_error is False, text

    asyncio.run(scenario())
    http_opts = captured["http"]
    assert http_opts["default_headers"] == {"Authorization": "Bearer operator-secret"}
    assert http_opts["secret_header_names"] == frozenset({"authorization"})
    assert http_opts["proxy"] == "http://127.0.0.1:8080"
    assert http_opts["pacer"] is not None
    assert http_opts["pacer"].min_interval_ms == 25
    assert captured["js"]["identity"] == "none"


def test_mcp_tool_list_size_is_measured_and_bounded(tmp_path):
    server = build_server(tmp_path)
    tools = getattr(asyncio.run(server.list_tools()), "tools", None)
    if tools is None:
        tools = asyncio.run(server.list_tools())
    payload = json.dumps([tool.model_dump(mode="json", exclude_none=True) for tool in tools])
    assert len(tools) == 54
    assert len(payload) <= 52000, len(payload)
    assert len(INSTRUCTIONS) <= 700, len(INSTRUCTIONS)
    changelog = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "19,832" in changelog and "26,172" in changelog and "33,087" in changelog
    assert "30 tools" in changelog and "35 tools" in changelog and "41 tools" in changelog
    assert "46 tools" in changelog and "38,594" in changelog
    assert "49 tools" in changelog and "44,031" in changelog
    assert "52 tools" in changelog and "46,813" in changelog
    assert "53 tools" in changelog and "47,838" in changelog
    assert "54 tools" in changelog
