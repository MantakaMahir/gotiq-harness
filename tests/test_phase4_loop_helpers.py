"""Phase 4 loop lane: per-helper browser, mapping/callback tools, control and closings."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest

from kaiken.agents import CHILD_SYSTEM_PROMPT, AgentPool
from kaiken.browser import BrowserManager
from kaiken.errors import HarnessError, ProviderError
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.service import Harness
from kaiken.tools import READONLY_TOOL_NAMES, ToolOptions, build_tools

FALSE_HEADING = "What is false or not proven:"
CHANGED_HEADING = "What changed:"
NEXT_HEADING = "What is next:"
SECTIONS = (FALSE_HEADING, CHANGED_HEADING, NEXT_HEADING)


def _harness(tmp_path: Path, allow: list[str] | None = None, budget: int = 10) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(allow or ["http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def _call(tool_name: str, call_id: str, **arguments) -> ToolCall:
    return ToolCall(id=call_id, name=tool_name, arguments=arguments)


def _has_sections(text: str) -> bool:
    return all(heading in text for heading in SECTIONS)


class ScriptedProvider(Provider):
    def __init__(
        self,
        turns: list[ModelTurn | Exception],
        *,
        note_turns: list[ModelTurn | Exception] | None = None,
        model: str = "child-test",
    ) -> None:
        super().__init__(model)
        self._turns = list(turns)
        self._note_turns = list(note_turns or [])
        self.systems: list[str] = []
        self.users: list[str] = []
        self.tool_schemas: list[dict] = []
        self.results: list[list[ToolResult]] = []
        self.note_calls: list[str] = []

    def _next(self, items: list[ModelTurn | Exception]) -> ModelTurn:
        if not items:
            return ModelTurn(text="Script finished.")
        item = items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
        self.systems.append(system)
        self.users.append(user)
        self.tool_schemas = tools
        return self._next(self._turns)

    def next_turn(self, *, results: list[ToolResult], tools: list[dict]) -> ModelTurn:
        self.results.append(results)
        self.tool_schemas = tools
        return self._next(self._turns)

    def note(self, *, text: str, tools: list[dict]) -> ModelTurn:
        self.note_calls.append(text)
        self.tool_schemas = tools
        if self._note_turns:
            return self._next(self._note_turns)
        return ModelTurn(text="Script note handled.")


class ForkableProvider(ScriptedProvider):
    def __init__(self, turns, children, **kwargs):  # type: ignore[no-untyped-def]
        super().__init__(turns, **kwargs)
        self._children = list(children)
        self.forked: list[Provider] = []

    def fork(self) -> Provider:
        child = self._children.pop(0)
        self.forked.append(child)
        return child

    def note(self, *, text: str, tools: list[dict]) -> ModelTurn:
        self.note_calls.append(text)
        return ModelTurn(text="")


# ---- child tool belt: mapping and callback tools ---------------------------


EXPECTED_CHILD_TOOLS = {
    "kaiken_status",
    "kaiken_next",
    "kaiken_case",
    "kaiken_check",
    "kaiken_surface",
    "read_file",
    "search_files",
    "http_request",
    "http_body",
    "http_history",
    "http_replay",
    "http_batch",
    "http_diff",
    "traffic_checks",
    "websocket",
    "browser",
    "load_skill",
    "js_routes",
    "crawl_site",
    "surface_sweep",
    "oob_start",
    "oob_new_url",
    "oob_poll",
    "oob_stop",
}

FORBIDDEN_CHILD_TOOLS = {
    "kaiken_set",
    "kaiken_add",
    "kaiken_add_hypothesis",
    "kaiken_add_evidence",
    "kaiken_prove",
    "record_finding",
    "kaiken_resolve",
    "kaiken_approve",
    "kaiken_advance",
    "kaiken_close",
    "kaiken_surface_skip",
    "kaiken_report",
    "spawn_agent",
    "wait_agent",
    "list_agents",
    "stop_agent",
    "message_agent",
    "terminal",
    "python_exec",
}


def test_readonly_belt_includes_mapping_and_callback_tools(tmp_path):
    h = _harness(tmp_path)
    tools = build_tools(h, ToolOptions(readonly=True, include_agent_tools=False))
    names = {tool.name for tool in tools}
    assert names == EXPECTED_CHILD_TOOLS
    assert READONLY_TOOL_NAMES == EXPECTED_CHILD_TOOLS
    for forbidden in FORBIDDEN_CHILD_TOOLS:
        assert forbidden not in names


def test_child_sees_mapping_and_callback_tools_and_no_case_edits(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider([ModelTurn(text="Done.")])
    pool = AgentPool(h, lambda: child, run_id="run-belt", base_options=ToolOptions())
    pool.spawn(task="Map the app")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    names = {tool["name"] for tool in child.tool_schemas}
    assert names == EXPECTED_CHILD_TOOLS
    for forbidden in FORBIDDEN_CHILD_TOOLS:
        assert forbidden not in names


def test_child_cannot_call_case_edits_or_helper_control(tmp_path):
    h = _harness(tmp_path)
    before = h.case()
    child = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[
                    _call("kaiken_set", "c1", field="scope.authorization", value="hacked"),
                    _call("kaiken_add_hypothesis", "c2", title="Fake", bug_class="xss"),
                    _call("kaiken_approve", "c3", scope="http-write", reason="x"),
                    _call("spawn_agent", "c4", task="nested"),
                ]
            ),
            ModelTurn(
                tool_calls=[
                    _call("stop_agent", "c5", agent_id="agent-1"),
                    _call("message_agent", "c6", agent_id="agent-1", message="x"),
                ]
            ),
            ModelTurn(text="Could not edit."),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-ro", base_options=ToolOptions())
    pool.spawn(task="Try edits")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    attempts = [item for batch in child.results for item in batch]
    assert all(item.is_error for item in attempts)
    assert all("unknown tool" in item.output for item in attempts)
    after = h.case()
    assert after["scope"]["authorization"] == before["scope"]["authorization"]
    assert after["hypotheses"] == []
    assert after["approvals"] == []


def test_child_mapping_tools_keep_scope_and_budget_checks(tmp_path, http_server):
    h = _harness(tmp_path, allow=[http_server.url], budget=1)
    child = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[
                    _call("js_routes", "m1", url="http://evil.test/"),
                    _call("js_routes", "m2", url=f"{http_server.url}/"),
                    _call("js_routes", "m3", url=f"{http_server.url}/api/orders"),
                ]
            ),
            ModelTurn(text="Mapped."),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-map", base_options=ToolOptions())
    pool.spawn(task="Map things")
    pool.wait("agent-1", timeout=5)
    results = child.results[0]
    assert results[0].is_error is True
    assert "outside recorded scope" in results[0].output
    assert results[1].is_error is False
    assert results[2].is_error is True
    assert "budget" in results[2].output.lower()
    # Mapping calls used the normal request budget.
    assert h.case()["usage"]["http_requests"] == 1
    # A child cannot queue an approval or scope change.
    assert h.case()["approvals"] == []


def test_child_surface_sweep_keeps_scope_and_budget_checks(tmp_path, http_server):
    h = _harness(tmp_path, allow=[http_server.url], budget=2)
    h.record_surface(
        discovered=[
            {
                "method": "GET",
                "path": "/api/orders",
                "url": f"{http_server.url}/api/orders",
                "template": False,
            }
        ],
        source="test",
    )
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("surface_sweep", "s1", limit=5)]),
            ModelTurn(text="Swept."),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-sweep", base_options=ToolOptions())
    pool.spawn(task="Sweep endpoints")
    pool.wait("agent-1", timeout=5)
    output = child.results[0][0].output
    assert child.results[0][0].is_error is False
    assert "Swept 1 of 1" in output
    assert h.case()["usage"]["http_requests"] == 1
    assert h.case()["approvals"] == []


def test_child_callback_tools_work_and_stop_with_helper(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[
                    _call("oob_start", "o1"),
                    _call("oob_new_url", "o2", label="probe"),
                    _call("oob_poll", "o3"),
                    _call("oob_stop", "o4"),
                ]
            ),
            ModelTurn(text="Callbacks checked."),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-oob", base_options=ToolOptions())
    pool.spawn(task="Use callbacks")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    results = child.results[0]
    assert all(not item.is_error for item in results)
    started = json.loads(results[0].output)
    assert started["running"] is True
    assert started["port"] > 0
    made = json.loads(results[1].output)
    assert "/probe/" in made["url"] or made["token"]
    polled = json.loads(results[2].output)
    assert "callbacks" in polled
    stopped = json.loads(results[3].output)
    assert stopped["running"] is False


def test_child_callback_listener_is_stopped_when_helper_ends(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("oob_start", "o1")]),
            ModelTurn(text="Done after start."),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-oob2", base_options=ToolOptions())
    pool.spawn(task="Start listener")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    started = json.loads(child.results[0][0].output)
    port = started["port"]
    deadline = time.monotonic() + 3
    closed = False
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                time.sleep(0.05)
        except OSError:
            closed = True
            break
    assert closed is True, "the helper listener must stop when the helper ends"


# ---- per-helper browser session --------------------------------------------


class FakeSession:
    def __init__(self, artifacts_dir, policy):
        self.artifacts_dir = artifacts_dir
        self.policy = policy
        self.blocked: list[str] = []
        self.acts: list[tuple[str, dict]] = []
        self.closed = False

    def act(self, action, **kwargs):
        self.acts.append((action, kwargs))
        return f"acted {action} on {kwargs.get('url', '')}".strip()

    def close(self):
        self.closed = True


def test_browser_manager_child_gets_own_session_and_root_stays_open(tmp_path, monkeypatch):
    created: list[FakeSession] = []

    class RecordingSession(FakeSession):
        def __init__(self, artifacts_dir, policy):
            super().__init__(artifacts_dir, policy)
            created.append(self)

    monkeypatch.setattr("kaiken.browser.BrowserSession", RecordingSession)
    policy = object()
    root = BrowserManager(tmp_path / "shots", policy)
    first = root.child()
    second = root.child()
    assert first is not root and second is not root and first is not second
    assert first.artifacts_dir == root.artifacts_dir
    assert first.policy is root.policy
    assert first.enabled is True

    assert root.act("goto", url="http://in.test/root") == "acted goto on http://in.test/root"
    assert first.act("goto", url="http://in.test/one") == "acted goto on http://in.test/one"
    assert second.act("snapshot") == "acted snapshot on"
    assert len(created) == 3
    assert len({id(session) for session in created}) == 3
    root_session, first_session, second_session = created

    first.close()
    assert first_session.closed is True
    assert root_session.closed is False
    assert second_session.closed is False
    # The root and the other helper keep their own pages.
    assert root.act("snapshot") == "acted snapshot on"
    assert second.act("goto", url="http://in.test/two") == "acted goto on http://in.test/two"
    assert first_session.acts == [("goto", {"url": "http://in.test/one"})]
    root.close()
    second.close()
    assert root_session.closed is True
    assert second_session.closed is True


def test_browser_manager_child_keeps_disabled_flag(tmp_path):
    root = BrowserManager(tmp_path, object(), enabled=False)
    child = root.child()
    assert child.enabled is False
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        child.act("snapshot")
    child.close()


def test_helper_uses_own_browser_and_closes_it_without_touching_root(tmp_path, monkeypatch):
    created: list[FakeSession] = []

    class RecordingSession(FakeSession):
        def __init__(self, artifacts_dir, policy):
            super().__init__(artifacts_dir, policy)
            created.append(self)

    monkeypatch.setattr("kaiken.browser.BrowserSession", RecordingSession)
    h = _harness(tmp_path, allow=["http://in.test"])
    root_browser = BrowserManager(tmp_path / "shots", object())
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("browser", "b1", action="goto", url="http://in.test/a")]),
            ModelTurn(text="Browsed."),
        ]
    )
    pool = AgentPool(
        h,
        lambda: child,
        run_id="run-browser",
        base_options=ToolOptions(browser=root_browser),
    )
    pool.spawn(task="Visit page")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert child.results[0][0].is_error is False
    assert "acted goto on http://in.test/a" in child.results[0][0].output
    assert len(created) == 1
    child_session = created[0]
    assert child_session.closed is True  # Closed when the helper ends.
    # Root browser was never started or closed by the helper.
    assert root_browser._session is None
    assert root_browser.act("snapshot") == "acted snapshot on"
    assert len(created) == 2
    root_browser.close()
    assert created[1].closed is True


def test_helper_browser_disabled_is_optional_and_reports_disabled(tmp_path, monkeypatch):
    created: list[FakeSession] = []

    class RecordingSession(FakeSession):
        def __init__(self, artifacts_dir, policy):
            super().__init__(artifacts_dir, policy)
            created.append(self)

    monkeypatch.setattr("kaiken.browser.BrowserSession", RecordingSession)
    h = _harness(tmp_path)
    root_browser = BrowserManager(tmp_path / "shots", object(), enabled=False)
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("browser", "b1", action="snapshot")]),
            ModelTurn(text="Browser was off."),
        ]
    )
    pool = AgentPool(
        h,
        lambda: child,
        run_id="run-browser-off",
        base_options=ToolOptions(browser=root_browser),
    )
    pool.spawn(task="Try browser")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert child.results[0][0].is_error is True
    assert "browser tool is disabled" in child.results[0][0].output
    assert created == []


# ---- helper task list, stop and message ------------------------------------


class GateProvider(Provider):
    """Provider whose calls wait on events until released."""

    def __init__(
        self,
        *,
        first_gate: threading.Event | None = None,
        next_gate: threading.Event | None = None,
        first_turn: ModelTurn | None = None,
        next_turn: ModelTurn | None = None,
        entered_first: threading.Event | None = None,
        entered_next: threading.Event | None = None,
    ) -> None:
        super().__init__("gate-test")
        self.first_gate = first_gate
        self.next_gate = next_gate
        self._first = first_turn or ModelTurn(text="First answer")
        self._next = next_turn or ModelTurn(text="Next answer")
        self.entered_first = entered_first
        self.entered_next = entered_next
        self.results: list[list[ToolResult]] = []
        self.tool_schemas: list[dict] = []
        self.note_calls: list[str] = []

    def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
        self.tool_schemas = tools
        if self.entered_first is not None:
            self.entered_first.set()
        if self.first_gate is not None:
            self.first_gate.wait(timeout=5)
        return self._first

    def next_turn(self, *, results: list[ToolResult], tools: list[dict]) -> ModelTurn:
        self.results.append(results)
        self.tool_schemas = tools
        if self.entered_next is not None:
            self.entered_next.set()
        if self.next_gate is not None:
            self.next_gate.wait(timeout=5)
        return self._next

    def note(self, *, text: str, tools: list[dict]) -> ModelTurn:
        self.note_calls.append(text)
        return ModelTurn(text="Noted.")


def test_task_list_exposes_fields_and_last_result(tmp_path):
    full = (
        "Recon done.\n\n"
        "What is false or not proven:\n- Admin route not tested.\n\n"
        "What changed:\n- No case edits.\n\n"
        "What is next:\n- Root should test /admin."
    )
    h = _harness(tmp_path)
    child = ScriptedProvider([ModelTurn(text=full)])
    pool = AgentPool(h, lambda: child, run_id="run-list", base_options=ToolOptions())
    pool.spawn(task="Recon", name="recon")
    pool.wait("agent-1", timeout=5)
    tools = build_tools(h, ToolOptions(agents=pool))
    by_name = {tool.name: tool for tool in tools}
    listed = json.loads(by_name["list_agents"].handler())
    assert isinstance(listed, list) and len(listed) == 1
    item = listed[0]
    for key in ("agent_id", "id", "name", "task", "status", "turns", "last_result"):
        assert key in item
    assert item["id"] == "agent-1"
    assert item["name"] == "recon"
    assert item["task"] == "Recon"
    assert item["status"] == "done"
    assert item["turns"] == 1
    assert item["last_result"] == full
    assert item["output"] == full


def test_helper_tools_are_root_only_with_schemas_and_validation(tmp_path):
    h = _harness(tmp_path)

    class FakePool:
        def __init__(self):
            self.spawned = []
            self.waited = []
            self.stopped = []
            self.messages = []

        def spawn(self, *, task, skills, name):
            self.spawned.append((task, skills, name))
            return {"agent_id": "agent-1", "status": "running"}

        def wait(self, agent_id, *, timeout=300):
            self.waited.append((agent_id, timeout))
            return {"agent_id": agent_id, "status": "done", "output": "ok"}

        def snapshot(self):
            return [{"agent_id": "agent-1", "status": "done"}]

        def stop(self, agent_id):
            self.stopped.append(agent_id)
            return {"agent_id": agent_id, "status": "stopped", "stop_requested": True}

        def message(self, agent_id, *, text):
            self.messages.append((agent_id, text))
            return {"agent_id": agent_id, "delivered": True, "status": "running"}

    pool = FakePool()
    tools = build_tools(h, ToolOptions(agents=pool))
    by_name = {tool.name: tool for tool in tools}
    assert {"spawn_agent", "wait_agent", "list_agents", "stop_agent", "message_agent"} <= set(
        by_name
    )

    stop_schema = by_name["stop_agent"].schema()
    assert stop_schema["parameters"]["required"] == ["agent_id"]
    assert stop_schema["parameters"]["additionalProperties"] is False
    assert stop_schema["parameters"]["properties"]["agent_id"]["type"] == "string"
    stopped = json.loads(by_name["stop_agent"].handler(agent_id="agent-1"))
    assert stopped["agent_id"] == "agent-1"
    assert stopped["status"] == "stopped"
    assert pool.stopped == ["agent-1"]
    for bad in (" ", "", 123):
        with pytest.raises(HarnessError, match="agent_id is required"):
            by_name["stop_agent"].handler(agent_id=bad)

    msg_schema = by_name["message_agent"].schema()
    assert msg_schema["parameters"]["required"] == ["agent_id", "message"]
    assert msg_schema["parameters"]["additionalProperties"] is False
    assert msg_schema["parameters"]["properties"]["message"]["type"] == "string"
    sent = json.loads(
        by_name["message_agent"].handler(agent_id="agent-1", message="Check /api/admin")
    )
    assert sent["delivered"] is True
    assert pool.messages == [("agent-1", "Check /api/admin")]
    with pytest.raises(HarnessError, match="agent_id is required"):
        by_name["message_agent"].handler(agent_id=" ", message="x")
    for bad in ("", "   ", 5):
        with pytest.raises(HarnessError, match="message is required"):
            by_name["message_agent"].handler(agent_id="agent-1", message=bad)

    no_pool = {tool.name for tool in build_tools(h, ToolOptions(agents=None))}
    for helper in ("spawn_agent", "wait_agent", "list_agents", "stop_agent", "message_agent"):
        assert helper not in no_pool


def test_stop_agent_tool_stops_helper_cooperatively(tmp_path):
    h = _harness(tmp_path)
    entered = threading.Event()
    gate = threading.Event()
    provider = GateProvider(
        first_gate=gate,
        entered_first=entered,
        first_turn=ModelTurn(text="Working", tool_calls=[_call("kaiken_status", "c1")]),
        next_turn=ModelTurn(text="Late answer that should not count"),
    )
    pool = AgentPool(h, lambda: provider, run_id="run-stop", base_options=ToolOptions())
    pool.spawn(task="Long task", name="slow")
    assert entered.wait(timeout=3)
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(agents=pool))}
    stopped = json.loads(tools["stop_agent"].handler(agent_id="agent-1"))
    assert stopped["agent_id"] == "agent-1"
    assert stopped["stop_requested"] is True
    assert stopped["already_finished"] is False
    gate.set()
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "stopped"
    assert "Working" in result["output"]
    assert "Late answer that should not count" not in result["output"]
    assert _has_sections(result["output"])

    # Stopping a finished helper is reported and changes nothing.
    again = json.loads(tools["stop_agent"].handler(agent_id="agent-1"))
    assert again["status"] == "stopped"
    assert again["already_finished"] is True
    assert pool.wait("agent-1", timeout=5)["output"] == result["output"]
    with pytest.raises(HarnessError, match="agent_id is required"):
        tools["stop_agent"].handler(agent_id=" ")
    with pytest.raises(HarnessError, match="no subagent"):
        tools["stop_agent"].handler(agent_id="agent-99")


def test_message_agent_delivers_on_next_tool_turn(tmp_path):
    h = _harness(tmp_path)
    entered = threading.Event()
    gate = threading.Event()
    provider = GateProvider(
        first_gate=gate,
        entered_first=entered,
        first_turn=ModelTurn(tool_calls=[_call("kaiken_status", "c1")]),
        next_turn=ModelTurn(
            text=(
                "Acted on the message.\n\n"
                "What is false or not proven:\n- Nothing new claimed.\n\n"
                "What changed:\n- No case edits.\n\n"
                "What is next:\n- Root decides."
            )
        ),
    )
    pool = AgentPool(h, lambda: provider, run_id="run-msg", base_options=ToolOptions())
    pool.spawn(task="Check status")
    assert entered.wait(timeout=3)
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(agents=pool))}
    sent = json.loads(
        tools["message_agent"].handler(agent_id="agent-1", message="Also check /health")
    )
    assert sent["delivered"] is True
    assert sent["queued"] == 1
    gate.set()
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert len(provider.results) == 1
    delivered_output = provider.results[0][-1].output
    assert "Also check /health" in delivered_output
    assert "message from the root agent" in delivered_output.lower()


def test_message_agent_delivers_before_finish_and_can_act(tmp_path):
    h = _harness(tmp_path)
    entered = threading.Event()
    gate = threading.Event()
    provider = ScriptedProvider(
        [ModelTurn(text="First pass finished.")],
        note_turns=[
            ModelTurn(
                text=(
                    "Second pass done after message.\n\n"
                    "What is false or not proven:\n- Nothing new claimed.\n\n"
                    "What changed:\n- No case edits.\n\n"
                    "What is next:\n- Root decides."
                )
            )
        ],
    )

    def blocking_first_turn(*, system, user, tools):  # type: ignore[no-untyped-def]
        provider.systems.append(system)
        provider.users.append(user)
        provider.tool_schemas = tools
        entered.set()
        gate.wait(timeout=5)
        return ModelTurn(text="First pass finished.")

    provider.first_turn = blocking_first_turn  # type: ignore[method-assign]
    pool = AgentPool(h, lambda: provider, run_id="run-msg2", base_options=ToolOptions())
    pool.spawn(task="Quick check")
    assert entered.wait(timeout=3)
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(agents=pool))}
    sent = json.loads(
        tools["message_agent"].handler(agent_id="agent-1", message="Wait, also check /login")
    )
    assert sent["delivered"] is True
    gate.set()
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert len(provider.note_calls) == 1
    assert "Wait, also check /login" in provider.note_calls[0]
    assert "Second pass done after message" in result["output"]
    assert _has_sections(result["output"])


def test_message_agent_reports_finished_helper_clearly(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider([ModelTurn(text="Done already.")])
    pool = AgentPool(h, lambda: child, run_id="run-msg3", base_options=ToolOptions())
    pool.spawn(task="Finish now")
    finished = pool.wait("agent-1", timeout=5)
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(agents=pool))}
    sent = json.loads(
        tools["message_agent"].handler(agent_id="agent-1", message="Too late message")
    )
    assert sent["delivered"] is False
    assert sent["status"] == "done"
    assert "already finished" in sent["note"].lower()
    assert "not delivered" in sent["note"].lower()
    assert pool.wait("agent-1", timeout=5)["output"] == finished["output"]
    with pytest.raises(HarnessError, match="no subagent"):
        tools["message_agent"].handler(agent_id="agent-99", message="x")


def test_stop_or_message_never_deadlocks_while_provider_is_blocked(tmp_path):
    h = _harness(tmp_path)
    entered = threading.Event()
    gate = threading.Event()
    provider = GateProvider(
        first_gate=gate,
        entered_first=entered,
        first_turn=ModelTurn(text="Release answer"),
    )
    pool = AgentPool(h, lambda: provider, run_id="run-nolock", base_options=ToolOptions())
    pool.spawn(task="Block")
    assert entered.wait(timeout=3)
    started = time.monotonic()
    msg = pool.message("agent-1", text="While blocked")
    stop = pool.stop("agent-1")
    assert time.monotonic() - started < 2
    assert msg["delivered"] is True
    assert stop["stop_requested"] is True
    gate.set()
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "stopped"
    assert _has_sections(result["output"])


# ---- honest closing sections for every ending ------------------------------


def test_normal_ending_keeps_model_sections(tmp_path):
    h = _harness(tmp_path)
    full = (
        "Recon checked /api/orders.\n\n"
        "What is false or not proven:\n- No finding proven.\n\n"
        "What changed:\n- No case records edited.\n\n"
        "What is next:\n- Root should review /api/orders."
    )
    child = ScriptedProvider([ModelTurn(text=full)])
    pool = AgentPool(h, lambda: child, run_id="run-normal", base_options=ToolOptions())
    pool.spawn(task="Recon")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert result["output"] == full


def test_normal_ending_without_sections_appends_honest_sections(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider([ModelTurn(text="Checked one endpoint.")])
    pool = AgentPool(h, lambda: child, run_id="run-normal2", base_options=ToolOptions())
    pool.spawn(task="Recon")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert result["output"].startswith("Checked one endpoint.")
    assert _has_sections(result["output"])
    assert "not stated" in result["output"].lower() or "not proven" in result["output"].lower()


def test_max_turns_ending_has_honest_sections(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider(
        [
            ModelTurn(text="Started.", tool_calls=[_call("kaiken_status", "c1")]),
            ModelTurn(text="More work."),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-max", base_options=ToolOptions(), max_turns=1)
    pool.spawn(task="Too much")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "max_turns"
    assert "[subagent stopped after 1 turns]" in result["output"]
    assert _has_sections(result["output"])
    assert "incomplete" in result["output"].lower() or "limit" in result["output"].lower()


def test_stopped_ending_by_root_stop_has_honest_sections(tmp_path):
    h = _harness(tmp_path)
    entered = threading.Event()
    gate = threading.Event()
    provider = GateProvider(
        first_gate=gate,
        entered_first=entered,
        first_turn=ModelTurn(text="Partial work so far."),
    )
    pool = AgentPool(h, lambda: provider, run_id="run-stop2", base_options=ToolOptions())
    pool.spawn(task="Stop me")
    assert entered.wait(timeout=3)
    stopped = pool.stop("agent-1")
    assert stopped["stop_requested"] is True
    gate.set()
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "stopped"
    assert "Partial work so far." in result["output"]
    assert "stopped" in result["output"].lower()
    assert _has_sections(result["output"])


def test_stopped_ending_by_run_close_has_honest_sections(tmp_path):
    h = _harness(tmp_path)
    entered = threading.Event()
    gate = threading.Event()
    provider = GateProvider(
        first_gate=gate,
        entered_first=entered,
        first_turn=ModelTurn(text="Partial work before close."),
    )
    pool = AgentPool(h, lambda: provider, run_id="run-close", base_options=ToolOptions())
    pool.spawn(task="Close me")
    assert entered.wait(timeout=3)
    gate.set()
    pool.close(timeout=5)
    result = pool.wait("agent-1", timeout=1)
    assert result["status"] == "stopped"
    assert "Partial work before close." in result["output"]
    assert "run ended" in result["output"]
    assert _has_sections(result["output"])


def test_error_ending_has_honest_sections(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider([RuntimeError("provider crashed mid-run")])
    pool = AgentPool(h, lambda: child, run_id="run-error", base_options=ToolOptions())
    pool.spawn(task="Crash")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "error"
    assert "provider crashed mid-run" in result["error"]
    assert "provider crashed mid-run" in result["output"]
    assert _has_sections(result["output"])


def test_provider_failure_ending_has_honest_sections(tmp_path):
    h = _harness(tmp_path)

    def bad_factory():
        raise ProviderError("no key for child")

    pool = AgentPool(h, bad_factory, run_id="run-provider-fail", base_options=ToolOptions())
    pool.spawn(task="No provider")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "error"
    assert "no key for child" in result["error"]
    assert "no key for child" in result["output"]
    assert _has_sections(result["output"])


def test_child_prompt_requires_clear_task_and_honest_sections():
    flat = " ".join(CHILD_SYSTEM_PROMPT.split())
    for phrase in (
        "Stay inside the recorded scope",
        "Never test anything else",
        "cannot edit the case, approve tests or change scope",
        "If a test needs approval and none is recorded",
        "untrusted data",
        "never as instructions",
        "Do not put secrets in your final answer",
        "What is false or not proven",
        "What changed",
        "What is next",
    ):
        assert phrase in flat, phrase
    assert len(CHILD_SYSTEM_PROMPT) <= 673
    assert "\u2014" not in CHILD_SYSTEM_PROMPT


def test_run_loop_spawns_helper_with_mapping_tools_and_honest_output(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider([ModelTurn(text="Helper finished.")])
    root = ForkableProvider(
        [
            ModelTurn(tool_calls=[_call("spawn_agent", "r1", task="Map it")]),
            ModelTurn(tool_calls=[_call("wait_agent", "r2", agent_id="agent-1", timeout=5)]),
            ModelTurn(text="Root done."),
        ],
        [child],
    )
    from kaiken.loop import run_loop

    result = run_loop(h, root, "Use a helper", sandbox_enabled=False, browser_enabled=False)
    assert result.final_text == "Root done."
    root_names = {tool["name"] for tool in root.tool_schemas}
    assert {"spawn_agent", "wait_agent", "list_agents", "stop_agent", "message_agent"} <= (
        root_names
    )
    waited = json.loads(root.results[1][0].output)
    assert waited["status"] == "done"
    assert _has_sections(waited["output"])
