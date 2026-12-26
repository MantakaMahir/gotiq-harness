"""Read-only subagents: isolated tool belt, lifecycle, transcripts and limits."""

from __future__ import annotations

import json
import threading

import pytest

from kaiken.agents import AgentPool
from kaiken.errors import HarnessError, ProviderError
from kaiken.loop import run_loop
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.service import Harness
from kaiken.tools import ToolOptions


class ScriptedProvider(Provider):
    def __init__(self, turns: list[ModelTurn | Exception], model: str = "child-test") -> None:
        super().__init__(model)
        self._turns = list(turns)
        self.systems: list[str] = []
        self.users: list[str] = []
        self.tool_schemas: list[dict] = []
        self.results: list[list[ToolResult]] = []

    def _next(self) -> ModelTurn:
        if not self._turns:
            return ModelTurn(text="Script finished.")
        item = self._turns.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
        self.systems.append(system)
        self.users.append(user)
        self.tool_schemas = tools
        return self._next()

    def next_turn(self, *, results: list[ToolResult], tools: list[dict]) -> ModelTurn:
        self.results.append(results)
        self.tool_schemas = tools
        return self._next()

    def note(self, *, text: str, tools: list[dict]) -> ModelTurn:
        self.tool_schemas = tools
        return ModelTurn(text="")


class ForkableProvider(ScriptedProvider):
    def __init__(self, turns: list[ModelTurn | Exception], children: list[ScriptedProvider]):
        super().__init__(turns)
        self._children = list(children)
        self.forked: list[ScriptedProvider] = []

    def fork(self) -> Provider:
        child = self._children.pop(0)
        self.forked.append(child)
        return child


def _call(tool_name: str, call_id: str, **arguments) -> ToolCall:
    return ToolCall(id=call_id, name=tool_name, arguments=arguments)


def _harness(tmp_path) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


HONEST_DONE = (
    "Recon complete\n\n"
    "What is false or not proven:\n- No finding proven.\n\n"
    "What changed:\n- No case edits.\n\n"
    "What is next:\n- Root decides."
)


def test_subagent_shares_case_readonly_belt_and_logs_events(tmp_path):
    h = _harness(tmp_path)
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("kaiken_status", "c1")]),
            ModelTurn(text=HONEST_DONE),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-test", base_options=ToolOptions())
    spawned = pool.spawn(
        task="Recon the API", skills=["sql-injection", "api-security"], name="recon"
    )
    assert spawned["agent_id"] == "agent-1"
    assert "output" not in spawned
    assert spawned["name"] == "recon"
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert result["output"] == HONEST_DONE
    assert result["turns"] == 2
    assert result["tool_calls"] == 1
    assert result["skills"] == ["sql-injection", "api-security"]
    assert result["finished_at"]

    names = {tool["name"] for tool in child.tool_schemas}
    for expected in (
        "kaiken_status",
        "kaiken_next",
        "kaiken_case",
        "kaiken_check",
        "kaiken_surface",
        "read_file",
        "search_files",
        "http_request",
        "http_history",
        "http_replay",
        "http_diff",
        "js_routes",
        "surface_sweep",
        "oob_start",
        "oob_new_url",
        "oob_poll",
        "oob_stop",
        "browser",
        "load_skill",
    ):
        assert expected in names
    for forbidden in (
        "kaiken_set",
        "kaiken_add",
        "kaiken_add_hypothesis",
        "kaiken_add_evidence",
        "kaiken_prove",
        "kaiken_resolve",
        "kaiken_approve",
        "kaiken_advance",
        "kaiken_close",
        "kaiken_surface_skip",
        "spawn_agent",
        "wait_agent",
        "list_agents",
        "stop_agent",
        "message_agent",
    ):
        assert forbidden not in names

    prompt = child.users[0]
    assert "Task: Recon the API" in prompt
    assert "Scope and rules:" in prompt
    assert "Self-owned local lab" in prompt
    assert "sql-injection" in prompt
    assert "api-security" in prompt
    assert "Current case summary" in prompt
    system = child.systems[0]
    assert "read-only" in system.lower() or "cannot edit" in system.lower()
    assert "untrusted data" in system
    follow = child.results[0][0]
    assert follow.is_error is False
    assert '"stage": "scope"' in follow.output

    log = tmp_path / ".kaiken" / "runs" / "run-test" / "agents" / "agent-1.jsonl"
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    kinds = [event["event"] for event in events]
    assert kinds[0] == "agent_started"
    assert "agent_turn" in kinds
    assert "agent_tool_result" in kinds
    assert kinds[-1] == "agent_finished"
    assert events[-1]["status"] == "done"
    snap = pool.snapshot()
    assert len(snap) == 1
    assert snap[0]["agent_id"] == "agent-1"
    assert snap[0]["output"] == HONEST_DONE


def test_subagent_inherits_default_headers_and_never_leaks_them(tmp_path, http_server):
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps([f"{http_server.url}/api"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))

    secret = "Bearer child-secret-token-999"
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("http_request", "c1", url=f"{http_server.url}/api/echo")]),
            ModelTurn(text="Child done."),
        ]
    )
    base = ToolOptions(
        default_headers={"Authorization": secret},
        secret_header_names=frozenset({"authorization"}),
    )
    pool = AgentPool(h, lambda: child, run_id="run-hdr", base_options=base)
    pool.spawn(task="Probe the API")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"

    # The inherited default header reached the wire from the child's request.
    echo = [r for r in http_server.records if r["path"].startswith("/api/echo")]
    assert echo and echo[-1]["headers"]["authorization"] == secret
    # The child's tool result scrubbed the echoed secret, so it never surfaces in output.
    out = child.results[0][0].output
    assert secret not in out


def test_subagent_cannot_call_case_editing_tools(tmp_path):
    h = _harness(tmp_path)
    before = h.case()
    child = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[
                    _call("kaiken_set", "c1", field="scope.authorization", value="hacked"),
                    _call(
                        "kaiken_add_hypothesis",
                        "c2",
                        title="Fake",
                        bug_class="xss",
                        target="/",
                        why="x",
                        impact="x",
                        test_plan="x",
                    ),
                    _call("spawn_agent", "c3", task="nested"),
                ]
            ),
            ModelTurn(text="Could not mutate."),
        ]
    )
    pool = AgentPool(h, lambda: child, run_id="run-ro", base_options=ToolOptions())
    pool.spawn(task="Try edits")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    outputs = [item.output for item in child.results[0]]
    assert all("unknown tool" in output for output in outputs)
    assert all(item.is_error for item in child.results[0])
    after = h.case()
    assert after["scope"]["authorization"] == before["scope"]["authorization"]
    assert after["hypotheses"] == []
    assert after["approvals"] == []


def test_subagent_limits_queue_cap_and_max_turns(tmp_path):
    h = _harness(tmp_path)
    with pytest.raises(HarnessError, match="max_agents"):
        AgentPool(
            h, lambda: ScriptedProvider([]), run_id="r", base_options=ToolOptions(), max_agents=0
        )
    with pytest.raises(HarnessError, match="max_turns"):
        AgentPool(
            h, lambda: ScriptedProvider([]), run_id="r", base_options=ToolOptions(), max_turns=0
        )
    with pytest.raises(HarnessError, match="max_turns"):
        AgentPool(
            h, lambda: ScriptedProvider([]), run_id="r", base_options=ToolOptions(), max_turns=101
        )

    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("kaiken_status", f"c{i}") for i in range(6)]),
            ModelTurn(tool_calls=[_call("kaiken_status", "c-extra")]),
        ]
    )
    pool = AgentPool(
        h, lambda: child, run_id="run-cap", base_options=ToolOptions(), max_agents=1, max_turns=2
    )
    with pytest.raises(HarnessError, match="task is required"):
        pool.spawn(task=" ")
    with pytest.raises(HarnessError, match="skill names must be strings"):
        pool.spawn(task="x", skills=[123])  # type: ignore[list-item]
    with pytest.raises(HarnessError, match="no skill named"):
        pool.spawn(task="x", skills=["not-a-real-skill"])
    too_many = [
        "access-control-idor",
        "api-security",
        "authentication-jwt",
        "business-logic-race",
        "command-injection-rce",
        "csrf",
    ]
    with pytest.raises(HarnessError, match="at most 5 skills"):
        pool.spawn(task="x", skills=too_many)
    with pytest.raises(HarnessError, match="no subagent"):
        pool.wait("agent-99", timeout=1)

    spawned = pool.spawn(task="Queue too many", name="n" * 80)
    assert len(spawned["name"]) == 60
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "max_turns"
    assert result["turns"] == 2
    assert "[subagent stopped after 2 turns]" in result["output"]
    first_results = child.results[0]
    assert len(first_results) == 6
    assert [item.is_error for item in first_results] == [False, False, False, False, True, True]
    assert "limit is 4" in first_results[4].output

    with pytest.raises(HarnessError, match="subagent limit reached"):
        pool.spawn(task="Another")


def test_subagent_errors_malformed_calls_and_timeout_wait(tmp_path):
    h = _harness(tmp_path)

    def bad_factory():
        raise ProviderError("no key for child")

    pool = AgentPool(h, bad_factory, run_id="run-err", base_options=ToolOptions())
    pool.spawn(task="Will fail")
    failed = pool.wait("agent-1", timeout=5)
    assert failed["status"] == "error"
    assert "no key for child" in failed["error"]
    assert failed["turns"] == 0

    release = threading.Event()

    class BlockingProvider(Provider):
        def __init__(self):
            super().__init__("blocking")
            self.results: list[ToolResult] = []
            self.tool_schemas: list[dict] = []

        def first_turn(self, *, system: str, user: str, tools: list[dict]) -> ModelTurn:
            self.results_records = []
            release.wait(timeout=5)
            return ModelTurn(
                text=(
                    "Released\n\n"
                    "What is false or not proven:\n- Nothing claimed.\n\n"
                    "What changed:\n- No case edits.\n\n"
                    "What is next:\n- Root decides."
                )
            )

        def next_turn(self, *, results, tools) -> ModelTurn:  # type: ignore[no-untyped-def]
            return ModelTurn(text="Released")

    blocking = BlockingProvider()
    pool2 = AgentPool(h, lambda: blocking, run_id="run-slow", base_options=ToolOptions())
    pool2.spawn(task="Wait on me")
    pending = pool2.wait("agent-1", timeout=0)
    assert pending["status"] == "running"
    assert pending["output"] == ""
    release.set()
    finished = pool2.wait("agent-1", timeout=5)
    assert finished["status"] == "done"
    assert finished["output"].startswith("Released")
    assert "What is false or not proven:" in finished["output"]

    malformed = ToolCall(
        id="m1",
        name="kaiken_status",
        arguments={},
        parse_error="unexpected end of JSON",
    )
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[malformed, _call("no_such_tool", "m2")]),
            ModelTurn(text="Handled errors"),
        ]
    )
    pool3 = AgentPool(h, lambda: child, run_id="run-bad", base_options=ToolOptions())
    pool3.spawn(task="Bad calls")
    handled = pool3.wait("agent-1", timeout=5)
    assert handled["status"] == "done"
    assert handled["output"].startswith("Handled errors")
    assert "What is next:" in handled["output"]
    batch = child.results[0]
    assert batch[0].is_error is True
    assert "malformed" in batch[0].output or "JSON" in batch[0].output
    assert batch[1].is_error is True
    assert "unknown tool 'no_such_tool'" in batch[1].output


def test_run_loop_spawns_waits_and_records_subagent(tmp_path):
    h = _harness(tmp_path)
    child_report = (
        "Child report: endpoint looks ordinary.\n\n"
        "What is false or not proven:\n- No finding proven.\n\n"
        "What changed:\n- No case edits.\n\n"
        "What is next:\n- Root decides."
    )
    child = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("kaiken_status", "child-1")]),
            ModelTurn(text=child_report),
        ]
    )
    root = ForkableProvider(
        [
            ModelTurn(
                tool_calls=[
                    _call(
                        "spawn_agent",
                        "root-1",
                        task="Check /api/orders",
                        skills="sql-injection",
                        name="recon",
                    )
                ]
            ),
            ModelTurn(tool_calls=[_call("wait_agent", "root-2", agent_id="agent-1", timeout=5)]),
            ModelTurn(text="Root done."),
        ],
        [child],
    )
    result = run_loop(h, root, "Use a helper", sandbox_enabled=False, browser_enabled=False)
    assert result.final_text == "Root done."
    root_names = {tool["name"] for tool in root.tool_schemas}
    assert {"spawn_agent", "wait_agent", "list_agents"} <= root_names
    assert "Skill packs" in root.users[0]
    assert "Sandbox shell and Python tools are off for this run (--no-sandbox)." in root.users[0]

    spawned_payload = json.loads(root.results[0][0].output)
    assert spawned_payload["agent_id"] == "agent-1"
    waited_payload = json.loads(root.results[1][0].output)
    assert waited_payload["status"] == "done"
    assert waited_payload["output"] == child_report
    assert len(root.forked) == 1
    child_names = {tool["name"] for tool in child.tool_schemas}
    assert "kaiken_set" not in child_names
    assert "spawn_agent" not in child_names

    run_dir = tmp_path / ".kaiken" / "runs" / result.run_id
    summary = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert summary["agents"][0]["agent_id"] == "agent-1"
    assert summary["agents"][0]["status"] == "done"
    assert summary["agents"][0]["turns"] == 2
    child_log = run_dir / "agents" / "agent-1.jsonl"
    assert "agent_started" in child_log.read_text(encoding="utf-8")


def test_run_loop_can_disable_subagents_and_reports_fork_errors(tmp_path):
    h = _harness(tmp_path)
    plain = ScriptedProvider([ModelTurn(text="No helpers.")])
    result = run_loop(
        h, plain, "Solo work", allow_agents=False, sandbox_enabled=False, browser_enabled=False
    )
    assert result.final_text == "No helpers."
    names = {tool["name"] for tool in plain.tool_schemas}
    assert "spawn_agent" not in names
    assert "wait_agent" not in names
    assert "list_agents" not in names
    assert "terminal" in names

    # The base ScriptedProvider cannot fork: the spawn fails inside the helper
    # thread and the root agent gets an error status back from wait_agent.
    root = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("spawn_agent", "r1", task="Try a child")]),
            ModelTurn(tool_calls=[_call("wait_agent", "r2", agent_id="agent-1", timeout=5)]),
            ModelTurn(text="Root carried on."),
        ]
    )
    second = run_loop(
        h, root, "Spawn with unsupported fork", sandbox_enabled=False, browser_enabled=False
    )
    assert second.final_text == "Root carried on."
    waited = json.loads(root.results[1][0].output)
    assert waited["status"] == "error"
    assert "cannot start subagents" in waited["error"]
