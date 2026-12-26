"""Phase 6.10: a fresh blind second check for high and critical findings."""

from __future__ import annotations

import asyncio
import json

import pytest

from kaiken import agents, gates
from kaiken.agents import AgentPool
from kaiken.cli import EXIT_OK, main
from kaiken.gates import (
    CHECKERS,
    evaluate_stage,
    needs_verification,
    report_recorded,
    second_check_problem,
)
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.report import render_report
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _http_request, build_tools


class ScriptedProvider(Provider):
    def __init__(self, turns, model: str = "child-model") -> None:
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
    def __init__(self, turns, children: list[ScriptedProvider], model: str = "main-model"):
        super().__init__(turns, model=model)
        self._children = list(children)
        self.forked: list[ScriptedProvider] = []

    def fork(self) -> Provider:
        child = self._children.pop(0)
        self.forked.append(child)
        return child


def _call(name: str, call_id: str, **arguments) -> ToolCall:
    return ToolCall(id=call_id, name=name, arguments=arguments)


def _answer(verdict: str = "reproduced", **overrides) -> str:
    payload = {
        "facts": {
            "who_controls_input": "The requester controls the order id in the query string.",
            "what_they_could_already_do": "Read their own order.",
            "what_bug_adds": "Reading another user's order by changing the id.",
            "who_is_hurt": "Every customer whose order id can be guessed.",
            "what_must_be_true_first": "The requester has any normal account and the id is not checked.",
        },
        "attack": "GET /api/orders?id=2 returned order 2 owned by user-2 (200).",
        "control": "GET /api/orders?id=1 returned order 1 owned by user-1 (200).",
        "severity": "high",
        "severity_reason": "A normal user reads another user's private order.",
        "verdict": verdict,
    }
    payload.update(overrides)
    return "Second check done.\n\n```json\n" + json.dumps(payload) + "\n```"


def _harness(tmp_path, base: str) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps([base]))
    h.set_field("scope.budget", json.dumps({"max_requests": 20}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def _proven_high(h: Harness, base: str, *, severity: str = "high") -> None:
    h.add_hypothesis(
        title="CONCLUSION TITLE secret-title",
        bug_class="broken access control",
        target="GET /api/orders",
        why="REASONING WHY secret-why",
        impact="IMPACT TEXT secret-impact",
        test_plan="Request order 2.",
        severity=severity,
    )
    _http_request(h, url=f"{base}/api/orders?id=2")
    _http_request(h, url=f"{base}/api/orders?id=1")
    h.add_evidence(
        kind="request",
        summary="Expected marker: owner user-2 for id 2",
        request_id="REQ-1",
        role="attack",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.add_evidence(
        kind="request",
        summary="Control marker: owner user-1 for id 1",
        request_id="REQ-2",
        role="control",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.prove_hypothesis(
        "H-1",
        "PROOF SENTENCE secret-proof",
        ["E-1", "E-2"],
        steps=["Request order 2."],
        fix="Check ownership.",
        verification="Expect 403.",
        severity=severity,
        severity_reason="SEVERITY REASON secret-reason",
    )


def _verify_turns(base: str) -> list[ModelTurn]:
    return [
        ModelTurn(tool_calls=[_call("http_request", "v1", url=f"{base}/api/orders?id=2")]),
        ModelTurn(tool_calls=[_call("http_request", "v2", url=f"{base}/api/orders?id=1")]),
        ModelTurn(text=_answer("reproduced")),
    ]


def test_verify_checkers_are_registered():
    assert "prove.verify" in CHECKERS
    assert "report.verify" in CHECKERS


def test_blind_helper_sees_facts_not_conclusion_and_records_transcript(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    child = ScriptedProvider(_verify_turns(http_server.url))
    result = agents.verify_and_record(
        h,
        child,
        "H-1",
        base_options=ToolOptions(),
        main_model="main-model",
        model_source="same",
    )
    assert result["outcome"] == "reproduced"
    assert result["model_source"] == "same"
    assert result["model"] == "child-model"
    # The blind prompt carries facts and expected markers, never our conclusion or severity.
    user = child.users[0]
    assert "GET /api/orders" in user
    assert f"{http_server.url}/api/orders?id=2" in user
    # The recorded answers are there. The first tester's reading of them is not.
    assert "user-2" in user and "user-1" in user
    assert "Expected marker" not in user
    assert "Control marker" not in user
    for hidden in (
        "CONCLUSION TITLE secret-title",
        "REASONING WHY secret-why",
        "IMPACT TEXT secret-impact",
        "PROOF SENTENCE secret-proof",
        "SEVERITY REASON secret-reason",
    ):
        assert hidden not in user
        assert hidden not in child.systems[0]
    assert "high" not in user.lower()
    # Its own small read-only tool belt, with no case editing or case summary tools.
    names = {tool["name"] for tool in child.tool_schemas}
    assert names == set(agents.VERIFY_TOOL_NAMES)
    for forbidden in (
        "kaiken_case",
        "kaiken_status",
        "kaiken_check",
        "kaiken_set",
        "kaiken_prove",
        "spawn_agent",
        "terminal",
        "browser",
    ):
        assert forbidden not in names
    # Structured record on the hypothesis and a saved transcript.
    case = h.case()
    verify = case["hypotheses"][0]["verify"]
    assert verify["outcome"] == "reproduced"
    assert set(verify["facts"]) == set(agents.VERIFY_FACTS)
    assert all(verify["facts"].values())
    assert verify["attack"] and verify["control"]
    transcript = h.store.root / verify["transcript_path"]
    assert transcript.is_file()
    assert verify["transcript_sha256"]
    saved = json.loads(transcript.read_text(encoding="utf-8"))
    assert saved["hypothesis_id"] == "H-1"
    assert saved["turns"] >= 1
    assert any(event.get("event") == "agent_tool_result" for event in saved["events"])
    # Both gates pass now.
    prove_gate = evaluate_stage({**case, "stage": "prove"}, root=h.store.root)
    assert "prove.verify" not in [item.id for item in prove_gate.blockers]
    report_gate = evaluate_stage({**case, "stage": "report"}, root=h.store.root)
    assert "report.verify" not in [item.id for item in report_gate.blockers]


def test_reproduced_requires_attack_control_and_tool_calls_otherwise_unclear(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    # Claimed reproduced with no tool call at all: unclear, never reproduced.
    no_tools = ScriptedProvider([ModelTurn(text=_answer("reproduced"))])
    first = agents.verify_and_record(h, no_tools, "H-1", base_options=ToolOptions())
    assert first["outcome"] == "unclear"
    assert h.gate({"stage": "prove", **h.case()}) is not None
    stage_case = {**h.case(), "stage": "prove"}
    blockers = [item.id for item in evaluate_stage(stage_case, root=h.store.root).blockers]
    assert "prove.verify" in blockers

    # A failed tool call does not count as checking the target.
    failed = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("read_file", "v1", path="missing.txt")]),
            ModelTurn(text=_answer("reproduced")),
        ]
    )
    failed_result = agents.verify_and_record(h, failed, "H-1", base_options=ToolOptions())
    assert failed_result["outcome"] == "unclear"

    # One tool call, but no control in the answer: still unclear.
    no_control = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[_call("http_request", "v1", url=f"{http_server.url}/api/orders?id=2")]
            ),
            ModelTurn(text=_answer("reproduced", control="")),
        ]
    )
    second = agents.verify_and_record(h, no_control, "H-1", base_options=ToolOptions())
    assert second["outcome"] == "unclear"

    # Unknown verdict text never becomes reproduced or a pass.
    unknown = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[_call("http_request", "v1", url=f"{http_server.url}/api/orders?id=2")]
            ),
            ModelTurn(
                tool_calls=[_call("http_request", "v2", url=f"{http_server.url}/api/orders?id=1")]
            ),
            ModelTurn(text=_answer("probably")),
        ]
    )
    third = agents.verify_and_record(h, unknown, "H-1", base_options=ToolOptions())
    assert third["outcome"] == "unclear"
    assert h.case()["hypotheses"][0]["verify"]["outcome"] != "reproduced"

    # A negative second check is recorded honestly and still blocks the gate.
    negative = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[_call("http_request", "v1", url=f"{http_server.url}/api/orders?id=2")]
            ),
            ModelTurn(
                tool_calls=[_call("http_request", "v2", url=f"{http_server.url}/api/orders/9")]
            ),
            ModelTurn(text=_answer("not_reproduced")),
        ]
    )
    fourth = agents.verify_and_record(h, negative, "H-1", base_options=ToolOptions())
    assert fourth["outcome"] == "not_reproduced"
    blockers = [
        item.id
        for item in evaluate_stage({**h.case(), "stage": "report"}, root=h.store.root).blockers
    ]
    assert "report.verify" in blockers


def test_different_model_is_used_for_verification_and_labelled(tmp_path, http_server, monkeypatch):
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    child = ScriptedProvider(_verify_turns(http_server.url), model="verify-model-x")
    calls: list[tuple[str | None, str | None]] = []

    def fake_resolve(provider=None, model=None, api_key=None):
        calls.append((provider, model))
        return child

    monkeypatch.setattr(agents, "resolve_provider", fake_resolve)
    monkeypatch.setenv("KAIKEN_VERIFY_MODEL", "verify-model-x")
    main_provider = ScriptedProvider([], model="main-model")
    pool = AgentPool(
        h,
        lambda: (_ for _ in ()).throw(AssertionError("main provider factory must not run")),
        run_id="run-verify-model",
        base_options=ToolOptions(),
        main_model="main-model",
    )
    record = pool.verify_hypothesis("H-1")
    assert calls == [(None, "verify-model-x")]
    assert record["model"] == "verify-model-x"
    assert record["main_model"] == "main-model"
    assert record["model_source"] == "separate"
    assert child.model == "verify-model-x"
    assert main_provider.model == "main-model"


def test_same_model_when_no_verification_model_is_configured(tmp_path, http_server, monkeypatch):
    monkeypatch.delenv("KAIKEN_VERIFY_MODEL", raising=False)
    monkeypatch.delenv("KAIKEN_VERIFY_PROVIDER", raising=False)
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    child = ScriptedProvider(_verify_turns(http_server.url), model="same-model")
    pool = AgentPool(
        h,
        lambda: child,
        run_id="run-verify-same",
        base_options=ToolOptions(),
        main_model="same-model",
    )
    record = pool.verify_hypothesis("H-1")
    assert record["model"] == "same-model"
    assert record["model_source"] == "same"


def test_gate_blocks_unverified_high_until_reproduced_and_allows_engine_proof(tmp_path):
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:9"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    h.add_hypothesis(
        title="Bug",
        bug_class="idor",
        target="GET /orders",
        why="w",
        impact="i",
        test_plan="p",
        severity="high",
    )
    h.add_evidence(kind="note", summary="typed evidence", hypothesis_id="H-1", redacted=True)
    h.prove_hypothesis("H-1", "Proof.", ["E-1"], severity="high")
    case = h.case()
    prove_ids = [
        item.id for item in evaluate_stage({**case, "stage": "prove"}, root=h.store.root).blockers
    ]
    report_ids = [
        item.id for item in evaluate_stage({**case, "stage": "report"}, root=h.store.root).blockers
    ]
    assert "prove.verify" in prove_ids
    assert "report.verify" in report_ids
    assert not report_recorded(case)

    facts = {
        "who_controls_input": "caller controls id",
        "what_they_could_already_do": "read own order",
        "what_bug_adds": "read other order",
        "who_is_hurt": "other customers",
        "what_must_be_true_first": "normal account",
    }
    h.record_verification(
        "H-1",
        outcome="reproduced",
        facts=facts,
        attack="GET /orders/2 returned bob order",
        control="GET /orders/1 returned alice order",
        model="main-model",
        provider="scripted",
        model_source="same",
        tool_calls=2,
        transcript={"hypothesis_id": "H-1", "events": []},
    )
    case = h.case()
    assert not [
        item.id
        for item in evaluate_stage({**case, "stage": "prove"}, root=h.store.root).blockers
        if item.id == "prove.verify"
    ]
    assert not [
        item.id
        for item in evaluate_stage({**case, "stage": "report"}, root=h.store.root).blockers
        if item.id == "report.verify"
    ]

    # Medium findings do not need a second check.
    h.add_hypothesis(
        title="Medium bug",
        bug_class="info",
        target="GET /debug",
        why="w",
        impact="i",
        test_plan="p",
        severity="medium",
    )
    h.add_evidence(kind="note", summary="note", hypothesis_id="H-2", redacted=True)
    h.prove_hypothesis("H-2", "Proof.", ["E-2"], severity="medium")
    # Engine proof (code decided) still passes for high without a helper record.
    h.add_hypothesis(
        title="Engine bug",
        bug_class="sqli",
        target="GET /search",
        why="w",
        impact="i",
        test_plan="p",
        severity="high",
    )
    h.add_evidence(kind="check", summary="engine proof", hypothesis_id="H-3", redacted=True)
    h.prove_hypothesis("H-3", "Proof.", ["E-3"], severity="high")
    case = h.case()
    for item in case["evidence"]:
        if item["id"] == "E-3":
            item["decided_by_code"] = True
            item["recorded"] = True
    h.store.save_case(case)
    case = h.case()
    verify_messages = [
        item.message
        for item in evaluate_stage({**case, "stage": "prove"}, root=h.store.root).blockers
        if item.id == "prove.verify"
    ]
    assert verify_messages == []
    # The medium and engine findings do not create verify blockers on the report gate either.
    report_verify = [
        item.id
        for item in evaluate_stage({**case, "stage": "report"}, root=h.store.root).blockers
        if item.id in ("report.verify", "prove.verify")
    ]
    assert report_verify == []


def test_own_loop_prove_runs_the_second_check_automatically(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    h.add_hypothesis(
        title="Order leak",
        bug_class="idor",
        target="GET /api/orders",
        why="No check.",
        impact="Read another order.",
        test_plan="Request order 2.",
    )
    _http_request(h, url=f"{http_server.url}/api/orders?id=2")
    _http_request(h, url=f"{http_server.url}/api/orders?id=1")
    h.add_evidence(
        kind="request",
        summary="id 2 returned owner user-2",
        request_id="REQ-1",
        role="attack",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.add_evidence(
        kind="request",
        summary="id 1 returned owner user-1",
        request_id="REQ-2",
        role="control",
        hypothesis_id="H-1",
        redacted=True,
    )
    child = ScriptedProvider(_verify_turns(http_server.url), model="main-model")
    main = ScriptedProvider([], model="main-model")
    pool = AgentPool(
        h,
        lambda: main,
        run_id="run-auto-verify",
        base_options=ToolOptions(),
        main_model="main-model",
    )
    pool.provider_factory = lambda: child
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(agents=pool))}
    out = tools["kaiken_prove"].handler(
        hypothesis_id="H-1",
        proof="Changing id reads another order.",
        evidence_ids="E-1,E-2",
        steps="Request order 2.",
        fix="Check ownership.",
        verification="Expect 403.",
        severity="high",
        severity_reason="Normal user reads another order.",
    )
    assert "Second check for H-1: reproduced" in out
    hyp = h.case()["hypotheses"][0]
    assert hyp["verify"]["outcome"] == "reproduced"
    prove_gate = evaluate_stage({**h.case(), "stage": "prove"}, root=h.store.root)
    assert "prove.verify" not in [item.id for item in prove_gate.blockers]


def test_cli_verify_runs_helper_and_reports_outcome(tmp_path, http_server, monkeypatch):
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    child = ScriptedProvider(_verify_turns(http_server.url), model="verify-cli-model")
    monkeypatch.setenv("KAIKEN_VERIFY_MODEL", "verify-cli-model")
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider",
        lambda provider=None, model=None: child,
    )
    code = main(["verify", "--path", str(tmp_path), "H-1"])
    assert code == EXIT_OK
    hyp = h.case()["hypotheses"][0]
    assert hyp["verify"]["outcome"] == "reproduced"
    assert hyp["verify"]["model"] == "verify-cli-model"


# ---- a "reproduced" verdict needs real, repeated requests --------------------


def _blocker_ids(h: Harness, stage: str = "prove") -> list[str]:
    gate = evaluate_stage({**h.case(), "stage": stage}, root=h.store.root)
    return [item.id for item in gate.blockers]


def test_reproduced_verdict_without_its_own_requests_is_unclear(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    only_history = ScriptedProvider(
        [
            ModelTurn(tool_calls=[_call("http_history", "v1")]),
            ModelTurn(text=_answer("reproduced")),
        ]
    )
    record = agents.verify_and_record(h, only_history, "H-1", base_options=ToolOptions())
    assert record["outcome"] == "unclear"
    assert "no request of its own" in record["reason"]

    one_side = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[_call("http_request", "v1", url=f"{http_server.url}/api/orders?id=2")]
            ),
            ModelTurn(text=_answer("reproduced")),
        ]
    )
    record = agents.verify_and_record(h, one_side, "H-1", base_options=ToolOptions())
    assert record["outcome"] == "unclear"
    assert "prove.verify" in _blocker_ids(h)


def test_verified_record_names_its_requests_and_goes_stale(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    child = ScriptedProvider(_verify_turns(http_server.url))
    record = agents.verify_and_record(h, child, "H-1", base_options=ToolOptions())
    assert record["outcome"] == "reproduced"
    assert record["request_ids"] == ["REQ-3", "REQ-4"]
    assert "prove.verify" not in _blocker_ids(h)

    case = h.case()
    case["hypotheses"][0]["target"] = "GET /api/other"
    assert needs_verification(case, case["hypotheses"][0]) is True
    case = h.case()
    case["hypotheses"][0]["evidence_ids"] = ["E-9"]
    assert needs_verification(case, case["hypotheses"][0]) is True
    # Adding one more piece of evidence does not force a new check.
    case = h.case()
    case["hypotheses"][0]["evidence_ids"].append("E-9")
    assert needs_verification(case, case["hypotheses"][0]) is False


def test_check_of_changed_data_accepts_a_fresh_read(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    base = http_server.url

    def sent(rid: str, method: str, path: str) -> dict:
        return {
            "id": rid.replace("REQ", "E"),
            "request_id": rid,
            "recorded": True,
            "exchange": {
                "request": {"method": method, "url": f"{base}{path}"},
                "response": {"status": 200, "body": rid},
            },
        }

    case = h.case()
    case["evidence"] = [sent("REQ-1", "PATCH", "/api/orders/2")]
    hyp = {"id": "H-1", "target": "PATCH /api/orders/{id}", "evidence_ids": ["E-1"]}
    same_record = sent("REQ-9", "GET", "/api/orders/2")
    assert second_check_problem(case, hyp, [same_record]) == (["REQ-9"], "")
    # Any other request does not show anything about the changed record.
    ids, problem = second_check_problem(case, hyp, [sent("REQ-9", "GET", "/api/health")])
    assert ids == [] and "did not read the record" in problem
    ids, problem = second_check_problem(case, hyp, [])
    assert ids == [] and "no request" in problem


# ---- coding agents without a model key ---------------------------------------


def _mcp(tmp_path, scenario):
    pytest.importorskip("mcp")
    from mcp import Client

    from kaiken.mcp_server import build_server

    async def main_():
        async with Client(build_server(tmp_path)) as client:

            async def call(name, **arguments):
                result = await client.call_tool(name, arguments)
                text = "\n".join(getattr(item, "text", "") for item in result.content)
                return bool(result.is_error), text

            await scenario(call)

    asyncio.run(main_())


def test_mcp_host_can_pass_the_second_check_without_a_model_key(tmp_path, http_server, monkeypatch):
    for name in ("KAIKEN_MODEL", "KAIKEN_VERIFY_MODEL"):
        monkeypatch.delenv(name, raising=False)
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    assert "prove.verify" in _blocker_ids(h)

    async def scenario(call):
        is_error, text = await call("kaiken_verify", hypothesis_id="H-1", action="finish")
        assert is_error and "start first" in text

        is_error, brief = await call("kaiken_verify", hypothesis_id="H-1")
        assert is_error is False, brief
        assert "kaiken_http_request" in brief and "/api/orders?id=2" in brief
        for hidden in ("secret-title", "secret-why", "secret-impact", "secret-proof"):
            assert hidden not in brief

        # Saying "reproduced" without sending anything does not count.
        is_error, text = await call(
            "kaiken_verify", hypothesis_id="H-1", action="finish", answer=_answer()
        )
        assert is_error is False and "unclear" in text
        assert "prove.verify" in _blocker_ids(h)

        await call("kaiken_verify", hypothesis_id="H-1")
        for order in (2, 1):
            is_error, text = await call(
                "kaiken_http_request", url=f"{http_server.url}/api/orders?id={order}"
            )
            assert is_error is False, text
        is_error, text = await call(
            "kaiken_verify", hypothesis_id="H-1", action="finish", answer=_answer()
        )
        assert is_error is False and "reproduced" in text, text

    _mcp(tmp_path, scenario)
    assert "prove.verify" not in _blocker_ids(h)
    record = h.case()["hypotheses"][0]["verify"]
    assert record["model_source"] == "host" and record["blind"] is False
    assert record["request_ids"] == ["REQ-3", "REQ-4"]
    assert "verify_started" not in h.case()["hypotheses"][0]
    page = render_report(h.case())
    assert "repeated by the coding agent itself, independence not checked (REQ-3 and REQ-4)" in page


def test_report_says_when_the_second_check_is_missing(tmp_path, http_server):
    h = _harness(tmp_path, http_server.url)
    _proven_high(h, http_server.url)
    page = render_report(h.case())
    assert "| Second check |" in page
    assert "| not done |" in page


def test_the_control_for_a_leaking_page_is_a_path_below_it():
    def sent(request_id, path, status, body):
        request = {"method": "GET", "url": f"http://127.0.0.1:9{path}", "headers": {}}
        response = {"status": status, "body": body, "headers": {}}
        return {"request_id": request_id, "exchange": {"request": request, "response": response}}

    leak = sent("REQ-1", "/users/_debug", 200, "passwords")
    below = sent("REQ-2", "/users/_debug/no-such-page", 404, "")
    neighbour = sent("REQ-3", "/users", 200, "names")
    problem = gates._proof_pair_problem
    assert problem("H-1", "GET /users/_debug", [leak], [below]) == ""
    refused = problem("H-1", "GET /users/_debug", [leak], [neighbour])
    assert "does not fit the finding target" in refused
    assert "a made-up path below it" in agents.VERIFY_SYSTEM_PROMPT
    exact = "GET /users/_debug/.kaiken-control-check"
    assert exact in refused
    assert exact in problem("H-1", "GET /users/_debug", [leak], [{**leak, "request_id": "REQ-4"}])
    finding = {"id": "H-1", "status": "proven", "severity": "high", "target": "GET /users/_debug"}
    note = {"id": "E-1", "hypothesis_id": "H-1", "kind": "request"}
    case = {"hypotheses": [{**finding, "proof": "p", "evidence_ids": ["E-1"]}], "evidence": [note]}
    assert exact in gates.prove_evidence(case).message
    brief = agents.build_blind_verify_prompt({}, {"id": "H-1", "target": "GET /users/_debug"})
    assert exact in brief
    # No page to go below, or a request that changes something: say nothing.
    for target in ("GET /", "POST /users", "GET /orders/{id}", ""):
        assert gates.control_path_below(target) == ""


def test_control_requests_are_not_listed_as_refused(monkeypatch):
    def answered(path):
        url = f"http://127.0.0.1:9{path}"
        return {"request": {"method": "GET", "url": url}, "response": {"status": 404}}

    entries = [answered("/users/.kaiken-control-1f"), answered("/reports")]
    monkeypatch.setattr(gates, "_traffic_entries", lambda case: entries)
    ideas = " ".join(gates._leftover_ideas({}))
    assert "/reports" in ideas and ".kaiken-control-" not in ideas
