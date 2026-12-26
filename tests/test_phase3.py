"""Phase 3: runs that finish properly (deadlines, resume, budgets, pacing)."""

from __future__ import annotations

import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from kaiken import pacing as pacing_module
from kaiken.cli import EXIT_OK, main
from kaiken.coverage import coverage_report
from kaiken.errors import HarnessError
from kaiken.gates import report_surface
from kaiken.loop import RunRecorder
from kaiken.pacing import RequestPacer
from kaiken.report import export_content
from kaiken.service import Harness
from kaiken.surface import parse_sitemap_full, summarize
from kaiken.tools import ToolOptions, _http_request


def _case(tmp_path, allow: list[str], budget: dict | None = None) -> Harness:
    h = Harness(tmp_path)
    h.init(track="engineer")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps(budget or {"max_requests": 5}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


@contextlib.contextmanager
def _server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield SimpleNamespace(url=f"http://{host}:{port}", host=host, port=port, server=server)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---- 3.2 sitemap parser stays fast ------------------------------------------


def test_sitemap_parser_handles_hostile_whitespace_and_unclosed_tags_quickly():
    url = "http://example.test/sitemap.xml"
    hostile_space = "<urlset><url><loc>" + (" " * 1_000_000) + "</loc></url></urlset>"
    hostile_unclosed = "<loc>" * 100_000
    start = time.monotonic()
    assert parse_sitemap_full(hostile_space, url) == ([], 0)
    assert parse_sitemap_full(hostile_unclosed, url) == ([], 0)
    assert time.monotonic() - start < 1.0

    good = (
        "<urlset><url><loc>http://example.test/orders</loc></url>"
        "<url><loc> http://example.test/users?x=1 </loc></url></urlset>"
    )
    endpoints, dropped = parse_sitemap_full(good, url)
    assert dropped == 0
    assert [ep["path"] for ep in endpoints] == ["/orders", "/users"]


# ---- 3.6 a killed run has an initial run.json -------------------------------


def test_run_recorder_writes_running_summary_at_start_for_resume(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    recorder = RunRecorder(h, "work", "scripted", min_interval_ms=50, auth_header_names=["X-Auth"])
    path = h.store.run_path(recorder.run_id) / "run.json"
    summary = json.loads(path.read_text(encoding="utf-8"))
    assert summary["status"] == "running"
    assert summary["case_id"] == h.case()["id"]
    assert summary["min_interval_ms"] == 50
    assert summary["auth_header_names"] == ["X-Auth"]

    from kaiken.resume import build_resume_brief, ensure_resumable

    assert ensure_resumable(h, recorder.run_id) == h.case()["id"]
    brief = build_resume_brief(h, recorder.run_id)
    assert summary["id"] in brief
    assert "Run status: running" in brief


# ---- 3.4 finishing a run does not overwrite other work ----------------------


def test_run_recorder_finish_keeps_concurrent_evidence_and_only_sets_turns(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    recorder = RunRecorder(h, "work", "scripted")
    # A concurrent writer adds an evidence item while the run ends.
    h.add_evidence(
        kind="log",
        summary="written before finish",
        reference="src/app.py:1",
        hypothesis_id="",
        redacted=True,
    )
    recorder.finish(
        status="final",
        stage="scope",
        case_status="open",
        turns=7,
        tool_calls=2,
        skipped_calls=0,
        stop_reason="end_turn",
        final_text="done",
        usage=[],
    )
    case = h.case()
    assert case["usage"]["turns"] == 7
    assert len(case["evidence"]) == 1

    # Stress the lost-update path: many finishes while evidence is added.
    errors: list[Exception] = []
    stop = threading.Event()

    def writer() -> None:
        try:
            for i in range(30):
                h.add_evidence(
                    kind="log",
                    summary=f"item {i}",
                    reference=f"src/app.py:{i}",
                    hypothesis_id="",
                    redacted=True,
                )
        except Exception as exc:  # pragma: no cover - failure detail
            errors.append(exc)

    def finisher() -> None:
        try:
            while not stop.is_set():
                rec = RunRecorder(h, "work", "scripted")
                rec.finish(
                    status="final",
                    stage="scope",
                    case_status="open",
                    turns=1,
                    tool_calls=0,
                    skipped_calls=0,
                    stop_reason="end_turn",
                    final_text="",
                    usage=[],
                )
        except Exception as exc:  # pragma: no cover - failure detail
            errors.append(exc)

    t_writer = threading.Thread(target=writer)
    t_finisher = threading.Thread(target=finisher)
    t_writer.start()
    t_finisher.start()
    t_writer.join()
    stop.set()
    t_finisher.join()
    assert errors == []
    assert len(h.case()["evidence"]) == 31


def test_agent_pool_close_stops_and_joins_helpers(tmp_path):
    from kaiken.agents import AgentPool
    from kaiken.providers import ModelTurn, Provider, ToolCall
    from kaiken.service import Harness

    class LoopProvider(Provider):
        def __init__(self) -> None:
            super().__init__("scripted-child")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(tool_calls=[ToolCall(id="c1", name="kaiken_status", arguments={})])

        def next_turn(self, *, results, tools):
            return ModelTurn(tool_calls=[ToolCall(id="c2", name="kaiken_status", arguments={})])

    h = Harness(tmp_path)
    h.init()
    options = ToolOptions()
    pool = AgentPool(
        h,
        LoopProvider,
        run_id="run-20260101-000000-aaaa",
        base_options=options,
        max_agents=2,
        max_turns=100,
    )
    record = pool.spawn(task="slow work")
    pool.close()
    snapshot = pool.snapshot()
    assert snapshot[0]["agent_id"] == record["agent_id"]
    assert snapshot[0]["status"] == "stopped"
    assert all(r.thread is None or not r.thread.is_alive() for r in pool._agents.values())


def test_run_loop_stops_and_joins_helpers_before_finishing(tmp_path, monkeypatch):
    from kaiken.loop import run_loop
    from kaiken.providers import ModelTurn, Provider
    from kaiken.service import Harness

    calls: list[str] = []

    class OneTurn(Provider):
        def __init__(self) -> None:
            super().__init__("scripted")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(text="done.")

        def next_turn(self, *, results, tools):
            return ModelTurn(text="done.")

    orig_close = None
    from kaiken.agents import AgentPool

    orig_close = AgentPool.close

    def tracking_close(self, *args, **kwargs):
        calls.append("close")
        return orig_close(self, *args, **kwargs)

    from kaiken.store import Store

    orig_save_summary = Store.save_run_summary

    def tracking_summary(self, run_id, summary):
        if summary.get("status") == "final":
            calls.append("final-summary")
        return orig_save_summary(self, run_id, summary)

    monkeypatch.setattr(AgentPool, "close", tracking_close)
    monkeypatch.setattr(Store, "save_run_summary", tracking_summary)
    h = Harness(tmp_path)
    h.init()
    run_loop(h, OneTurn(), "work", max_turns=2, sandbox_enabled=False, browser_enabled=False)
    assert "close" in calls and "final-summary" in calls
    assert calls.index("close") < calls.index("final-summary")


# ---- 3.7 kaiken run enforces the case time budget ----------------------------


def test_run_non_resume_refuses_spent_time_budget_before_provider(tmp_path, capsys, monkeypatch):
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.budget", json.dumps({"max_minutes": 5}))
    with h.store.edit_lock():
        case = h.case()
        case.setdefault("usage", {})["started_at"] = "2020-01-01T00:00:00+00:00"
        h.store.save_case(case)
    resolved: list[int] = []
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider",
        lambda provider=None, model=None: resolved.append(1),
    )
    code = main(["run", "--path", str(tmp_path), "--no-sandbox", "--no-agents", "work"])
    assert code != EXIT_OK
    assert "spent" in capsys.readouterr().err
    assert resolved == []


def test_run_non_resume_passes_remaining_minutes_to_loop(tmp_path, monkeypatch):
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.budget", json.dumps({"max_minutes": 5}))
    captured: dict = {}

    class FakeProvider:
        model = "scripted"

    monkeypatch.setattr("kaiken.cli.resolve_provider", lambda **kw: FakeProvider())
    monkeypatch.setattr(
        "kaiken.cli.run_loop",
        lambda *a, **kw: (
            captured.update(kw)
            or SimpleNamespace(
                final_text="",
                run_id="r",
                stage="scope",
                status="final",
                turns=1,
                tool_calls=0,
                transcript_path="",
                stop_reason="",
                skipped_calls=0,
                incomplete=False,
            )
        ),
    )
    code = main(["run", "--path", str(tmp_path), "--no-sandbox", "--no-agents", "work"])
    assert code == EXIT_OK
    assert captured["max_minutes"] is not None
    assert 0 < captured["max_minutes"] <= 5


# ---- 3.8 spent request budget has a bulk exit -------------------------------


def test_spent_request_budget_bulk_not_reached_status(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"], {"max_requests": 1})
    endpoints = [
        {"method": "GET", "path": "/a", "url": "http://127.0.0.1:9/a", "template": False},
        {"method": "GET", "path": "/b", "url": "http://127.0.0.1:9/b", "template": False},
    ]
    h.record_surface(discovered=endpoints, source="openapi:/openapi.json")
    # Before the budget is spent the bulk call is refused.
    with pytest.raises(HarnessError, match="spent request budget"):
        h.skip_surface_endpoint("rest", "request budget spent")
    with h.store.edit_lock():
        case = h.case()
        case.setdefault("usage", {})["http_requests"] = 1
        h.store.save_case(case)
    message = h.skip_surface_endpoint("rest", "request budget spent")
    assert "not reached" in message.lower()
    summary = summarize(h.case())
    assert summary["not_reached"] == 2
    assert summary["untested"] == 0
    assert summary["skipped"] == 0
    gate = report_surface(h.case())
    assert gate.level == "warn"
    assert "not reached" in gate.message.lower()
    report = export_content(h.case(), "md")
    assert "Not reached, budget spent: 2" in report
    cover = coverage_report(h.case())
    assert cover["surface"]["not_reached"] == 2
    assert "not reached" in cover["surface"]["not_reached_note"].lower()


# ---- 3.12 adaptive pacing and login guard -----------------------------------


class _FakeTime:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_pacer_backs_off_on_429_waits_as_asked_and_recovers_slowly(monkeypatch):
    fake = _FakeTime()
    monkeypatch.setattr(pacing_module, "time", fake)
    pacer = RequestPacer(100)
    pacer.observe(429, {"Retry-After": "2"}, url="/api/orders")
    assert pacer.current_interval_ms == 200
    pacer.wait()
    assert fake.sleeps and fake.sleeps[0] == pytest.approx(2.0, abs=0.01)
    # Next slot uses the doubled interval.
    pacer.wait()
    assert fake.sleeps[-1] == pytest.approx(0.2, abs=0.01)
    # A successful answer recovers slowly, not instantly.
    pacer.observe(200, {}, url="/api/orders")
    assert 100 < pacer.current_interval_ms < 200
    for _ in range(100):
        pacer.observe(200, {}, url="/api/orders")
    assert pacer.current_interval_ms == pytest.approx(100.0, abs=1e-6)


def test_pacer_stops_after_two_refused_logins():
    pacer = RequestPacer(0)
    pacer.observe(401, {}, url="/api/login", method="POST", credentialed=True)
    assert pacer.blocked_reason() == ""
    pacer.observe(401, {}, url="/api/login", method="POST", credentialed=True)
    reason = pacer.blocked_reason()
    assert "two login attempts" in reason
    with pytest.raises(HarnessError, match="login attempts"):
        pacer.ensure_allowed()
    # Uncredentialed refusals are not counted as real-account login failures.
    pacer2 = RequestPacer(0)
    for _ in range(3):
        pacer2.observe(401, {}, url="/api/login", method="GET", credentialed=False)
    assert pacer2.blocked_reason() == ""


class _LoginHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        path = urlparse(self.path).path
        status = 401 if path == "/api/login" else 200
        body = b"denied" if status == 401 else b"ok"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_http_login_guard_refuses_before_budget_and_log(tmp_path):
    with _server(_LoginHandler) as srv:
        h = _case(tmp_path, [srv.url], {"max_requests": 10})
        headers = {"Authorization": "Bearer secret-token"}
        secret = frozenset({"authorization"})
        pacer = RequestPacer(0)
        for _ in range(2):
            out = _http_request(
                h,
                url="/api/login",
                pacer=pacer,
                default_headers=headers,
                secret_header_names=secret,
            )
            assert out.startswith("HTTP 401")
        assert h.case()["usage"]["http_requests"] == 2
        with pytest.raises(HarnessError, match="login attempts"):
            _http_request(
                h,
                url="/api/login",
                pacer=pacer,
                default_headers=headers,
                secret_header_names=secret,
            )
        assert h.case()["usage"]["http_requests"] == 2
        log_path = tmp_path / ".kaiken" / "evidence" / "http.jsonl"
        assert len(log_path.read_text(encoding="utf-8").splitlines()) == 2


# ---- 3.1 slow and streaming pages stop at one total deadline ---------------


class _DripHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        stream = self.path.startswith("/events")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "text/plain")
        self.end_headers()
        try:
            self.wfile.write(b"data: first-line\n\n")
            self.wfile.flush()
            for _ in range(100):
                time.sleep(0.15)
                self.wfile.write(b"data: more\n\n")
                self.wfile.flush()
        except OSError:
            return


def test_drip_response_stops_at_the_time_budget_and_keeps_partial_body(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"], {"max_requests": 5, "max_minutes": 0.01})
    from datetime import UTC, datetime

    with h.store.edit_lock():
        case = h.case()
        case.setdefault("usage", {})["started_at"] = datetime.now(UTC).isoformat()
        h.store.save_case(case)
    with _server(_DripHandler) as srv:
        srv.server.daemon_threads = True
        h.set_field("scope.allow", json.dumps([srv.url]))
        start = time.monotonic()
        out = _http_request(h, url="/drip")
        elapsed = time.monotonic() - start
    assert elapsed < 3.0, elapsed
    assert out.startswith("HTTP 200")
    assert "data: first-line" in out
    assert "deadline" in out.lower() or "partial body" in out.lower()
    log_path = tmp_path / ".kaiken" / "evidence" / "http.jsonl"
    entry = json.loads(log_path.read_text(encoding="utf-8").splitlines()[-1])
    assert entry["response"]["status"] == 200
    assert "data: first-line" in entry["response"]["body"]
    assert entry.get("error")


def test_event_stream_stops_early_and_keeps_partial_body(tmp_path, monkeypatch):
    import kaiken.tools as tools_module

    monkeypatch.setattr(tools_module, "STREAM_READ_SECONDS", 0.3)
    with _server(_DripHandler) as srv:
        srv.server.daemon_threads = True
        h = _case(tmp_path, [srv.url], {"max_requests": 5})
        start = time.monotonic()
        out = _http_request(h, url="/events")
        elapsed = time.monotonic() - start
    assert elapsed < 2.5, elapsed
    assert out.startswith("HTTP 200")
    assert "first-line" in out
    assert "event stream" in out.lower()
    log_path = tmp_path / ".kaiken" / "evidence" / "http.jsonl"
    entry = json.loads(log_path.read_text(encoding="utf-8").splitlines()[-1])
    assert entry["response"]["status"] == 200
    assert "first-line" in entry["response"]["body"]


# ---- 3.9 stuck agents are noticed -------------------------------------------


def _scripted(turns):
    from kaiken.providers import ModelTurn, Provider

    class Scripted(Provider):
        def __init__(self, items):
            super().__init__("scripted-test")
            self._turns = list(items)
            self.results: list[list] = []

        def first_turn(self, *, system, user, tools):
            return self._next()

        def next_turn(self, *, results, tools):
            self.results.append(results)
            return self._next()

        def _next(self):
            if self._turns:
                item = self._turns.pop(0)
                return item if isinstance(item, ModelTurn) else ModelTurn(text="done.")
            return ModelTurn(text="done.")

    from kaiken.providers import ToolCall

    items = []
    for index, (name, args) in enumerate(turns, start=1):
        items.append(
            ModelTurn(
                text=f"step {index}",
                tool_calls=[ToolCall(id=f"call-{index}", name=name, arguments=args)],
            )
        )
    items.append(ModelTurn(text="done."))
    return Scripted(items)


def test_third_identical_call_returns_old_answer_with_note(tmp_path, http_server):
    from kaiken.loop import run_loop

    h = _case(tmp_path, [http_server.url], {"max_requests": 10})
    provider = _scripted(
        [
            ("http_request", {"url": "/api/orders?id=1"}),
            ("http_request", {"url": "/api/orders?id=1"}),
            ("http_request", {"url": "/api/orders?id=1"}),
        ]
    )
    result = run_loop(
        h,
        provider,
        "probe one route",
        max_turns=10,
        sandbox_enabled=False,
        browser_enabled=False,
        allow_agents=False,
    )
    assert result.turns >= 4
    assert len(http_server.records) == 2
    assert h.case()["usage"]["http_requests"] == 2
    third_output = provider.results[2][0].output
    assert "HTTP 200" in third_output
    assert "identical call repeated" in third_output


def test_three_calls_with_no_gain_on_one_route_tell_agent_to_switch(tmp_path, http_server):
    from kaiken.loop import run_loop

    h = _case(tmp_path, [http_server.url], {"max_requests": 10})
    provider = _scripted(
        [
            ("http_request", {"url": "/api/orders?id=1"}),
            ("http_request", {"url": "/api/orders?id=2"}),
            ("http_request", {"url": "/api/orders?id=3"}),
        ]
    )
    run_loop(
        h,
        provider,
        "probe one route",
        max_turns=10,
        sandbox_enabled=False,
        browser_enabled=False,
        allow_agents=False,
    )
    assert len(http_server.records) == 3
    third_output = provider.results[2][0].output
    assert "three calls on" in third_output
    assert "switch" in third_output


# ---- 3.10 context trim shortens old tool results and keeps turns ------------


def _openai_long_history(turns: int, result_chars: int) -> list[dict]:
    messages: list[dict] = [
        {"role": "system", "content": "preamble"},
        {"role": "user", "content": "first question"},
    ]
    for i in range(turns):
        cid = f"call_{i}"
        messages.append(
            {
                "role": "assistant",
                "content": f"turn {i} short text",
                "tool_calls": [
                    {
                        "id": cid,
                        "type": "function",
                        "function": {"name": "http_request", "arguments": "{}"},
                    }
                ],
            }
        )
        messages.append(
            {"role": "tool", "tool_call_id": cid, "content": f"result {i} " + "x" * result_chars}
        )
    return messages


def test_context_trim_keeps_eighteen_turns_by_shortening_old_tool_results():
    from kaiken.context import approx_chars, compact_openai_messages

    messages = _openai_long_history(18, 9000)
    before = approx_chars(messages)
    assert before > 160_000
    out, result = compact_openai_messages(messages, max_chars=160_000, keep_recent_turns=6)
    assert result is not None
    assert result.turns_before == 18
    assert result.turns_after == 18
    assert approx_chars(out) <= 160_000
    assistant_turns = [m for m in out if m.get("role") == "assistant"]
    assert len(assistant_turns) == 18
    tool_msgs = [m for m in out if m.get("role") == "tool"]
    assert "shortened" in tool_msgs[0]["content"]
    assert len(tool_msgs[0]["content"]) < 600
    # The newest keep_recent_turns tool results stay complete.
    assert len(tool_msgs[-1]["content"]) > 9000


def test_provider_adds_fresh_case_brief_after_context_trim(monkeypatch):
    import kaiken.providers as providers
    from kaiken.providers import AnthropicProvider, OpenAIProvider

    monkeypatch.setattr(
        providers,
        "_post_json",
        lambda *a, **k: {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]},
    )
    p = OpenAIProvider("gpt-test", api_key="k")
    p.max_context_chars = 900
    p.keep_recent_turns = 2
    p.messages = _openai_long_history(10, 300)
    p.context_refresh = lambda: "FRESH CASE BRIEF"
    p._complete([])
    assert any(
        m.get("role") == "user" and "FRESH CASE BRIEF" in str(m.get("content")) for m in p.messages
    )
    assert p.messages[-1]["role"] == "assistant"

    monkeypatch.setattr(
        providers,
        "_post_json",
        lambda *a, **k: {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"},
    )
    ap = AnthropicProvider("claude-test", api_key="k")
    ap.max_context_chars = 900
    ap.keep_recent_turns = 2
    ap.messages = [{"role": "user", "content": "first question"}]
    for i in range(10):
        ap.messages.append(
            {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": f"t{i}", "name": "a", "input": {}}],
            }
        )
        ap.messages.append(
            {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": f"t{i}", "content": "r" * 300}],
            }
        )
    ap.context_refresh = lambda: "FRESH CASE BRIEF"
    ap._complete([])
    assert any("FRESH CASE BRIEF" in json.dumps(m) for m in ap.messages)


def test_run_loop_sets_context_refresh_callback(tmp_path):
    from kaiken.loop import run_loop
    from kaiken.providers import ModelTurn, Provider

    h = _case(tmp_path, ["http://127.0.0.1:9"])

    class OneTurn(Provider):
        def __init__(self) -> None:
            super().__init__("scripted")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(text="done.")

        def next_turn(self, *, results, tools):
            return ModelTurn(text="done.")

    provider = OneTurn()
    run_loop(h, provider, "work", max_turns=1, sandbox_enabled=False, browser_enabled=False)
    assert callable(provider.context_refresh)
    text = provider.context_refresh()
    assert "Fresh case state" in text
    assert "http://127.0.0.1:9" in text


# ---- 3.3 early stop nudge, report leftovers and scan exit code --------------


class _NoteProvider:
    def __init__(self, turns, note_reply=None):
        from kaiken.providers import ModelTurn, Provider

        class _P(Provider):
            def __init__(self, items):
                super().__init__("scripted-test")
                self._turns = list(items)
                self.notes: list[str] = []
                self.results: list[list] = []

            def first_turn(self, *, system, user, tools):
                return self._next()

            def next_turn(self, *, results, tools):
                self.results.append(results)
                return self._next()

            def note(self, *, text, tools):
                self.notes.append(text)
                if note_reply is not None:
                    return note_reply
                return self._next()

            def _next(self):
                if self._turns:
                    return self._turns.pop(0)
                return ModelTurn(text="done.")

        self.inst = _P(turns)


def test_model_stopping_early_gets_one_nudge_listing_open_work(tmp_path):
    from kaiken.loop import run_loop
    from kaiken.providers import ModelTurn

    h = _case(tmp_path, ["http://127.0.0.1:9"], {"max_requests": 5})
    holder = _NoteProvider([ModelTurn(text="I will read the docs next."), ModelTurn(text="done.")])
    result = run_loop(
        h,
        holder.inst,
        "work",
        max_turns=10,
        sandbox_enabled=False,
        browser_enabled=False,
        allow_agents=False,
    )
    assert len(holder.inst.notes) == 1
    note = holder.inst.notes[0]
    assert "before the case finished" in note
    assert "Current stage:" in note or "Gate:" in note
    assert "HTTP requests used" in note
    assert result.turns == 2


def test_scan_report_stop_checks_open_leads_and_unused_budget(tmp_path, monkeypatch):
    from kaiken.loop import run_loop
    from kaiken.providers import ModelTurn, ToolCall

    monkeypatch.setattr("kaiken.loop.report_recorded", lambda case: True)
    h = _case(tmp_path, ["http://127.0.0.1:9"], {"max_requests": 5})
    h.add_hypothesis(
        title="Open lead",
        bug_class="broken access control",
        target="GET /orders",
        why="w",
        impact="i",
        test_plan="p",
        risk="read_only",
    )
    holder = _NoteProvider(
        [
            ModelTurn(tool_calls=[ToolCall(id="c1", name="kaiken_status", arguments={})]),
            ModelTurn(text="done."),
        ]
    )
    result = run_loop(
        h,
        holder.inst,
        "scan",
        max_turns=10,
        stop_on_report=True,
        sandbox_enabled=False,
        browser_enabled=False,
        allow_agents=False,
    )
    assert len(holder.inst.notes) == 1
    assert "H-1" in holder.inst.notes[0]
    assert "open leads" in holder.inst.notes[0]
    assert "remaining work" in result.final_text
    assert "open lead" in result.final_text
    assert "request(s) unused" in result.final_text


def test_scan_early_stop_exits_3_and_prints_incomplete(tmp_path, capsys, monkeypatch):
    from kaiken.providers import ModelTurn, Provider

    class Quitter(Provider):
        def __init__(self) -> None:
            super().__init__("scripted-scan")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(text="Next I will read the API docs.")

        def next_turn(self, *, results, tools):
            return ModelTurn(text="done early.")

    with _server(_LoginHandler) as srv:
        monkeypatch.setattr("kaiken.cli.resolve_provider", lambda **kw: Quitter())
        code = main(
            [
                "scan",
                "--path",
                str(tmp_path),
                "--target",
                srv.url,
                "--authorized-by",
                "Mantaka",
                "--no-sandbox",
                "--no-agents",
                "--fail-on",
                "none",
            ]
        )
    captured = capsys.readouterr()
    assert code == 3
    assert "INCOMPLETE" in captured.err
    assert "report gate" in captured.err


def test_clean_scan_that_closes_with_reason_and_answered_exits_0(tmp_path, capsys, monkeypatch):
    from kaiken.providers import ModelTurn, Provider, ToolCall

    class Closer(Provider):
        def __init__(self) -> None:
            super().__init__("scripted-scan")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(
                tool_calls=[
                    ToolCall(id="c1", name="http_request", arguments={"url": "/api/orders"}),
                    ToolCall(
                        id="c2",
                        name="kaiken_close",
                        arguments={"reason": "Only checked the public order sample."},
                    ),
                ]
            )

        def next_turn(self, *, results, tools):
            return ModelTurn(text="done.")

    with _server(_LoginHandler) as srv:
        # /api/orders returns 200 from the generic handler.
        monkeypatch.setattr("kaiken.cli.resolve_provider", lambda **kw: Closer())
        code = main(
            [
                "scan",
                "--path",
                str(tmp_path),
                "--target",
                srv.url,
                "--authorized-by",
                "Mantaka",
                "--no-sandbox",
                "--no-agents",
                "--fail-on",
                "none",
            ]
        )
    assert code == EXIT_OK, capsys.readouterr().err


# ---- 3.11 preflight checks and 5.1 / 5.2 first use --------------------------


def test_scan_invalid_target_fails_before_provider(tmp_path, capsys, monkeypatch):
    called: list[int] = []
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider",
        lambda **kw: called.append(1),
    )
    code = main(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            "notaurl",
            "--authorized-by",
            "Mantaka",
            "--no-sandbox",
        ]
    )
    assert code != EXIT_OK
    assert "invalid target" in capsys.readouterr().err
    assert called == []


def test_scan_missing_model_fails_before_docker(tmp_path, capsys, monkeypatch):
    docker_called: list[int] = []

    def docker(*args, **kwargs):
        docker_called.append(1)
        raise AssertionError("Docker must not be touched")

    monkeypatch.setattr("kaiken.cli.SandboxManager.ensure_ready", docker)
    for name in (
        "KAIKEN_MODEL",
        "KAIKEN_PROVIDER",
        "KAIKEN_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "OLLAMA_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    with _server(_LoginHandler) as srv:
        code = main(
            [
                "scan",
                "--path",
                str(tmp_path),
                "--target",
                srv.url,
                "--authorized-by",
                "Mantaka",
            ]
        )
    assert code != EXIT_OK
    assert "set --model" in capsys.readouterr().err
    assert docker_called == []


def test_scan_unreachable_target_fails_before_docker(tmp_path, capsys, monkeypatch):
    docker_called: list[int] = []
    monkeypatch.setattr(
        "kaiken.cli.SandboxManager.ensure_ready",
        lambda self: docker_called.append(1),
    )
    monkeypatch.setattr("kaiken.cli.resolve_provider", lambda **kw: SimpleNamespace(model="x"))
    code = main(
        [
            "scan",
            "--path",
            str(tmp_path),
            "--target",
            "http://127.0.0.1:9",
            "--authorized-by",
            "Mantaka",
        ]
    )
    err = capsys.readouterr().err
    assert code == 3
    assert "did not answer" in err
    assert "Check the URL" in err
    assert "INCOMPLETE" in err
    assert docker_called == []
    assert not (tmp_path / ".kaiken").exists()


def test_scan_checks_model_and_target_before_docker(tmp_path, monkeypatch):
    order: list[str] = []
    with _server(_LoginHandler) as srv:
        monkeypatch.setattr(
            "kaiken.cli.resolve_provider",
            lambda **kw: order.append("provider"),
        )
        monkeypatch.setattr(
            "kaiken.cli.SandboxManager.ensure_ready",
            lambda self: (
                order.append("docker") or (_ for _ in ()).throw(HarnessError("Docker unavailable"))
            ),
        )
        code = main(
            [
                "scan",
                "--path",
                str(tmp_path),
                "--target",
                srv.url,
                "--authorized-by",
                "Mantaka",
            ]
        )
    assert code != EXIT_OK
    # provider is checked, then the target answers (server receives GET), then Docker.
    assert order == ["provider", "docker"]


def test_setup_and_install_and_doctor_warn_when_mcp_extra_is_missing(tmp_path, monkeypatch):
    from kaiken import doctor, install, setup

    monkeypatch.setattr(install, "find_spec", lambda name: None)
    monkeypatch.setattr(doctor, "find_spec", lambda name: None)
    result = setup.setup_project(tmp_path, host="claude")
    joined = "\n".join(result.actions)
    assert "mcp package is not installed" in joined
    assert "uv sync --extra mcp" in joined
    assert any("extra" in step and "mcp" in step for step in result.next_steps)

    lines = install.install(tmp_path, ["claude"])
    assert any("mcp package is not installed" in line for line in lines)

    checks = doctor.run_checks(tmp_path)
    mcp_check = next(c for c in checks if c.id == "mcp_extra")
    assert mcp_check.status == doctor.WARN
    assert "mcp" in mcp_check.detail.lower()
    assert "extra mcp" in mcp_check.fix


def test_readme_quick_start_has_complete_scan_and_mcp_extra():
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    quick = text.split("## Quick start", 1)[1].split("To run the steps by hand", 1)[0]
    assert "uv run --extra mcp kaiken setup" in quick
    assert "--model" in quick
    assert "--no-sandbox" in quick
    assert "--authorized-by" in quick


# ---- 3.5 resume restores pacing and requires the login ----------------------


def test_resume_restores_interval_and_refuses_missing_auth_header(tmp_path, capsys, monkeypatch):
    from kaiken.providers import ModelTurn, Provider

    class OneTurn(Provider):
        def __init__(self) -> None:
            super().__init__("scripted-test")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(text="done.")

        def next_turn(self, *, results, tools):
            return ModelTurn(text="done.")

    project = tmp_path / "proj"
    project.mkdir()
    Harness(project).init()
    captured: list[dict] = []

    from kaiken.loop import run_loop as real_run_loop

    def fake_run_loop(harness, provider, task, **kwargs):
        captured.append(kwargs)
        return real_run_loop(harness, provider, task, **kwargs)

    monkeypatch.setattr("kaiken.cli.resolve_provider", lambda **kw: OneTurn())
    monkeypatch.setattr("kaiken.cli.run_loop", fake_run_loop)
    monkeypatch.setenv("KAIKEN_TEST_AUTH", "Bearer top-secret")
    code = main(
        [
            "run",
            "--path",
            str(project),
            "--no-sandbox",
            "--no-agents",
            "--min-interval-ms",
            "700",
            "--header-env",
            "Authorization=KAIKEN_TEST_AUTH",
            "work",
        ]
    )
    assert code == EXIT_OK
    assert captured[-1]["min_interval_ms"] == 700
    assert captured[-1]["default_headers"] == {"Authorization": "Bearer top-secret"}
    # The secret value is never stored; only the header name and interval are.
    run_dir = next((project / ".kaiken" / "runs").iterdir())
    summary = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert summary["min_interval_ms"] == 700
    assert summary["auth_header_names"] == ["Authorization"]
    assert "top-secret" not in (run_dir / "run.json").read_text(encoding="utf-8")

    # Resume without the login refuses before any provider call.
    monkeypatch.delenv("KAIKEN_TEST_AUTH", raising=False)
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider",
        lambda **kw: (_ for _ in ()).throw(AssertionError("provider must not be called")),
    )
    capsys.readouterr()
    code = main(
        [
            "run",
            "--path",
            str(project),
            "--no-sandbox",
            "--no-agents",
            "--resume",
            "last",
        ]
    )
    assert code != EXIT_OK
    err = capsys.readouterr().err
    assert "Authorization" in err and "--header-env" in err

    # Resume with the login keeps the saved pacing and sends the header.
    monkeypatch.setenv("KAIKEN_TEST_AUTH", "Bearer top-secret")
    monkeypatch.setattr("kaiken.cli.resolve_provider", lambda **kw: OneTurn())
    code = main(
        [
            "run",
            "--path",
            str(project),
            "--no-sandbox",
            "--no-agents",
            "--resume",
            "last",
            "--header-env",
            "Authorization=KAIKEN_TEST_AUTH",
        ]
    )
    assert code == EXIT_OK
    assert captured[-1]["min_interval_ms"] == 700
    assert captured[-1]["default_headers"] == {"Authorization": "Bearer top-secret"}
